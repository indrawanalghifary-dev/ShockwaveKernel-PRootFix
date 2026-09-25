# ShockwaveKernel - PRoot & PRoot-Distro Livelock Fix

Dokumentasi dan petunjuk lengkap perbaikan kernel untuk mengatasi masalah **PRoot / PRoot-Distro freeze / livelock** pada perangkat **Redmi Note 9 (`merlin` / `merlinx`, MT6768 Helio G85)** yang menjalankan Android 16 (SDK 36, R-vendor).

---

## 1. Ringkasan Masalah (Problem Summary)

Pada kernel 4.14 PREEMPT sebelumnya (ShockwaveKernel), saat menjalankan kontainer `proot-distro` (misalnya Alpine Linux) di Termux:
- Perintah tunggal seperti `/bin/ls /` atau `/usr/bin/id` berjalan normal.
- Namun saat menjalankan shell interaktif (`pd login alpine`) atau rangkaian perintah beruntun (misalnya `/bin/echo 1; /bin/echo 2` atau `/bin/sh -c "id; pwd; ls -la /root"`), proses **membeku (hang/livelock)** secara permanen.
- Penggunaan CPU melonjak drastis hingga 100% pada satu inti, dengan `voluntary_ctxt_switches` mencapai jutaan kali lipat (~20.000 context switches per detik) antara proses tracer `proot` dan tracee `sh`. Sesi hanya bisa dihentikan melalui `kill -9` atau reboot perangkat.

---

## 2. Analisis Akar Masalah (Root Cause Analysis)

Melalui penelusuran langsung di tingkat kernel menggunakan `ftrace` (`raw_syscalls` dan `events/signal`), ditemukan dua faktor penyebab utama:

### A. Siklus Syscall Restart Loop (`-ERESTARTNOINTR` / -513) di `copy_process()`
1. Saat perintah pertama dalam shell selesai dieksekusi, PRoot mendeteksi keluarnya proses anak (`CLD_EXITED`) dan meneruskan notifikasi ke proses induk (`sh`) dengan mengirim sinyal `kill(parent_pid, SIGCHLD)`.
2. Pada waktu yang hampir bersamaan, proses induk sedang memanggil `clone()` (musl libc `_Fork()`) untuk menjalankan perintah berikutnya.
3. Di dalam kernel [kernel/fork.c](kernel/fork.c), terdapat kode:
   ```c
   recalc_sigpending();
   if (signal_pending(current)) {
           retval = -ERESTARTNOINTR;
           goto bad_fork_cancel_cgroup;
   }
   ```
4. Karena sinyal `SIGCHLD` sedang dalam status pending, `signal_pending(current)` bernilai benar (`true`). Akibatnya, `copy_process()` membatalkan pembuatan proses baru dan mengembalikan kode error internal `-ERESTARTNOINTR` (-513).
5. Pada arsitektur ARM64, kernel merespons kode `-ERESTARTNOINTR` dengan memundurkan Program Counter (`regs->pc`) kembali ke instruksi `svc #0` agar syscall diulang secara otomatis.
6. Namun, karena sinyal `SIGCHLD` tersebut berulang dipicu atau diblokir sementara oleh libc saat fork, `signal_pending(current)` tetap bernilai `true` setiap kali `clone()` dicoba kembali. Hal ini menjebak CPU dalam perulangan restart syscall tanpa akhir (~20.000 kali/detik).

### B. Latensi Tinggi pada `wait_task_inactive()`
Pada kernel 4.14 stok, fungsi `wait_task_inactive()` di [kernel/sched/core.c](kernel/sched/core.c) memanggil:
```c
if (unlikely(queued)) {
        ktime_t to = NSEC_PER_SEC / HZ;
        set_current_state(TASK_UNINTERRUPTIBLE);
        schedule_hrtimeout(&to, HRTIMER_MODE_REL);
        continue;
}
```
Pada kernel MT6768 dengan `HZ=100`, `NSEC_PER_SEC / HZ` setara dengan **10 milidetik**. Setiap kali tracee tertunda di antrean runqueue, tracer dipaksa tidur selama 10ms dalam status `D` (TASK_UNINTERRUPTIBLE), menyebabkan stall ptrace yang masif dan memperparah kondisi balapan (race condition).

---

## 3. Solusi & Patch yang Diterapkan

### Patch 1: Mengubah Abort Check ke `fatal_signal_pending` ([kernel/fork.c](kernel/fork.c))
Ubah pengecekan di `copy_process()` agar hanya membatalkan fork jika ada sinyal fatal (`fatal_signal_pending(current)`), seperti `SIGKILL` atau OOM kill, sesuai dengan desain standar upstream Linux:

```diff
--- a/kernel/fork.c
+++ b/kernel/fork.c
@@ -2106,7 +2106,7 @@ static __latent_entropy struct task_struct *copy_process(
 	 * thread can't slip out of an OOM kill (or normal SIGKILL).
 	*/
 	recalc_sigpending();
-	if (signal_pending(current)) {
+	if (fatal_signal_pending(current)) {
 		retval = -ERESTARTNOINTR;
 		goto bad_fork_cancel_cgroup;
 	}
```
*Manfaat:* Sinyal non-fatal seperti `SIGCHLD` tidak lagi menggagalkan pembuatan proses anak. `clone()` berhasil dibuat, dan sinyal akan dikirimkan ke parent segera setelah syscall kembali ke userspace.

### Patch 2: Optimasi `wait_task_inactive` & `uclamp_fork` ([kernel/sched/core.c](kernel/sched/core.c))
1. Kurangi waktu tunggu `schedule_hrtimeout` dari 10ms menjadi 100 mikrosekon (`100 * NSEC_PER_USEC`) dan tambahkan `kick_process(p)` serta batas maksimal retry 16x (maksimal 1.6ms).
2. Di `uclamp_fork()`, kirimkan pointer `NULL` alih-alih `p` ke `uclamp_group_get()` untuk menghindari penguncian `task_rq_lock` yang tidak perlu pada task yang belum aktif.

```diff
--- a/kernel/sched/core.c
+++ b/kernel/sched/core.c
@@ -1743,7 +1743,7 @@ static void uclamp_fork(struct task_struct *p, bool reset)
 		p->uclamp[clamp_id].user_defined = false;
 		p->uclamp[clamp_id].mapped = false;
 		p->uclamp[clamp_id].active = false;
-		uclamp_group_get(p, NULL, &p->uclamp[clamp_id],
+		uclamp_group_get(NULL, NULL, &p->uclamp[clamp_id],
 				 clamp_id, clamp_value);
 	}
 }
@@ -2620,8 +2620,16 @@ unsigned long wait_task_inactive(struct task_struct *p, long match_state)
 		 * yield - it could be a while.
 		 */
 		if (unlikely(queued)) {
-			ktime_t to = NSEC_PER_SEC / HZ;
-
+			ktime_t to = 100 * NSEC_PER_USEC;
+
+			kick_process(p);
+			if (++retries >= 16)
+				break;
+
+			set_current_state(TASK_UNINTERRUPTIBLE);
+			schedule_hrtimeout(&to, HRTIMER_MODE_REL);
+			continue;
 		}
```

File patch siap pakai tersedia di folder [patches/](patches/):
- [0001-fork-prevent-ERESTARTNOINTR-livelock.patch](patches/0001-fork-prevent-ERESTARTNOINTR-livelock.patch)
- [0002-sched-core-optimize-wait_task_inactive.patch](patches/0002-sched-core-optimize-wait_task_inactive.patch)

---

## 4. Cara Kompilasi (Build Instructions)

### Persyaratan Toolchain
- **Clang:** Neutron Clang 24.0.0git (atau Clang 14+)
- **Host Tools:** LLVM IAS (`LLVM_IAS=1`), LLD (`LD=ld.lld`), make, libssl-dev, bc, python3.

### Perintah Kompilasi
```bash
export PATH="/home/one/kernel_workspace/clang/bin:$PATH"
cd /home/one/kernel-ku/kernel-source-fixed

# Kompilasi Image.gz-dtb
make O=out ARCH=arm64 CC=clang LLVM=1 LLVM_IAS=1 LD=ld.lld -j$(nproc) Image.gz-dtb
```

Hasil kompilasi akan berada di:
`out/arch/arm64/boot/Image.gz-dtb`

---

## 5. Cara Repack & Flashing

### Metode AnyKernel3 (TWRP / Recovery)
Cukup perbarui file `Image.gz-dtb` di dalam paket zip AnyKernel3:
```bash
zip -u '[A13+]ShockwaveKernel-merlin-PRootFix.zip' -j out/arch/arm64/boot/Image.gz-dtb
```
Flash file `[A13+]ShockwaveKernel-merlin-PRootFix.zip` melalui TWRP atau KernelFlasher.

### Metode Fastboot (AVB v1.0 Patch)
Karena Redmi Note 9 menggunakan verifikasi AVB 1.0 pada partisi boot:
1. Ekstrak boot image asli (`new-boot-ksu.img`) menggunakan `magiskboot`.
2. Jalankan `magiskboot split Image.gz-dtb` untuk mendapatkan `kernel` dan `kernel_dtb` (salin `kernel_dtb` ke `dtb`).
3. Repack dengan `PATCHVBMETAFLAG=true`:
   ```bash
   export PATCHVBMETAFLAG=true
   ./magiskboot repack orig-boot.img boot-proot-fixed.img
   ```
4. Flash melalui fastboot:
   ```bash
   fastboot flash boot boot-proot-fixed.img
   fastboot reboot
   ```

---

## 6. Hasil Pengujian (Verification Results)

Pengujian langsung dilakukan pada perangkat Redmi Note 9 (Android 16 SDK 36):
1. **Interactive Shell:**
   ```bash
   pd login alpine
   localhost:~# ls
   localhost:~# pwd
   /root
   ```
   $\rightarrow$ **Berjalan responsif tanpa hang.**
2. **Chained Exec / Syscall Bursts:**
   ```bash
   proot-distro login alpine -- /bin/sh -c "/bin/echo 1; /bin/echo 2"
   # Output:
   # 1
   # 2
   # (Exit code 0, selesai dalam 1 detik)
   ```
3. **Complex Commands:**
   ```bash
   proot-distro login alpine -- /bin/sh -c "id; pwd; ls -la /root"
   proot-distro login alpine -- /bin/sh -c "echo DONE; id; uname -r"
   proot-distro login alpine -- /sbin/apk --version
   ```
   $\rightarrow$ **Semua pengujian lolos 100% tanpa ada freeze atau perlambatan.**

---

## 7. Format untuk Kontribusi ke Maintainer ShockwaveKernel

Anda dapat membuat Pull Request (PR) atau Issue di repositori ShockwaveKernel dengan format berikut:

```markdown
### Title
fix(sched, fork): resolve ptrace livelock and PRoot/Termux hang under syscall bursts

### Description
On Linux 4.14 with PREEMPT enabled, tracing applications under PRoot (ptrace + seccomp)
causes an infinite livelock (100% CPU, 20k ctxt/sec) when tracee executes chained
shell commands (e.g. `sh -c "echo 1; echo 2"`).

### Root Causes
1. In `kernel/fork.c`, `copy_process()` checks `signal_pending(current)` after `recalc_sigpending()`.
   When PRoot sends a non-fatal SIGCHLD to the parent, `copy_process()` aborts with
   `-ERESTARTNOINTR` (-513). ARM64 rewinds PC back to `svc #0` to restart the syscall,
   causing an endless restart loop because SIGCHLD remains pending.
2. In `kernel/sched/core.c`, `wait_task_inactive()` delays for 10ms (`NSEC_PER_SEC / HZ`
   where HZ=100) per check when `queued` is true, causing massive stalls and race conditions.

### Solutions
- Change `signal_pending(current)` to `fatal_signal_pending(current)` in `copy_process()`.
  Non-fatal signals like SIGCHLD no longer abort fork/clone, matching modern upstream behavior.
- Optimize `wait_task_inactive()` to use 100us microsecond timeouts with `kick_process()`
  and a 16-iteration threshold.
- Avoid redundant `task_rq_lock` during `uclamp_fork()`.

### Testing
Verified on Redmi Note 9 (`merlinx`) Android 16 (SDK 36):
`proot-distro login alpine` and chained shell executions now complete instantly with exit code 0.
```
