// SPDX-License-Identifier: GPL-2.0
/*
 * Scoped privilege elevation for trusted application packages.
 * No userspace su binary, no manager daemon, no /data/adb state.
 * All other prctl options fall straight through to -ENOSYS so the
 * generic syscall path behaves exactly as in the stock kernel.
 *
 * Trust is bound to package-owned executable paths (com.termux,
 * dev.omalauncher and com.izinkan.app) rather than numeric UIDs: Android reassigns UIDs
 * when /data is wiped, while package names and their private/native-lib
 * directories survive a factory reset. The gate key, the
 * u:r:untrusted_app[_NN]:s0 domain check and the absence of uid=0 callers
 * still apply, so other apps (banking apps included) are rejected.
 *
 * A process that has already been elevated through this gate can
 * temporarily allow additional UIDs to present the gate key until
 * the next reboot. The dynamic list lives only in kernel memory
 * (no /proc or /sys surface) and is reset implicitly on boot.
 *
 * For allowlisted callers only, execve of any "<dir>/su" candidate is
 * redirected to the single shared gateway /data/local/sroot, and a direct
 * exec of that gateway marks the resulting task with sroot_exec_granted.
 * Both paths reuse the exact same allowlist; no su-named file exists on
 * disk, PATH is never modified, and /system stays untouched.
 */
#include <linux/init.h>
#include <linux/cred.h>
#include <linux/capability.h>
#include <linux/dcache.h>
#include <linux/fcntl.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/lsm_hooks.h>
#include <linux/mm.h>
#include <linux/namei.h>
#include <linux/path.h>
#include <linux/seccomp.h>
#include <linux/security.h>
#include <linux/sched.h>
#include <linux/spinlock.h>
#include <linux/string.h>
#include <linux/uaccess.h>
#include <linux/uidgid.h>
#include <linux/workqueue.h>
#include <linux/xattr.h>
#include "sroot_gateway_blob.h"

#define SROOT_GATEWAY_PATH "/data/local/sroot"
#define SROOT_SELFHEAL_LABEL "u:object_r:system_file:s0"
#define SROOT_SELFHEAL_DOMAIN "u:r:su:s0"

/* Mirror of security/selinux/include/objsec.h task_security_struct
 * (six consecutive u32 fields, no generated header dependency). */
struct gate_task_security {
	u32 osid;
	u32 sid;
	u32 exec_sid;
	u32 create_sid;
	u32 keycreate_sid;
	u32 sockcreate_sid;
};

#define GATE_OPT         0x3F91A7C2UL
#define GATE_ADMIN_OPT   0x3F91A7C3UL
#define GATE_APP_PREFIX  "u:r:untrusted_app"
#define GATE_APP_SUFFIX  ":s0"
#define GATE_KEY_LO      0x109B0276UL
#define GATE_KEY_HI      0x5F41D287UL
#define GATE_DOMAIN      "u:r:su:s0"

#define GATE_ADMIN_ADD   1UL            /* arg5 = uid */
#define GATE_ADMIN_DEL   2UL            /* arg5 = uid */
#define GATE_ADMIN_CLEAR 3UL            /* arg5 = 0 */
#define GATE_ADMIN_COUNT 4UL            /* arg5 = 0, returns count */
#define GATE_ADMIN_LIST  5UL            /* arg5 = struct gate_admin_list __user * */
#define GATE_MAX_DYNAMIC_UIDS 16

struct gate_admin_list {
	u32 cap;                          /* in: capacity of uids[] */
	u32 uids[GATE_MAX_DYNAMIC_UIDS];  /* out: first min(cap, count) UIDs */
};

static DEFINE_SPINLOCK(gate_uid_lock);
static kuid_t gate_dynamic_uids[GATE_MAX_DYNAMIC_UIDS];
static unsigned int gate_dynamic_count;

static bool gate_uid_allowed(kuid_t uid)
{
	unsigned long flags;
	unsigned int i;
	bool allowed = false;

	spin_lock_irqsave(&gate_uid_lock, flags);
	for (i = 0; i < gate_dynamic_count; i++) {
		if (uid_eq(gate_dynamic_uids[i], uid)) {
			allowed = true;
			break;
		}
	}
	spin_unlock_irqrestore(&gate_uid_lock, flags);
	return allowed;
}

/* Match the executable's absolute path against package-owned
 * directories. Package names do not change when Android reassigns
 * UIDs after a factory reset. */
static bool gate_exe_is_trusted(void)
{
	static const char *const prefixes[] = {
		"/data/data/com.termux/",
		"/data/user/0/com.termux/",
		"/data/data/dev.omalauncher/",
		"/data/user/0/dev.omalauncher/",
	};
	struct file *exe;
	char buf[256];
	char *path;
	unsigned int i;
	bool ok = false;

	if (!current->mm)
		return false;
	exe = get_mm_exe_file(current->mm);
	if (!exe)
		return false;
	path = d_path(&exe->f_path, buf, sizeof(buf));
	if (IS_ERR(path))
		goto out;
	for (i = 0; i < ARRAY_SIZE(prefixes); i++) {
		if (strstr(path, prefixes[i])) {
			ok = true;
			break;
		}
	}
	if (!ok && strstr(path, "/dev.omalauncher-") && strstr(path, "/lib/"))
		ok = true;
	if (!ok && strstr(path, "/com.izinkan.app-") && strstr(path, "/lib/"))
		ok = true;
out:
	fput(exe);
	return ok;
}

/* Require a normal third-party app domain, including the legacy
 * untrusted_app_25/_27/... variants used by older targetSdk apps such as
 * Termux. MCS categories (":c...") may follow; shell, runas_app,
 * system_server and already-root processes are excluded. */
static bool gate_caller_is_app(void)
{
	const size_t plen = sizeof(GATE_APP_PREFIX) - 1;
	const size_t slen = sizeof(GATE_APP_SUFFIX) - 1;
	struct gate_task_security *tsec = current_cred()->security;
	char *ctx = NULL;
	u32 seclen = 0;
	size_t i;
	bool ok = false;

	if (!tsec)
		return false;
	if (security_secid_to_secctx(tsec->sid, &ctx, &seclen))
		return false;
	if (ctx && seclen > plen && !memcmp(ctx, GATE_APP_PREFIX, plen)) {
		i = plen;
		if (ctx[i] == '_') {
			i++;
			while (i < seclen && ctx[i] >= '0' && ctx[i] <= '9')
				i++;
		}
		if (i + slen <= seclen &&
		    !memcmp(ctx + i, GATE_APP_SUFFIX, slen) &&
		    (i + slen == seclen || ctx[i + slen] == ':'))
			ok = true;
	}
	security_release_secctx(ctx, seclen);
	return ok;
}

/* Only a task that already holds gate-elevated root credentials
 * (uid 0 + the dynamically resolved u:r:su:s0 SID + CAP_SYS_ADMIN)
 * may manage the temporary UID allowlist. */
static bool gate_caller_is_admin(void)
{
	struct gate_task_security *tsec = current_cred()->security;
	u32 sid = 0;

	if (current_uid().val != 0 || current_euid().val != 0)
		return false;
	if (!capable(CAP_SYS_ADMIN))
		return false;
	if (security_secctx_to_secid(GATE_DOMAIN, sizeof(GATE_DOMAIN) - 1, &sid))
		return false;
	return tsec && tsec->sid == sid;
}

static int gate_admin(int op, unsigned long arg5)
{
	unsigned long flags;
	unsigned int i;
	kuid_t uid;
	int rc = 0;

	if (!gate_caller_is_admin())
		return -EPERM;

	spin_lock_irqsave(&gate_uid_lock, flags);
	switch (op) {
	case GATE_ADMIN_ADD:
		uid = KUIDT_INIT(arg5);
		if (!uid_valid(uid)) {
			rc = -EINVAL;
			break;
		}
		for (i = 0; i < gate_dynamic_count; i++) {
			if (uid_eq(gate_dynamic_uids[i], uid)) {
				rc = 0;
				goto out;
			}
		}
		if (gate_dynamic_count >= GATE_MAX_DYNAMIC_UIDS) {
			rc = -ENOSPC;
			break;
		}
		gate_dynamic_uids[gate_dynamic_count++] = uid;
		break;
	case GATE_ADMIN_DEL:
		uid = KUIDT_INIT(arg5);
		for (i = 0; i < gate_dynamic_count; i++) {
			if (uid_eq(gate_dynamic_uids[i], uid)) {
				memmove(&gate_dynamic_uids[i],
					&gate_dynamic_uids[i + 1],
					(gate_dynamic_count - i - 1) *
					sizeof(gate_dynamic_uids[0]));
				gate_dynamic_count--;
				goto out;
			}
		}
		rc = -ENOENT;
		break;
	case GATE_ADMIN_CLEAR:
		gate_dynamic_count = 0;
		break;
	case GATE_ADMIN_COUNT:
		rc = (int)gate_dynamic_count;
		break;
	case GATE_ADMIN_LIST: {
		struct gate_admin_list __user *user =
			(struct gate_admin_list __user *)(uintptr_t)arg5;
		u32 tmp[GATE_MAX_DYNAMIC_UIDS];
		unsigned int cap, n;
		if (!user) {
			rc = -EFAULT;
			break;
		}
		if (get_user(cap, &user->cap)) {
			rc = -EFAULT;
			break;
		}
		if (cap > GATE_MAX_DYNAMIC_UIDS) {
			rc = -EINVAL;
			break;
		}
		n = min(cap, gate_dynamic_count);
		for (i = 0; i < n; i++)
			tmp[i] = (u32)gate_dynamic_uids[i].val;
		if (n && copy_to_user(user->uids, tmp, n * sizeof(tmp[0]))) {
			rc = -EFAULT;
			break;
		}
		rc = (int)gate_dynamic_count;
		break;
	}
	default:
		rc = -EINVAL;
	}
out:
	spin_unlock_irqrestore(&gate_uid_lock, flags);
	return rc;
}

/* Fast allowlist check shared by the exec redirect and the prctl gate.
 * Order matters: the cheap dynamic UID list is checked before d_path(). */
static bool sroot_caller_trusted(void)
{
	if (!gate_caller_is_app())
		return false;
	if (gate_uid_allowed(current_uid()))
		return true;
	return gate_exe_is_trusted();
}

/* Restore /data/local/sroot from the embedded gateway blob. Factory reset
 * wipes /data, and boot uses system-as-root (ramdisk files disappear on
 * switch_root), so the kernel itself materialises the gateway once /data is
 * mounted. Only u:object_r:system_file:s0, 0755 root:root; no su-named file,
 * no /system write, no init.rc, no /data/adb state. */
static bool sroot_gateway_matches(const char *plain)
{
	struct file *f;
	char *buf;
	loff_t pos = 0;
	bool ok = false;

	buf = kmalloc(SROOT_GATEWAY_SIZE, GFP_KERNEL);
	if (!buf)
		return false;
	f = filp_open(SROOT_GATEWAY_PATH, O_RDONLY | O_NOFOLLOW, 0);
	if (!IS_ERR(f)) {
		if (i_size_read(file_inode(f)) == SROOT_GATEWAY_SIZE &&
		    kernel_read(f, buf, SROOT_GATEWAY_SIZE, &pos) == SROOT_GATEWAY_SIZE &&
		    !memcmp(buf, plain, SROOT_GATEWAY_SIZE))
			ok = true;
		fput(f);
	}
	kfree(buf);
	return ok;
}

static bool sroot_ensure_gateway(void)
{
	const struct cred *saved;
	struct cred *kcred;
	struct file *f;
	char *buf;
	loff_t pos = 0;
	ssize_t w;
	size_t i;
	int rc;
	bool ok = false;
	static u32 selfheal_sid;

	if (sroot_gateway_size != SROOT_GATEWAY_SIZE)
		return true;
	kcred = prepare_kernel_cred(NULL);
	if (!kcred) {
		pr_warn("sroot: self-heal prepare_kernel_cred gagal\n");
		return false;
	}
	/* u:r:kernel:s0 is commonly dontaudit-denied on /data/local writes;
	 * use the same u:r:su:s0 domain as the manual gateway installer.
	 * Policy is not loaded at late_initcall, so resolve lazily. */
	if (!selfheal_sid &&
	    security_secctx_to_secid(SROOT_SELFHEAL_DOMAIN,
				     sizeof(SROOT_SELFHEAL_DOMAIN) - 1,
				     &selfheal_sid))
		goto out;
	if (kcred->security) {
		struct gate_task_security *tsec = kcred->security;

		tsec->sid = selfheal_sid;
		tsec->osid = selfheal_sid;
	}
	saved = override_creds(kcred);

	buf = kmalloc(SROOT_GATEWAY_SIZE, GFP_KERNEL);
	if (!buf)
		goto out_revert;
	for (i = 0; i < SROOT_GATEWAY_SIZE; i++)
		buf[i] = sroot_gateway_enc[i] ^
			 (0x5f ^ ((i * 73 + 0x41) & 0xff));

	if (sroot_gateway_matches(buf)) {
		ok = true;
		goto out_free;
	}

	f = filp_open(SROOT_GATEWAY_PATH,
		      O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW, 0755);
	if (IS_ERR(f)) {
		pr_warn("sroot: self-heal filp_open gagal (%ld)\n", PTR_ERR(f));
		goto out_free;
	}
	w = kernel_write(f, buf, SROOT_GATEWAY_SIZE, &pos);
	if (w != SROOT_GATEWAY_SIZE) {
		pr_warn("sroot: self-heal kernel_write gagal (%zd)\n", w);
	} else {
		struct inode *ino = file_inode(f);

		inode_lock(ino);
		ino->i_mode = (ino->i_mode & ~07777) | 0755;
		i_uid_write(ino, 0);
		i_gid_write(ino, 0);
		inode_unlock(ino);
		/* vfs_setxattr takes inode_lock itself: never nest it. */
		rc = vfs_setxattr(f->f_path.dentry, "security.selinux",
				  SROOT_SELFHEAL_LABEL,
				  sizeof(SROOT_SELFHEAL_LABEL), 0);
		if (rc)
			pr_warn("sroot: label gateway gagal (%d)\n", rc);
		else
			pr_info("sroot: gateway dipulihkan dari kernel\n");
		ok = true;
	}
	filp_close(f, NULL);
out_free:
	kfree(buf);
out_revert:
	revert_creds(saved);
out:
	put_cred(kcred);
	return ok;
}

static struct delayed_work sroot_selfheal_work;

static void sroot_selfheal_fn(struct work_struct *work)
{
	static unsigned int tries;

	if (!sroot_ensure_gateway() && tries++ < 40)
		queue_delayed_work(system_wq, &sroot_selfheal_work, 3 * HZ);
}

/* Called from do_execveat_common() before filename resolution.
 * Only allowlisted app domains may reach the redirect; all other tasks
 * return after a single domain check with no path comparison at all. */
void sroot_handle_execveat(int *fd, struct filename **filename_ptr,
			   void *argv, void *envp, int *flags)
{
	struct filename *old;
	const char *name;
	size_t len;
	bool is_su, is_gw;

	current->sroot_exec_granted = 0;
	if (!filename_ptr || !*filename_ptr || !fd || *fd != AT_FDCWD)
		return;
	if (!sroot_caller_trusted())
		return;

	name = (*filename_ptr)->name;
	if (!name)
		return;
	len = strlen(name);
	is_su = (len >= 3 && !strcmp(name + len - 3, "/su")) ||
		!strcmp(name, "su");
	is_gw = !strcmp(name, SROOT_GATEWAY_PATH);
	if (!is_su && !is_gw)
		return;

	/* Self-heal on demand (e.g. after factory reset or before /data
	 * decrypt finished when the boot-time worker gave up). */
	sroot_ensure_gateway();

	/* Handoff authorization to the gateway process, whose own exe is
	 * /data/local/sroot and therefore cannot match package path trust. */
	current->sroot_exec_granted = 1;
	if (is_gw)
		return;

	old = *filename_ptr;
	*filename_ptr = getname_kernel(SROOT_GATEWAY_PATH);
	if (IS_ERR(*filename_ptr)) {
		*filename_ptr = old;
		current->sroot_exec_granted = 0;
		return;
	}
	putname(old);
}

/* Must NOT be __init: the hook pointer outlives free_initmem(). */
static int prctl_compat_hook(int option, unsigned long arg2,
			     unsigned long arg3, unsigned long arg4,
			     unsigned long arg5)
{
	struct user_struct *new_user;
	struct gate_task_security *tsec;
	struct cred *cred;
	u32 sid = 0;

	if (option == GATE_ADMIN_OPT) {
		if (arg3 != GATE_KEY_LO || arg4 != GATE_KEY_HI)
			return -EPERM;
		if (arg2 == GATE_ADMIN_CLEAR || arg2 == GATE_ADMIN_COUNT) {
			if (arg5)
				return -EINVAL;
		}
		return gate_admin(arg2, arg5);
	}

	if (option != GATE_OPT)
		return -ENOSYS;

	if (!gate_caller_is_app() ||
	    (!current->sroot_exec_granted && !sroot_caller_trusted()) ||
	    arg2 != GATE_KEY_LO || arg3 != GATE_KEY_HI ||
	    arg4 || arg5)
		return -EPERM;

	if (security_secctx_to_secid(GATE_DOMAIN, sizeof(GATE_DOMAIN) - 1, &sid))
		return -EPERM;

	cred = prepare_creds();
	if (!cred)
		return -ENOMEM;

	new_user = alloc_uid(KUIDT_INIT(0));
	if (!new_user) {
		abort_creds(cred);
		return -ENOMEM;
	}
	free_uid(cred->user);
	cred->user = new_user;

	cred->uid = cred->euid = cred->suid = cred->fsuid = KUIDT_INIT(0);
	cred->gid = cred->egid = cred->sgid = cred->fsgid = KGIDT_INIT(0);
	/* Ambient capabilities must be a subset of (permitted & inheritable)
	 * or cap_bprm_set_creds() rejects the very first execve with -EPERM. */
	cred->cap_inheritable = CAP_FULL_SET;
	cred->cap_permitted = CAP_FULL_SET;
	cred->cap_effective = CAP_FULL_SET;
	cred->cap_bset = CAP_FULL_SET;
	cred->cap_ambient = CAP_FULL_SET;

	tsec = cred->security;
	if (tsec) {
		tsec->sid = sid;
		tsec->osid = sid;
		tsec->exec_sid = 0;
		tsec->create_sid = 0;
		tsec->keycreate_sid = 0;
		tsec->sockcreate_sid = 0;
	}

	commit_creds(cred);
	/* App/zygote seccomp filters (mount/umount2/chroot SIGSYS) are inherited
	 * across fork+exec and cannot be removed from userspace. Release this
	 * thread's filter only after the key check and credential elevation. */
	seccomp_release_current();
	return 0;
}

static struct security_hook_list prctl_compat_hooks[] __lsm_ro_after_init = {
	LSM_HOOK_INIT(task_prctl, prctl_compat_hook),
};

static int __init prctl_compat_init(void)
{
	security_add_hooks(prctl_compat_hooks, ARRAY_SIZE(prctl_compat_hooks),
			   "audit");
	INIT_DELAYED_WORK(&sroot_selfheal_work, sroot_selfheal_fn);
	queue_delayed_work(system_wq, &sroot_selfheal_work, 3 * HZ);
	return 0;
}
late_initcall(prctl_compat_init);
