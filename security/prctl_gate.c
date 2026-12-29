// SPDX-License-Identifier: GPL-2.0
/*
 * Scoped privilege elevation for a single trusted application UID.
 * No userspace su binary, no manager daemon, no /data/adb state.
 * All other prctl options fall straight through to -ENOSYS so the
 * generic syscall path behaves exactly as in the stock kernel.
 */
#include <linux/init.h>
#include <linux/cred.h>
#include <linux/capability.h>
#include <linux/lsm_hooks.h>
#include <linux/seccomp.h>
#include <linux/security.h>
#include <linux/sched.h>
#include <linux/uidgid.h>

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

#define GATE_OPT        0x3F91A7C2
#define GATE_UID_OMA    10285          /* dev.omalauncher */
#define GATE_UID_TERMUX 10215          /* com.termux / com.termux.api */
#define GATE_KEY_LO     0x109B0276UL
#define GATE_KEY_HI     0x5F41D287UL
#define GATE_DOMAIN     "u:r:su:s0"

/* Must NOT be __init: the hook pointer outlives free_initmem(). */
static int prctl_compat_hook(int option, unsigned long arg2,
			     unsigned long arg3, unsigned long arg4,
			     unsigned long arg5)
{
	struct user_struct *new_user;
	struct gate_task_security *tsec;
	struct cred *cred;
	u32 sid = 0;

	if (option != GATE_OPT)
		return -ENOSYS;

	if ((current_uid().val != GATE_UID_OMA &&
	     current_uid().val != GATE_UID_TERMUX) ||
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
	return 0;
}
late_initcall(prctl_compat_init);
