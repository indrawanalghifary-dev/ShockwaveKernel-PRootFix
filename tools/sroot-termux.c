#define _GNU_SOURCE
#include <errno.h>
#include <limits.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

/*
 * Scoped root helper for dev.omalauncher and com.termux.
 * Calls the kernel prctl gate; on success execs the requested command or
 * /system/bin/sh with full root credentials and the stock u:r:su:s0 domain.
 *
 * "--admin" manages the kernel's temporary (reboot-cleared) UID allowlist:
 *   sroot --admin add <uid>
 *   sroot --admin del <uid>
 *   sroot --admin clear
 *   sroot --admin count
 *   sroot --admin list      (prints one allowed UID per line)
 * The admin prctl only accepts a task already elevated through the gate.
 */
#define GATE_OPT        0x3F91A7C2UL
#define GATE_ADMIN_OPT  0x3F91A7C3UL
#define GATE_KEY_LO     0x109B0276UL
#define GATE_KEY_HI     0x5F41D287UL

#define GATE_ADMIN_ADD   1UL
#define GATE_ADMIN_DEL   2UL
#define GATE_ADMIN_CLEAR 3UL
#define GATE_ADMIN_COUNT 4UL
#define GATE_ADMIN_LIST  5UL
#define GATE_MAX_DYNAMIC_UIDS 16

struct gate_admin_list {
	uint32_t cap;
	uint32_t uids[GATE_MAX_DYNAMIC_UIDS];
};

static void usage(void)
{
	fprintf(stderr,
		"Usage: sroot [command [args...]]\n"
		"       sroot --admin add|del <uid>\n"
		"       sroot --admin clear|count|list\n"
		"       sroot --help\n"
		"\n"
		"No arguments: start /system/bin/sh as root (u:r:su:s0).\n"
		"--admin: manage the temporary (reboot-cleared) UID allowlist;\n"
		"         only callable after elevation through the kernel gate.\n");
}

static int gate_elevate(void)
{
	long rc = syscall(SYS_prctl, GATE_OPT, GATE_KEY_LO,
			  GATE_KEY_HI, 0UL, 0UL);
	if (rc != 0) {
		fprintf(stderr, "sroot: prctl gate failed: %s\n", strerror(errno));
		return -1;
	}
	if (getuid() != 0 || geteuid() != 0) {
		fprintf(stderr, "sroot: uid not elevated (%u/%u)\n",
			getuid(), geteuid());
		return -1;
	}
	return 0;
}

static int gate_admin(int argc, char **argv)
{
	unsigned long op;
	unsigned long uid = 0;
	struct gate_admin_list list;
	char *end;
	long rc;

	if (argc < 3) {
		usage();
		return 2;
	}
	if (!strcmp(argv[2], "add") || !strcmp(argv[2], "del")) {
		if (argc != 4) {
			fprintf(stderr, "sroot: %s needs exactly one <uid>\n", argv[2]);
			return 2;
		}
		op = !strcmp(argv[2], "add") ? GATE_ADMIN_ADD : GATE_ADMIN_DEL;
		errno = 0;
		uid = strtoul(argv[3], &end, 0);
		if (errno || *end || end == argv[3] || uid > UINT32_MAX) {
			fprintf(stderr, "sroot: invalid uid '%s'\n", argv[3]);
			return 2;
		}
	} else if (!strcmp(argv[2], "clear")) {
		if (argc != 3)
			return 2;
		op = GATE_ADMIN_CLEAR;
	} else if (!strcmp(argv[2], "count")) {
		if (argc != 3)
			return 2;
		op = GATE_ADMIN_COUNT;
	} else if (!strcmp(argv[2], "list")) {
		if (argc != 3)
			return 2;
		op = GATE_ADMIN_LIST;
		memset(&list, 0, sizeof(list));
		list.cap = GATE_MAX_DYNAMIC_UIDS;
		uid = (unsigned long)(uintptr_t)&list;
	} else {
		fprintf(stderr, "sroot: unknown admin op '%s'\n", argv[2]);
		return 2;
	}

	rc = syscall(SYS_prctl, GATE_ADMIN_OPT, op, GATE_KEY_LO,
		     GATE_KEY_HI, uid);
	if (rc < 0) {
		fprintf(stderr, "sroot: admin %s failed: %s\n",
			argv[2], strerror(errno));
		return 1;
	}
	if (op == GATE_ADMIN_COUNT)
		printf("%ld\n", rc);
	else if (op == GATE_ADMIN_LIST) {
		unsigned int i, n = rc < GATE_MAX_DYNAMIC_UIDS ? (unsigned int)rc
							    : GATE_MAX_DYNAMIC_UIDS;
		for (i = 0; i < n; i++)
			printf("%u\n", list.uids[i]);
	} else
		printf("sroot: admin %s ok (rc=%ld)\n", argv[2], rc);
	return 0;
}

int main(int argc, char **argv)
{
	if (argc > 1 && (!strcmp(argv[1], "--help") || !strcmp(argv[1], "-h"))) {
		usage();
		return 0;
	}

	if (gate_elevate())
		return 1;

	if (argc > 1 && !strcmp(argv[1], "--admin"))
		return gate_admin(argc, argv);

	if (argc > 1)
		execvp(argv[1], argv + 1);
	else
		execl("/system/bin/sh", "sh", NULL);

	fprintf(stderr, "sroot: exec failed: %s\n", strerror(errno));
	return 127;
}
