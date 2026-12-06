// SPDX-License-Identifier: GPL-2.0
/*
 * susfs_cli_example.c - minimal userspace driver for the SUSFS MAL transport.
 *
 * Shows the manager-independent path: open /dev/susfs and ioctl() each command
 * with a pointer to its argument struct. The CMD_SUSFS_* values and the arg
 * structs come from susfs' own userspace headers (ksu_susfs/jni/includes).
 *
 * Build: cc -O2 -o susfs_cli susfs_cli_example.c
 * Run as root (the device is mode 0600).
 */
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>

/* Mirror of a few values from susfs_def.h (keep in sync with the kernel). */
#define CMD_SUSFS_SHOW_VERSION          0x555e1
#define CMD_SUSFS_ADD_SUS_PATH          0x55550

/* Matches struct st_susfs_sus_path in the kernel (pathname + err). */
struct st_susfs_sus_path {
	unsigned long target_ino;
	char target_pathname[256];
	int err;
};

int main(int argc, char **argv)
{
	int fd = open("/dev/susfs", O_RDWR);
	if (fd < 0) {
		perror("open /dev/susfs");
		return 1;
	}

	/* 1) read the SUSFS version string the kernel writes back */
	char version[64] = {0};
	if (ioctl(fd, CMD_SUSFS_SHOW_VERSION, version) == 0)
		printf("susfs version: %s\n", version);
	else
		perror("CMD_SUSFS_SHOW_VERSION");

	/* 2) hide a path, if one was given */
	if (argc > 1) {
		struct st_susfs_sus_path p;
		memset(&p, 0, sizeof(p));
		strncpy(p.target_pathname, argv[1], sizeof(p.target_pathname) - 1);
		if (ioctl(fd, CMD_SUSFS_ADD_SUS_PATH, &p) == 0 && p.err == 0)
			printf("hidden: %s\n", argv[1]);
		else
			fprintf(stderr, "add_sus_path failed (err=%d)\n", p.err);
	}

	close(fd);
	return 0;
}
