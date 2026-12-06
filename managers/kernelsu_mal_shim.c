// SPDX-License-Identifier: GPL-2.0
/*
 * kernelsu_mal_shim.c - KernelSU adapter for the SUSFS Manager Abstraction Layer
 *
 * Drop this file into the KernelSU source tree (e.g. kernel/) and add it to
 * kernelsu-objs in kernel/Kbuild. It registers KernelSU as the active SUSFS
 * manager, forwarding the three pieces the SUSFS core needs. Nothing else in
 * KernelSU has to change: the old dispatch switch in the syscall handler can
 * either stay (both paths funnel into susfs_dispatch_cmd) or be deleted in
 * favour of the /dev/susfs transport.
 *
 * SPDX-FileCopyrightText: 2026 TechExplorera
 */
#include <linux/cred.h>
#include <linux/init.h>
#include <linux/module.h>
#include <linux/susfs_mal.h>

/* Provided by the KernelSU / SUSFS core (same symbols the core used before). */
extern bool susfs_is_current_ksu_domain(void);
extern struct cred *ksu_cred;

static bool ksu_mal_is_current_manager(void)
{
	return susfs_is_current_ksu_domain();
}

static const struct cred *ksu_mal_privileged_cred(void)
{
	return ksu_cred;
}

static const struct susfs_manager_ops ksu_mal_ops = {
	.name		 = "KernelSU",
	.selinux_domain	 = "u:r:ksu:s0",
	.is_current_manager = ksu_mal_is_current_manager,
	.privileged_cred = ksu_mal_privileged_cred,
	.authorize	 = NULL,	/* fall back to is_current_manager() */
};

static int __init ksu_mal_shim_init(void)
{
	return susfs_register_manager(&ksu_mal_ops);
}

/*
 * KernelSU is built-in, so a plain initcall is enough. If you ever build it as
 * a module, convert these to module_init/module_exit and call
 * susfs_unregister_manager(&ksu_mal_ops) on exit.
 */
late_initcall(ksu_mal_shim_init);
