// SPDX-License-Identifier: GPL-2.0
/*
 * template_mal_shim.c - generic adapter template for the SUSFS MAL
 *
 * Copy this into your manager's source tree (SukiSU-Ultra, APatch, a custom
 * manager, ...) and fill in the three callbacks. This is the entire surface a
 * manager must implement to drive SUSFS - no change to the SUSFS core.
 *
 * SukiSU-Ultra note: it already ships its own SUSFS fork; point the two
 * callbacks at its existing "is this the manager" check and its privileged
 * cred, and set selinux_domain to whatever domain it uses (often "u:r:ksu:s0"
 * for KSU-compatible policy, or its own label).
 *
 * APatch note: APatch has no persistent kernel cred like KSU; return NULL from
 * privileged_cred and set selinux_domain to NULL - path/uid resolution that
 * strictly needs a domain switch will degrade gracefully, everything else
 * works. Gate authorization through APatch's superkey check in authorize().
 *
 * SPDX-FileCopyrightText: 2026 TechExplorera
 */
#include <linux/cred.h>
#include <linux/init.h>
#include <linux/module.h>
#include <linux/susfs_mal.h>

/* ---- 1. identity: is the current task your trusted manager? -------------- */
static bool my_is_current_manager(void)
{
	/* TODO: return your manager's "am I the manager process/domain" check. */
	return false;
}

/* ---- 2. privileged cred for deferred work (optional, may be NULL) -------- */
static const struct cred *my_privileged_cred(void)
{
	/* TODO: return your long-lived privileged cred, or NULL if none. */
	return NULL;
}

/* ---- 3. per-command authorization (optional) ----------------------------- */
static bool my_authorize(unsigned int cmd)
{
	/*
	 * TODO: apply per-command policy if you want it. Return
	 * my_is_current_manager() for the simple "manager may do anything"
	 * behaviour, or drop this callback (set .authorize = NULL) to get that
	 * automatically.
	 */
	return my_is_current_manager();
}

static const struct susfs_manager_ops my_mal_ops = {
	.name		 = "MyManager",       /* TODO: your name */
	.selinux_domain	 = "u:r:ksu:s0",      /* TODO: your domain, or NULL */
	.is_current_manager = my_is_current_manager,
	.privileged_cred = my_privileged_cred,
	.authorize	 = my_authorize,      /* or NULL */
};

static int __init my_mal_shim_init(void)
{
	return susfs_register_manager(&my_mal_ops);
}

static void __exit my_mal_shim_exit(void)
{
	susfs_unregister_manager(&my_mal_ops);
}

/* Use late_initcall for built-in managers; module_init/exit for LKM managers. */
late_initcall(my_mal_shim_init);
/* module_init(my_mal_shim_init); module_exit(my_mal_shim_exit); */
