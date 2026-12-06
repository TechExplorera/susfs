/* SPDX-License-Identifier: GPL-2.0 */
/*
 * susfs_mal.h - SUSFS Manager Abstraction Layer
 *
 * Alternative integration mechanism for SUSFS.
 *
 * The upstream SUSFS core is hard-wired to KernelSU: it references the
 * symbols `ksu_cred` and `susfs_is_current_ksu_domain()` directly, the
 * SELinux domain string "u:r:ksu:s0" is hard-coded, and the command
 * dispatch switch lives inside KernelSU's own syscall handler.
 *
 * This layer removes that coupling. The SUSFS core talks to whatever root
 * manager is present through a small, stable ops vtable, and SUSFS owns its
 * own transport (a character device) so it keeps working even with a manager
 * that does not forward a channel to it. Any compatible manager (KernelSU,
 * SukiSU-Ultra, APatch, ...) registers a ~20-line shim; with no manager at
 * all, an optional capability-gated standalone fallback is available.
 *
 * SPDX-FileCopyrightText: 2026 TechExplorera
 */
#ifndef _LINUX_SUSFS_MAL_H
#define _LINUX_SUSFS_MAL_H

#include <linux/cred.h>
#include <linux/types.h>

#define SUSFS_MAL_VERSION "1.0.0"

/*
 * struct susfs_manager_ops - contract a root manager implements to drive SUSFS.
 *
 * All callbacks run in the context of the calling (userspace-triggered) task
 * unless stated otherwise. Keep them lock-free and non-sleeping where possible;
 * they may be called from syscall and ioctl paths.
 *
 * @name:           human-readable manager name, e.g. "KernelSU". Used in logs.
 * @selinux_domain: SELinux context SUSFS must transition to when it has to
 *                  resolve app-private paths/uids despite SELinux (e.g.
 *                  "u:r:ksu:s0"). NULL means "do not switch domain" - features
 *                  that strictly need it will degrade gracefully.
 * @is_current_manager: REQUIRED. Returns true iff the *current* task is the
 *                  trusted manager process/domain. This is the identity gate
 *                  that replaces susfs_is_current_ksu_domain().
 * @privileged_cred: Returns a long-lived privileged credential to override to
 *                  for deferred/kthread work (replaces the old `ksu_cred`).
 *                  May be NULL; callers already guard against NULL.
 * @authorize:      Optional. Returns true if @cmd may be issued by the current
 *                  caller right now. If NULL, authorization falls back to
 *                  is_current_manager(). Lets a manager apply per-command
 *                  policy without touching the SUSFS core.
 */
struct susfs_manager_ops {
	const char *name;
	const char *selinux_domain;
	bool (*is_current_manager)(void);
	const struct cred *(*privileged_cred)(void);
	bool (*authorize)(unsigned int cmd);
};

/*
 * Registration. A manager module/shim calls susfs_register_manager() from its
 * init path and susfs_unregister_manager() on teardown. Only one manager may
 * be active at a time; registering a second one while one is active returns
 * -EBUSY. ops must stay valid until unregister returns.
 */
int  susfs_register_manager(const struct susfs_manager_ops *ops);
void susfs_unregister_manager(const struct susfs_manager_ops *ops);

/*
 * Accessors used by the SUSFS core. These are the drop-in replacements for the
 * old KernelSU-specific symbols:
 *
 *   susfs_is_current_ksu_domain()  ->  susfs_manager_is_current()
 *   ksu_cred                       ->  susfs_manager_cred()
 *   "u:r:ksu:s0" (literal)         ->  susfs_manager_domain()
 */
bool               susfs_manager_is_current(void);
const struct cred *susfs_manager_cred(void);
const char        *susfs_manager_domain(void);
bool               susfs_manager_authorize(unsigned int cmd);

/*
 * susfs_dispatch_cmd - manager-neutral command router.
 *
 * @cmd:        one of the CMD_SUSFS_* values (see susfs_def.h).
 * @user_info:  points at the userspace pointer to the command's argument
 *              struct, i.e. (*user_info) is the __user struct pointer the
 *              feature handler will copy_from_user() from. This matches the
 *              existing "void __user **user_info" convention of the core.
 *
 * Any transport (a manager's own channel, or the built-in /dev/susfs ioctl)
 * funnels into this one function, so the authorization and routing live in
 * exactly one place instead of being duplicated inside each manager.
 *
 * Returns 0 on a recognised command (the handler reports its own result via
 * the user struct's .err field), -EPERM if not authorized, -EINVAL on an
 * unknown command.
 */
int susfs_dispatch_cmd(unsigned int cmd, void __user **user_info);

/* Set up the built-in /dev/susfs transport. Safe to call once, idempotent. */
int susfs_mal_init(void);

#endif /* _LINUX_SUSFS_MAL_H */
