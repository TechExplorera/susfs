// SPDX-License-Identifier: GPL-2.0
/*
 * susfs_mal.c - SUSFS Manager Abstraction Layer (implementation)
 *
 * Decouples the SUSFS core from any specific root manager and gives SUSFS its
 * own userspace transport. See susfs_mal.h for the design rationale.
 *
 * SPDX-FileCopyrightText: 2026 TechExplorera
 */
#include <linux/capability.h>
#include <linux/compat.h>
#include <linux/cred.h>
#include <linux/errno.h>
#include <linux/fs.h>
#include <linux/miscdevice.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/pid_namespace.h>
#include <linux/printk.h>
#include <linux/rcupdate.h>
#include <linux/sched.h>
#include <linux/uaccess.h>
#include <linux/user_namespace.h>

#include <linux/susfs.h>      /* feature handler prototypes */
#include <linux/susfs_def.h>  /* CMD_SUSFS_* */
#include <linux/susfs_mal.h>

#define MAL_LOG(fmt, ...) pr_info("susfs_mal: " fmt, ##__VA_ARGS__)
#define MAL_ERR(fmt, ...) pr_err("susfs_mal: " fmt, ##__VA_ARGS__)

/* -------------------------------------------------------------------------
 * Manager registry
 *
 * At most one manager is active. Reads are on the command hot paths, so the
 * pointer is RCU-protected; unregister synchronises before returning so the
 * caller may free its ops afterwards.
 * ------------------------------------------------------------------------- */
static const struct susfs_manager_ops __rcu *susfs_mgr;
static DEFINE_MUTEX(susfs_mgr_lock);

int susfs_register_manager(const struct susfs_manager_ops *ops)
{
	if (!ops || !ops->is_current_manager) {
		MAL_ERR("register rejected: ops or is_current_manager is NULL\n");
		return -EINVAL;
	}

	mutex_lock(&susfs_mgr_lock);
	if (rcu_access_pointer(susfs_mgr)) {
		mutex_unlock(&susfs_mgr_lock);
		MAL_ERR("register rejected: manager '%s' already active\n",
			rcu_dereference_protected(susfs_mgr,
				lockdep_is_held(&susfs_mgr_lock))->name);
		return -EBUSY;
	}
	rcu_assign_pointer(susfs_mgr, ops);
	mutex_unlock(&susfs_mgr_lock);

	MAL_LOG("manager registered: %s (domain=%s)\n",
		ops->name ? ops->name : "?",
		ops->selinux_domain ? ops->selinux_domain : "<none>");
	return 0;
}
EXPORT_SYMBOL(susfs_register_manager);

void susfs_unregister_manager(const struct susfs_manager_ops *ops)
{
	mutex_lock(&susfs_mgr_lock);
	if (rcu_access_pointer(susfs_mgr) == ops) {
		rcu_assign_pointer(susfs_mgr, NULL);
		mutex_unlock(&susfs_mgr_lock);
		synchronize_rcu();
		MAL_LOG("manager unregistered: %s\n",
			ops && ops->name ? ops->name : "?");
		return;
	}
	mutex_unlock(&susfs_mgr_lock);
}
EXPORT_SYMBOL(susfs_unregister_manager);

/* -------------------------------------------------------------------------
 * Standalone (no-manager) fallback policy
 *
 * When no manager is registered the layer can still be driven by a trusted
 * root daemon if CONFIG_SUSFS_MAL_STANDALONE is set. The gate is deliberately
 * strict: full CAP_SYS_ADMIN in the initial user namespace, inside the initial
 * PID namespace. Without the config, no command is accepted manager-less.
 * ------------------------------------------------------------------------- */
static bool susfs_standalone_authorized(void)
{
#ifdef CONFIG_SUSFS_MAL_STANDALONE
	if (current_user_ns() != &init_user_ns)
		return false;
	if (task_active_pid_ns(current) != &init_pid_ns)
		return false;
	return capable(CAP_SYS_ADMIN);
#else
	return false;
#endif
}

/* -------------------------------------------------------------------------
 * Accessors used by the SUSFS core (drop-in for the old ksu_* symbols)
 * ------------------------------------------------------------------------- */
bool susfs_manager_is_current(void)
{
	const struct susfs_manager_ops *ops;
	bool ret = false;

	rcu_read_lock();
	ops = rcu_dereference(susfs_mgr);
	if (ops && ops->is_current_manager)
		ret = ops->is_current_manager();
	rcu_read_unlock();
	return ret;
}
EXPORT_SYMBOL(susfs_manager_is_current);

const struct cred *susfs_manager_cred(void)
{
	const struct susfs_manager_ops *ops;
	const struct cred *cred = NULL;

	rcu_read_lock();
	ops = rcu_dereference(susfs_mgr);
	if (ops && ops->privileged_cred)
		cred = ops->privileged_cred();
	rcu_read_unlock();
	return cred;
}
EXPORT_SYMBOL(susfs_manager_cred);

const char *susfs_manager_domain(void)
{
	const struct susfs_manager_ops *ops;
	const char *dom = NULL;

	rcu_read_lock();
	ops = rcu_dereference(susfs_mgr);
	if (ops)
		dom = ops->selinux_domain;
	rcu_read_unlock();
	return dom;
}
EXPORT_SYMBOL(susfs_manager_domain);

bool susfs_manager_authorize(unsigned int cmd)
{
	const struct susfs_manager_ops *ops;
	bool ret;

	rcu_read_lock();
	ops = rcu_dereference(susfs_mgr);
	if (ops) {
		if (ops->authorize)
			ret = ops->authorize(cmd);
		else
			ret = ops->is_current_manager();
	} else {
		ret = susfs_standalone_authorized();
	}
	rcu_read_unlock();
	return ret;
}
EXPORT_SYMBOL(susfs_manager_authorize);

/* -------------------------------------------------------------------------
 * Manager-neutral command dispatcher
 *
 * Mirrors the command set previously embedded in KernelSU's handler, guarded
 * by the same CONFIG_KSU_SUSFS_* options so behaviour is identical. The only
 * difference is that authorization now goes through the abstraction layer.
 * ------------------------------------------------------------------------- */
int susfs_dispatch_cmd(unsigned int cmd, void __user **user_info)
{
	if (!susfs_manager_authorize(cmd)) {
		pr_err_ratelimited("susfs_mal: unauthorized cmd 0x%x from uid %u pid %d\n",
				   cmd, current_uid().val, current->pid);
		return -EPERM;
	}

	switch (cmd) {
#ifdef CONFIG_KSU_SUSFS_SUS_PATH
	case CMD_SUSFS_ADD_SUS_PATH:
		susfs_add_sus_path(user_info);
		return 0;
	case CMD_SUSFS_ADD_SUS_PATH_LOOP:
		susfs_add_sus_path_loop(user_info);
		return 0;
	case CMD_SUSFS_SET_SUS_PATH_UID_FILTER:
		susfs_set_sus_path_uid_filter(user_info);
		return 0;
#endif
#ifdef CONFIG_KSU_SUSFS_SUS_MOUNT
	case CMD_SUSFS_HIDE_SUS_MNTS_FOR_NON_SU_PROCS:
		susfs_set_hide_sus_mnts_for_non_su_procs(user_info);
		return 0;
#endif
#ifdef CONFIG_KSU_SUSFS_SUS_KSTAT
	case CMD_SUSFS_ADD_SUS_KSTAT:
		susfs_add_sus_kstat(user_info);
		return 0;
	case CMD_SUSFS_UPDATE_SUS_KSTAT:
		susfs_update_sus_kstat(user_info);
		return 0;
	case CMD_SUSFS_ADD_SUS_KSTAT_STATICALLY:
		susfs_add_sus_kstat(user_info);
		return 0;
#endif
#ifdef CONFIG_KSU_SUSFS_SPOOF_UNAME
	case CMD_SUSFS_SET_UNAME:
		susfs_set_uname(user_info);
		return 0;
#endif
#ifdef CONFIG_KSU_SUSFS_ENABLE_LOG
	case CMD_SUSFS_ENABLE_LOG:
		susfs_enable_log(user_info);
		return 0;
#endif
#ifdef CONFIG_KSU_SUSFS_SPOOF_CMDLINE_OR_BOOTCONFIG
	case CMD_SUSFS_SET_CMDLINE_OR_BOOTCONFIG:
		susfs_set_cmdline_or_bootconfig(user_info);
		return 0;
#endif
#ifdef CONFIG_KSU_SUSFS_OPEN_REDIRECT
	case CMD_SUSFS_ADD_OPEN_REDIRECT:
		susfs_add_open_redirect(user_info);
		return 0;
#endif
#ifdef CONFIG_KSU_SUSFS_SUS_MAP
	case CMD_SUSFS_ADD_SUS_MAP:
		susfs_add_sus_map(user_info);
		return 0;
#endif
#ifdef CONFIG_KSU_SUSFS_PRIORITY_UID_FILTER
	case CMD_SUSFS_SET_PRIORITY_UID_FILTER:
		susfs_set_priority_uid_filter(user_info);
		return 0;
#endif
	case CMD_SUSFS_ENABLE_AVC_LOG_SPOOFING:
		susfs_set_avc_log_spoofing(user_info);
		return 0;
	case CMD_SUSFS_SHOW_ENABLED_FEATURES:
		susfs_get_enabled_features(user_info);
		return 0;
	case CMD_SUSFS_SHOW_VARIANT:
		susfs_show_variant(user_info);
		return 0;
	case CMD_SUSFS_SHOW_VERSION:
		susfs_show_version(user_info);
		return 0;
	default:
		return -EINVAL;
	}
}
EXPORT_SYMBOL(susfs_dispatch_cmd);

/* -------------------------------------------------------------------------
 * Built-in transport: /dev/susfs
 *
 * This is what makes the layer manager-independent. Even if the active manager
 * never forwards a channel to SUSFS, userspace can drive every command through
 * this device. The node is created mode 0600 (root only) and every ioctl still
 * passes through susfs_manager_authorize().
 *
 * Userspace contract:
 *   fd = open("/dev/susfs", O_RDWR);
 *   ioctl(fd, CMD_SUSFS_xxx, &arg_struct);
 * where ioctl's 3rd argument is the userspace pointer to the command's
 * argument struct (the same struct the KernelSU path passed via *user_info).
 * ------------------------------------------------------------------------- */
static long susfs_mal_ioctl(struct file *filp, unsigned int cmd,
			    unsigned long arg)
{
	void __user *uptr = (void __user *)arg;

	/* (*user_info) must be the user struct pointer; pass its address. */
	return susfs_dispatch_cmd(cmd, &uptr);
}

#ifdef CONFIG_COMPAT
static long susfs_mal_compat_ioctl(struct file *filp, unsigned int cmd,
				   unsigned long arg)
{
	return susfs_mal_ioctl(filp, cmd, (unsigned long)compat_ptr(arg));
}
#endif

static const struct file_operations susfs_mal_fops = {
	.owner		= THIS_MODULE,
	.unlocked_ioctl	= susfs_mal_ioctl,
#ifdef CONFIG_COMPAT
	.compat_ioctl	= susfs_mal_compat_ioctl,
#endif
	/* ioctl-only device: no .llseek on purpose (no_llseek was removed in 6.12) */
};

static struct miscdevice susfs_mal_dev = {
	.minor	= MISC_DYNAMIC_MINOR,
	.name	= "susfs",
	.fops	= &susfs_mal_fops,
	.mode	= 0600,
};

static bool susfs_mal_dev_ready;

int susfs_mal_init(void)
{
	int ret;

	if (susfs_mal_dev_ready)
		return 0;

	ret = misc_register(&susfs_mal_dev);
	if (ret) {
		MAL_ERR("failed to register /dev/susfs: %d\n", ret);
		return ret;
	}
	susfs_mal_dev_ready = true;
	MAL_LOG("transport ready (/dev/susfs), MAL version %s\n",
		SUSFS_MAL_VERSION);
	return 0;
}
EXPORT_SYMBOL(susfs_mal_init);

static int __init susfs_mal_initcall(void)
{
	return susfs_mal_init();
}
late_initcall(susfs_mal_initcall);
