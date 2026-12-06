# SUSFS-MAL — Manager Abstraction Layer

An **alternative integration mechanism for SUSFS** that decouples it from any
single root manager. SUSFS keeps all its hiding features; what changes is *how*
it plugs into the system.

## Why

Upstream SUSFS is welded to KernelSU:

- it calls `ksu_cred` and `susfs_is_current_ksu_domain()` directly,
- the SELinux domain `u:r:ksu:s0` is hard-coded (twice),
- the command dispatch `switch` lives *inside* KernelSU's syscall handler.

So SUSFS only works where KernelSU (or a fork that reimplements those symbols)
is present, and each manager re-copies the dispatch glue.

## What this does

A thin layer (`fs/susfs_mal.c` + `include/linux/susfs_mal.h`) with three parts:

1. **Abstraction** — `struct susfs_manager_ops`. The core calls
   `susfs_manager_is_current()`, `susfs_manager_cred()`,
   `susfs_manager_domain()` instead of the `ksu_*` symbols. The decoupling
   patch (`patches/60_susfs_mal_decouple.patch`) rewrites the 6 touchpoints in
   `fs/susfs.c`.
2. **Own transport** — a root-only char device `/dev/susfs`. Userspace can
   drive every command by `ioctl` even if the manager never forwards a channel.
   All commands funnel into one router, `susfs_dispatch_cmd()`.
3. **Pluggable managers** — each manager registers a ~20-line shim
   (`managers/`). KernelSU shim is ready; a template covers SukiSU-Ultra,
   APatch and custom managers. With no manager, an optional
   `CONFIG_SUSFS_MAL_STANDALONE` capability gate lets a root daemon drive it.

```
 userspace tool ──ioctl──> /dev/susfs ─┐
 manager channel ──────────────────────┤──> susfs_dispatch_cmd(cmd, arg)
                                        │        │ authorize via MAL
                                        │        v
                                        └──> susfs_<feature>()  (core, unchanged
                                                 logic; ksu_* refs removed)
```

## Layout

| Path | Role |
|------|------|
| `include/linux/susfs_mal.h` | public interface (ops, accessors, dispatcher) |
| `fs/susfs_mal.c` | registry, default/standalone policy, dispatcher, `/dev/susfs` |
| `patches/60_susfs_mal_decouple.patch` | rewrites the 6 manager touchpoints in `fs/susfs.c` |
| `patches/61_susfs_mal_kbuild.patch` | builds `susfs_mal.o` |
| `patches/susfs_mal.Kconfig.snippet` | optional `CONFIG_SUSFS_MAL_STANDALONE` |
| `managers/kernelsu_mal_shim.c` | ready KernelSU adapter |
| `managers/template_mal_shim.c` | adapter template for any other manager |
| `userspace/` | `/dev/susfs` usage + example client |

## Integration (GKI pipeline)

Apply **after** the stock SUSFS patches (`50_add_susfs_*` and the manager's
`10_enable_susfs_*`). Let `$MAL` be a checkout of this repo and run from the
kernel source root, with susfs already patched in:

```bash
cp "$MAL/include/linux/susfs_mal.h"  include/linux/
cp "$MAL/fs/susfs_mal.c"             fs/
patch -p1 < "$MAL/patches/60_susfs_mal_decouple.patch"
patch -p1 < "$MAL/patches/61_susfs_mal_kbuild.patch"
# KernelSU: add the shim
cp "$MAL/managers/kernelsu_mal_shim.c" kernel/
#   then add to kernel/Kbuild:  kernelsu-objs += kernelsu_mal_shim.o
# optional manager-less mode: append patches/susfs_mal.Kconfig.snippet to kernel/Kconfig
```

## Status / verification

Written against the real SUSFS source (`gki-android14-6.1`,
`susfs4ksu` upstream). Verified here:

- `60_susfs_mal_decouple.patch` **applies cleanly** to the pristine `fs/susfs.c`
  and reproduces the intended edits (6 touchpoints, 0 behaviour change to the
  hiding logic — only the manager coupling is routed through the MAL).
- all 16 feature handlers called by `susfs_dispatch_cmd()` match prototypes in
  `include/linux/susfs.h`.

**Not** compiled here — a full build needs the GKI tree + AOSP clang toolchain.
Build it with your existing `build-susfs-gki` CI (add the 4 steps above). I have
not run that build, so treat first boot as the real test: check `dmesg` for
`susfs_mal: transport ready` and `manager registered: KernelSU`.
