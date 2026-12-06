# SUSFS-MAL manager shims

A manager becomes the active SUSFS driver by registering a
`struct susfs_manager_ops` (see `include/linux/susfs_mal.h`). That is the whole
contract — the SUSFS core no longer references any manager symbol directly.

## KernelSU
`kernelsu_mal_shim.c` is ready to use. Copy it into the KernelSU source tree
and add it to `kernelsu-objs` in `kernel/Kbuild`:

```make
kernelsu-objs += kernelsu_mal_shim.o
```

It forwards KernelSU's existing `susfs_is_current_ksu_domain()` and `ksu_cred`,
with domain `u:r:ksu:s0`. You may then delete the SUSFS `case` block from
KernelSU's syscall handler (userspace reaches SUSFS via `/dev/susfs`), or keep
it — both paths funnel into `susfs_dispatch_cmd()`, so they cannot diverge.

## SukiSU-Ultra / APatch / custom
Copy `template_mal_shim.c`, fill the three callbacks, build it with your
manager. See the header comments for the APatch (no persistent cred) and
SukiSU (KSU-compatible) notes.

## No manager
Set `CONFIG_SUSFS_MAL_STANDALONE=y` (see `../patches/susfs_mal.Kconfig.snippet`)
to let a `CAP_SYS_ADMIN` root daemon drive SUSFS through `/dev/susfs` with no
manager registered at all.
