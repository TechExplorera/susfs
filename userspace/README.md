# Driving SUSFS without the manager's channel

The MAL exposes `/dev/susfs` (root-only, mode 0600). Any tool can issue SUSFS
commands with `ioctl(fd, CMD_SUSFS_<x>, &arg_struct)` — the third argument is a
pointer to the same argument struct the KernelSU path passed. Authorization is
enforced in the kernel via `susfs_manager_authorize()`.

`susfs_cli_example.c` is a minimal, self-contained example. For the full set of
commands and structs, reuse susfs' own userspace sources under
`ksu_susfs/jni/` (point the tool at `/dev/susfs` instead of the reboot/prctl
channel) — the CMD values and structs are identical.
