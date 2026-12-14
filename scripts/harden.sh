#!/bin/sh
set -eu

# Hide kernel pointers in /proc (kallsyms, modules, stack traces) even from root
sysctl -w kernel.kptr_restrict=2

# Restrict dmesg / kernel ring buffer logs to CAP_SYSLOG only
sysctl -w kernel.dmesg_restrict=1

# Maximize ASLR (Address Space Layout Randomization) entropy for mmap/stack/heap
sysctl -w kernel.randomize_va_space=2

# Disable unprivileged eBPF JIT and harden BPF against JIT spraying
sysctl -w kernel.unprivileged_bpf_disabled=1
sysctl -w net.core.bpf_jit_harden=2

# Restrict perf_event_open to prevent side-channel / cache timing leaks
sysctl -w kernel.perf_event_paranoid=3

# Block ptrace attachment across processes (prevents reading API keys from proxy RAM)
sysctl -w kernel.yama.ptrace_scope=3

# Disable core dumps completely so API keys in proxy RAM are never written to disk/tmpfs
sysctl -w fs.suid_dumpable=0
ulimit -c 0

# Disable kexec (prevents replacing the running kernel in memory)
sysctl -w kernel.kexec_load_disabled=1

# Harden FIFOs and symlinks in world-writable directories
sysctl -w fs.protected_fifos=2
sysctl -w fs.protected_regular=2
sysctl -w fs.protected_symlinks=1
sysctl -w fs.protected_hardlinks=1
