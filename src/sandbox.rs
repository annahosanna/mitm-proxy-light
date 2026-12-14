use crate::config::BoxError;
use landlock::{
    Access, AccessFs, AccessNet, NetPort, Ruleset, RulesetAttr, RulesetCreatedAttr, ABI,
};
use seccompiler::{BpfProgram, SeccompAction, SeccompFilter, TargetArch};
use socket2::{Domain, Protocol as SockProtocol, Socket, Type};
use std::net::SocketAddr;
use tokio::net::TcpListener;

pub const UNBOUND_DOT_PORT: u16 = 1853;

pub fn bind_pinned_interface(
    addr: SocketAddr,
    iface: &str,
    backlog: i32,
) -> Result<TcpListener, BoxError> {
    if addr.ip().is_unspecified() {
        return Err(format!("Refusing wildcard bind address {addr}; specify a concrete IP").into());
    }
    if addr.port() < 1024 {
        return Err(format!(
            "Refusing privileged port {} (< 1024); use unprivileged port",
            addr.port()
        )
        .into());
    }
    if iface.is_empty() || iface.len() >= libc::IFNAMSIZ {
        return Err(format!("Invalid interface name: {iface}").into());
    }

    let domain = if addr.is_ipv4() {
        Domain::IPV4
    } else {
        Domain::IPV6
    };
    let socket = Socket::new(domain, Type::STREAM, Some(SockProtocol::TCP))?;
    socket.set_reuse_address(true)?;
    if addr.is_ipv6() {
        socket.set_only_v6(true)?;
    }
    socket.bind_device(Some(iface.as_bytes()))?;
    socket.set_nonblocking(true)?;
    socket.bind(&addr.into())?;
    socket.listen(backlog)?;
    Ok(TcpListener::from_std(socket.into())?)
}

pub fn lockdown_sandbox(bound_ports: &[u16], log_only: bool) -> Result<(), BoxError> {
    let abi = ABI::V5;
    let mut ruleset = Ruleset::default()
        .handle_access(AccessFs::from_all(abi))?
        .handle_access(AccessNet::BindTcp)?
        .handle_access(AccessNet::ConnectTcp)?
        .create()?
        .add_rule(NetPort::new(UNBOUND_DOT_PORT, AccessNet::ConnectTcp))?
        .add_rule(NetPort::new(443, AccessNet::ConnectTcp))?;

    for &port in bound_ports {
        ruleset = ruleset.add_rule(NetPort::new(port, AccessNet::BindTcp))?;
    }
    ruleset.restrict_self()?;

    let syscalls = [
        libc::SYS_read,
        libc::SYS_write,
        libc::SYS_writev,
        libc::SYS_close,
        libc::SYS_fcntl,
        libc::SYS_ioctl,
        libc::SYS_dup,
        libc::SYS_dup3,
        libc::SYS_epoll_create1,
        libc::SYS_epoll_ctl,
        libc::SYS_epoll_pwait,
        libc::SYS_eventfd2,
        libc::SYS_socket,
        libc::SYS_connect,
        libc::SYS_accept4,
        libc::SYS_getsockname,
        libc::SYS_getpeername,
        libc::SYS_setsockopt,
        libc::SYS_getsockopt,
        libc::SYS_sendto,
        libc::SYS_recvfrom,
        libc::SYS_sendmsg,
        libc::SYS_recvmsg,
        libc::SYS_shutdown,
        libc::SYS_mmap,
        libc::SYS_munmap,
        libc::SYS_mprotect,
        libc::SYS_mremap,
        libc::SYS_madvise,
        libc::SYS_brk,
        libc::SYS_rt_sigaction,
        libc::SYS_rt_sigprocmask,
        libc::SYS_rt_sigreturn,
        libc::SYS_sigaltstack,
        libc::SYS_clone,
        libc::SYS_set_tid_address,
        libc::SYS_set_robust_list,
        libc::SYS_futex,
        libc::SYS_clock_gettime,
        libc::SYS_clock_nanosleep,
        libc::SYS_nanosleep,
        libc::SYS_sched_yield,
        libc::SYS_getrandom,
        libc::SYS_exit,
        libc::SYS_exit_group,
    ];
    let rules = syscalls.into_iter().map(|s| (s, vec![])).collect();
    let arch = if cfg!(target_arch = "aarch64") {
        TargetArch::aarch64
    } else {
        TargetArch::x86_64
    };
    let default_action = if log_only {
        SeccompAction::Log
    } else {
        SeccompAction::KillProcess
    };

    let bpf: BpfProgram =
        SeccompFilter::new(rules, default_action, SeccompAction::Allow, arch)?.try_into()?;
    seccompiler::apply_filter_all_threads(&bpf)?;
    Ok(())
}
