"""Formal TCB boundary specifications for Darwin/Linux thin OS shims."""

from spec_api import ProofSpec, register_spec

_SHIMS = {
    "mako_os_write": ("write",),
    "mako_os_read": ("read",),
    "mako_os_exit": ("exit",),
    "mako_os_clock_ns": ("clock_gettime_nsec_np",),
    "mako_os_mmap": ("mmap",),
    "mako_os_munmap": ("munmap",),
    "mako_os_socket": ("socket",),
    "mako_os_bind": ("bind",),
    "mako_os_listen": ("listen",),
    "mako_os_accept": ("accept",),
    "mako_os_connect": ("connect",),
    "mako_os_setsockopt": ("setsockopt",),
    "mako_os_fcntl": ("fcntl",),
    "mako_os_close": ("close",),
    "mako_os_kqueue": ("kqueue",),
    "mako_os_kevent": ("kevent",),
    "mako_os_sendto": ("sendto",),
    "mako_os_recvfrom": ("recvfrom",),
    "mako_os_getsockname": ("getsockname",),
    "mako_os_unlink": ("unlink",),
}

for _fn, _targets in _SHIMS.items():
    register_spec(
        ProofSpec(
            name=_fn,
            os_boundary_shim=True,
            expected_shim_targets=_targets,
        )
    )
