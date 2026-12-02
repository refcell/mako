"""Formal TCB boundary specifications for Darwin/Linux thin OS shims."""

from spec_api import ProofSpec, register_spec

_SHIMS = {
    "mako_os_write": ("write",),
    "mako_os_read": ("read",),
    "mako_os_exit": ("exit",),
    "mako_os_clock_ns": ("clock_gettime_nsec_np",),
    "mako_os_mmap": ("mmap",),
    "mako_os_munmap": ("munmap",),
}

for _fn, _targets in _SHIMS.items():
    register_spec(
        ProofSpec(
            name=_fn,
            os_boundary_shim=True,
            expected_shim_targets=_targets,
        )
    )
