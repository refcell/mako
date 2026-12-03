/* Injected IoVtable dispatcher routines for live OS and deterministic simulation (DST). */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"

/* u64 mako_io_clock_ns(const IoVtable *vt) -> monotonic nanoseconds (0 if unset). */
FN_BEGIN mako_io_clock_ns
    ldr     x9, [x0, #IO_VT_CLOCK_NS]
    cbz     x9, .Lio_clk_null
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    ldr     x0, [x0, #IO_VT_CTX]
    blr     x9
    ldp     x29, x30, [sp], #16
    ret
.Lio_clk_null:
    mov     x0, #0
    ret
FN_END mako_io_clock_ns

/* i64 mako_io_write(const IoVtable *vt, const u8 *buf, u64 len) -> bytes written or err. */
FN_BEGIN mako_io_write
    ldr     x9, [x0, #IO_VT_WRITE]
    cbz     x9, .Lio_wr_null
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    ldr     x0, [x0, #IO_VT_CTX]
    blr     x9
    ldp     x29, x30, [sp], #16
    ret
.Lio_wr_null:
    mov     x0, #MAKO_ERR_UNSUPPORTED
    ret
FN_END mako_io_write

/* i64 mako_io_read(const IoVtable *vt, u8 *buf, u64 len) -> bytes read or err. */
FN_BEGIN mako_io_read
    ldr     x9, [x0, #IO_VT_READ]
    cbz     x9, .Lio_rd_null
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    ldr     x0, [x0, #IO_VT_CTX]
    blr     x9
    ldp     x29, x30, [sp], #16
    ret
.Lio_rd_null:
    mov     x0, #MAKO_ERR_UNSUPPORTED
    ret
FN_END mako_io_read

/* i64 mako_io_net_send(const IoVtable *vt, u64 handle, const u8 *buf, u64 len) -> n or err. */
FN_BEGIN mako_io_net_send
    ldr     x9, [x0, #IO_VT_NET_SEND]
    cbz     x9, .Lio_ns_null
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    ldr     x0, [x0, #IO_VT_CTX]
    blr     x9
    ldp     x29, x30, [sp], #16
    ret
.Lio_ns_null:
    mov     x0, #MAKO_ERR_UNSUPPORTED
    ret
FN_END mako_io_net_send

/* i64 mako_io_net_recv(const IoVtable *vt, u64 handle, u8 *buf, u64 len) -> n or err. */
FN_BEGIN mako_io_net_recv
    ldr     x9, [x0, #IO_VT_NET_RECV]
    cbz     x9, .Lio_nr_null
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    ldr     x0, [x0, #IO_VT_CTX]
    blr     x9
    ldp     x29, x30, [sp], #16
    ret
.Lio_nr_null:
    mov     x0, #MAKO_ERR_UNSUPPORTED
    ret
FN_END mako_io_net_recv

/* i64 mako_io_disk_read(const IoVtable *vt, u64 off, u8 *buf, u64 len) -> n or err. */
FN_BEGIN mako_io_disk_read
    ldr     x9, [x0, #IO_VT_DISK_READ]
    cbz     x9, .Lio_dr_null
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    ldr     x0, [x0, #IO_VT_CTX]
    blr     x9
    ldp     x29, x30, [sp], #16
    ret
.Lio_dr_null:
    mov     x0, #MAKO_ERR_UNSUPPORTED
    ret
FN_END mako_io_disk_read

/* i64 mako_io_disk_write(const IoVtable *vt, u64 off, const u8 *buf, u64 len) -> n or err. */
FN_BEGIN mako_io_disk_write
    ldr     x9, [x0, #IO_VT_DISK_WRITE]
    cbz     x9, .Lio_dw_null
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    ldr     x0, [x0, #IO_VT_CTX]
    blr     x9
    ldp     x29, x30, [sp], #16
    ret
.Lio_dw_null:
    mov     x0, #MAKO_ERR_UNSUPPORTED
    ret
FN_END mako_io_disk_write

/* void mako_io_vtable_init_os(IoVtable *vt, void *ctx).
 * Populates clock_ns/write/read with thin OS shims and clears optional net/disk slots. */
FN_BEGIN mako_io_vtable_init_os
    str     x1, [x0, #IO_VT_CTX]
    ADR_PAGE(x2, SYM(mako_os_clock_ns))
    ADD_PAGEOFF(x2, SYM(mako_os_clock_ns))
    str     x2, [x0, #IO_VT_CLOCK_NS]
    ADR_PAGE(x2, SYM(mako_os_write))
    ADD_PAGEOFF(x2, SYM(mako_os_write))
    str     x2, [x0, #IO_VT_WRITE]
    ADR_PAGE(x2, SYM(mako_os_read))
    ADD_PAGEOFF(x2, SYM(mako_os_read))
    str     x2, [x0, #IO_VT_READ]
    stp     xzr, xzr, [x0, #IO_VT_NET_SEND]
    stp     xzr, xzr, [x0, #IO_VT_DISK_READ]
    ret
FN_END mako_io_vtable_init_os
