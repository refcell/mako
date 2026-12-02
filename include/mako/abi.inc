/* mako AArch64 ABI and portability macros (Mach-O Darwin + ELF Linux). */
#ifndef MAKO_ABI_INC
#define MAKO_ABI_INC

#if defined(__APPLE__)
  #define SYM(name) _##name
  #define SECTION_RELRO  .section __DATA,__const
  #define SECTION_RODATA .section __TEXT,__const
  #define SECTION_DATA   .section __DATA,__data
  #define SECTION_BSS    .section __DATA,__bss
  #define ELF_FUNC(name)
  #define ELF_SIZE(name)
  #define ADR_PAGE(reg, sym)    adrp reg, sym@PAGE
  #define ADD_PAGEOFF(reg, sym) add  reg, reg, sym@PAGEOFF
#else
  #define SYM(name) name
  #define SECTION_RELRO  .section .data.rel.ro,"aw"
  #define SECTION_RODATA .section .rodata
  #define SECTION_DATA   .section .data
  #define SECTION_BSS    .section .bss
  #define ELF_FUNC(name) .type SYM(name), %function
  #define ELF_SIZE(name) .size SYM(name), .-SYM(name)
  #define ADR_PAGE(reg, sym)    adrp reg, sym
  #define ADD_PAGEOFF(reg, sym) add  reg, reg, :lo12:sym
#endif

.macro FN_BEGIN name
    .text
    .p2align 2
    .globl SYM(\name)
    ELF_FUNC(\name)
SYM(\name):
.endm

.macro FN_END name
    ELF_SIZE(\name)
.endm

.macro FN_LOCAL name
    .text
    .p2align 2
\name:
.endm

/* TigerStyle assertion trap (triggers SIGTRAP on violated invariant). */
.macro MAKO_TRAP
    brk #0x1
.endm

/* Standard file descriptors. */
#define MAKO_FD_STDIN  0
#define MAKO_FD_STDOUT 1
#define MAKO_FD_STDERR 2

#endif /* MAKO_ABI_INC */
