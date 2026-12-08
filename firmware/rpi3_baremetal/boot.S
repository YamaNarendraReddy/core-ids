/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright (C) 2026 Yama Narendra Reddy */

.section ".text.boot"
.global _start

_start:
    // Park secondary CPU cores (MPIDR_EL1 affinity 1..3 != 0)
    mrs     x0, mpidr_el1
    and     x0, x0, #3
    cbnz    x0, .Lpark_core

    // Check CurrentEL (drop EL2 -> EL1h cleanly if QEMU starts in EL2)
    mrs     x0, CurrentEL
    and     x0, x0, #12
    cmp     x0, #8
    bne     .Linit_el1

    // Configure EL1 AArch64 + Enable CNTPCT timer access from EL1
    mov     x0, #(1 << 31)      // HCR_EL2.RW = 1 (AArch64 EL1)
    msr     hcr_el2, x0
    mrs     x0, cnthctl_el2
    orr     x0, x0, #3
    msr     cnthctl_el2, x0
    msr     cntvoff_el2, xzr
    mov     x0, #0x3c5          // EL1h, DAIF masked
    msr     spsr_el2, x0
    adr     x0, .Linit_el1
    msr     elr_el2, x0
    eret

.Linit_el1:
    // Enable FP/SIMD (CPACR_EL1.FPEN = 0b11)
    mov     x0, #(3 << 20)
    msr     cpacr_el1, x0
    isb

    ldr     x0, =_stack_top
    mov     sp, x0

    // Zero .bss + page tables before enabling MMU
    ldr     x0, =__bss_start
    ldr     x1, =_tt_l2
    add     x1, x1, #4096
.Lbss_loop:
    cmp     x0, x1
    bge     .Lsetup_mmu
    str     xzr, [x0], #8
    b       .Lbss_loop

.Lsetup_mmu:
    // Populate L1 table:
    //   entry[0] -> _tt_l2 (table descriptor: | 0x3) for 0x00000000..0x3FFFFFFF
    //   entry[1] -> 1GB Device block at 0x40000000 (AF=1, AttrIndx=1, Block=1 -> | 0x405)
    ldr     x0, =_tt_l1
    ldr     x1, =_tt_l2
    orr     x2, x1, #0x3
    str     x2, [x0, #0]
    mov     x2, #0x40000000
    mov     x6, #0x405
    orr     x2, x2, x6
    str     x2, [x0, #8]

    // Populate L2 table (512 x 2MB blocks):
    //   i = 0..503   (RAM 0x00000000..0x3EFFFFFF): Normal WB Cacheable (Attr0, SH=3, AF=1 -> 0x701)
    //   i = 504..511 (MMIO 0x3F000000..0x3FFFFFFF): Device-nGnRnE (Attr1, AF=1 -> 0x405)
    mov     x2, #0              // block index
    mov     x3, #504
    mov     x4, #512
    mov     x7, #0x701
.Ll2_ram:
    lsl     x5, x2, #21
    orr     x5, x5, x7
    str     x5, [x1, x2, lsl #3]
    add     x2, x2, #1
    cmp     x2, x3
    blt     .Ll2_ram
.Ll2_mmio:
    lsl     x5, x2, #21
    orr     x5, x5, x6
    str     x5, [x1, x2, lsl #3]
    add     x2, x2, #1
    cmp     x2, x4
    blt     .Ll2_mmio

    // MAIR_EL1: Attr0 = 0xFF (Normal WB RW), Attr1 = 0x00 (Device-nGnRnE)
    mov     x2, #0x00FF
    msr     mair_el1, x2

    // TCR_EL1: IPS=40b (2<<32), EPD1=1 (1<<23), SH0=3 (3<<12), ORGN0=1 (1<<10), IRGN0=1 (1<<8), T0SZ=25
    ldr     x2, =0x200803519
    msr     tcr_el1, x2

    msr     ttbr0_el1, x0
    isb
    tlbi    vmalle1
    dsb     sy
    isb

    // Enable MMU (M=1), D-Cache (C=1), I-Cache (I=1); clear strict alignment trap (A=0)
    mrs     x2, sctlr_el1
    orr     x2, x2, #0x1        // M
    orr     x2, x2, #0x4        // C
    orr     x2, x2, #0x1000     // I
    bic     x2, x2, #0x2        // A = 0
    msr     sctlr_el1, x2
    isb

.Lctors:
    ldr     x19, =__init_array_start
    ldr     x20, =__init_array_end
.Lctor_loop:
    cmp     x19, x20
    bge     .Lenter_main
    ldr     x21, [x19], #8
    blr     x21
    b       .Lctor_loop

.Lenter_main:
    bl      kernel_main

.Lpark_core:
    wfe
    b       .Lpark_core
