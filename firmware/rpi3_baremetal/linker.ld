/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright (C) 2026 Yama Narendra Reddy */

ENTRY(_start)

SECTIONS
{
    . = 0x80000;

    .text.boot : {
        KEEP(*(.text.boot))
    }

    .text : ALIGN(16) {
        *(.text .text.*)
        *(.rodata .rodata.*)
    }

    .init_array : ALIGN(8) {
        __init_array_start = .;
        KEEP(*(SORT(.init_array.*)))
        KEEP(*(.init_array))
        __init_array_end = .;
    }

    .data : ALIGN(16) {
        *(.data .data.*)
    }

    .bss (NOLOAD) : ALIGN(16) {
        __bss_start = .;
        *(.bss .bss.*)
        *(COMMON)
        . = ALIGN(16);
        __bss_end = .;
    }

    /* newlib's libnosys _sbrk references these heap-boundary symbols. The
     * firmware never allocates, but the linker must still resolve them. */
    PROVIDE(end = .);
    PROVIDE(_end = .);

    . = ALIGN(4096);
    _tt_l1 = .;
    . += 4096;
    _tt_l2 = .;
    . += 4096;

    . = ALIGN(16);
    . += 0x10000; /* 64 KiB baremetal stack */
    _stack_top = .;
}
