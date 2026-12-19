ENTRY(_start)
SECTIONS {
    . = 0x2010000;
    .text : { KEEP(*(.text.entry)) *(.text .text.*) }
    .rodata : ALIGN(4096) { *(.rodata .rodata.* .srodata*) }
    .data : ALIGN(4096) { *(.data .data.* .got .got.*) }
    ASSERT(. < 0x20f0000, "kernel overlaps interrupt stack")
    . = 0x2200000;
    .bss (NOLOAD) : {
        __bss_start = .;
        *(.bss .bss.* COMMON)
        __bss_end = .;
    }
    ASSERT(. < 0x2900000, "BSS overlaps kernel stack")
    /DISCARD/ : { *(.comment .eh_frame* .note*) }
}
