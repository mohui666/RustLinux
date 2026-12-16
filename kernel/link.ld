ENTRY(_start)
SECTIONS {
    . = 0x10000;
    .text : { KEEP(*(.text.entry)) *(.text .text.*) }
    .rodata : ALIGN(4096) { *(.rodata .rodata.* .srodata*) }
    .data : ALIGN(4096) { *(.data .data.* .got .got.*) }
    ASSERT(. < 0x80000, "BIOS loader limit exceeded")
    . = 0x200000;
    .bss (NOLOAD) : {
        __bss_start = .;
        *(.bss .bss.* COMMON)
        __bss_end = .;
    }
    ASSERT(. < 0x600000, "BSS overlaps page allocator")
    /DISCARD/ : { *(.comment .eh_frame* .note*) }
}
