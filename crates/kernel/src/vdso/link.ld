/* The page immediately preceding the ELF header contains live clocks. */
PHDRS {
    text PT_LOAD FILEHDR PHDRS FLAGS(5);
    dynamic PT_DYNAMIC FLAGS(4);
}
SECTIONS {
    HIDDEN(__vvar = -4096);
    . = SIZEOF_HEADERS;
    .hash : { *(.hash) } :text
    .gnu.hash : { *(.gnu.hash) }
    .dynsym : { *(.dynsym) }
    .dynstr : { *(.dynstr) }
    .gnu.version : { *(.gnu.version) }
    .gnu.version_d : { *(.gnu.version_d) }
    .dynamic : { *(.dynamic) } :text :dynamic
    .rodata : { *(.rodata .rodata.*) } :text
    .text : { *(.text .text.*) }
    .rela.dyn : { *(.rela.dyn) }
    ASSERT(SIZEOF(.rela.dyn) == 0, "vDSO must be position-independent")
    ASSERT(. <= 4096, "vDSO exceeds one page")
    /DISCARD/ : { *(.comment .eh_frame* .note*) }
}
