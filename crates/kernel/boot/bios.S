# BIOS loads this sector at 0x7c00. Read 14 x 32 KiB, LBA 1 onwards.
.intel_syntax noprefix
.section .text
.code16
.global boot
boot:
    cli
    xor ax, ax
    mov ds, ax
    mov es, ax
    mov ss, ax
    mov sp, 0x7c00
    cld
    sti
    mov [drive], dl
    test dl, 0x80
    jnz read_more
    # 1.44 MiB floppy A. Sector two follows this boot sector.
    mov ax, 0x1000
    mov es, ax
    xor bx, bx
    xor dh, dh
    mov cx, 2
floppy_next:
    mov ax, 0x0201
    int 0x13
    jc disk_error
    mov ax, es
    add ax, 0x20
    mov es, ax
    cmp ax, 0x8000
    je loaded
    inc cl
    cmp cl, 19
    jne floppy_next
    mov cl, 1
    xor dh, 1
    jnz floppy_next
    inc ch
    jmp floppy_next
read_more:
    mov dl, [drive]
    mov si, offset packet
    mov ah, 0x42
    int 0x13
    jc disk_error
    add word ptr [packet+6], 0x800
    add dword ptr [packet+8], 64
    cmp word ptr [packet+6], 0x8000
    jne read_more
loaded:
    cli
    mov al, [drive]
    mov byte ptr [0x500], al
    in al, 0x92
    or al, 2
    out 0x92, al
    lgdt [gdtr]
    mov eax, cr0
    or eax, 1
    mov cr0, eax
    .byte 0x66, 0xea
    .long protected
    .word 8
disk_error:
    mov ax, 0x0e45
    int 0x10
    cli
1:  hlt
    jmp 1b

.balign 8
packet:
    .byte 16, 0
    .word 64, 0, 0x1000
    .quad 1
drive: .byte 0
.balign 8
gdt:
    .quad 0, 0x00cf9a000000ffff, 0x00cf92000000ffff, 0x00af9a000000ffff
gdtr:
    .word gdtr-gdt-1
    .long gdt

.code32
protected:
    mov ax, 16
    mov ds, ax
    mov es, ax
    mov ss, ax
    xor eax, eax
    mov edi, 0x1000
    mov ecx, 3072
    rep stosd
    mov dword ptr [0x1000], 0x2003
    mov dword ptr [0x2000], 0x3003
    mov edi, 0x3000
    mov eax, 0x83
    mov ecx, 512
2:  mov [edi], eax
    add eax, 0x200000
    add edi, 8
    loop 2b
    mov eax, 0x1000
    mov cr3, eax
    mov eax, cr4
    or eax, 0x20
    mov cr4, eax
    mov ecx, 0xc0000080
    rdmsr
    or eax, 0x900
    wrmsr
    mov eax, cr0
    or eax, 0x80010000
    mov cr0, eax
    .byte 0xea
    .long long_mode
    .word 24
.code64
long_mode:
    mov rsp, 0xc00000
    mov eax, 0x10000
    jmp rax
.org 510
.word 0xaa55
