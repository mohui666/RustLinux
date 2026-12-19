.section .text.entry,"ax"
.global _start
_start:
    cld
    lea rdi, [rip+__bss_start]
    lea rcx, [rip+__bss_end]
    sub rcx, rdi
    xor eax, eax
    rep stosb
    call kernel_main
    ud2

.section .bss
.balign 8
saved_rsp: .quad 0
user_rsp: .quad 0

.section .text
.global load_gdt
load_gdt:
    lgdt [rdi]
    push 8
    lea rax, [rip+1f]
    push rax
    retfq
1:
    mov ax, 0x10
    mov ds, ax
    mov es, ax
    mov ss, ax
    xor eax, eax
    mov fs, ax
    mov gs, ax
    mov ax, 0x28
    ltr ax
    mov ax, 0x38
    lldt ax
    ret

# enter(frame): switch to CPL 3. A trap returns here via the saved
# kernel stack, after copying the trap frame back to the caller.
.global enter
enter:
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15
    push rdi
    mov [rip+saved_rsp], rsp
    mov ax, [rdi+168]
    mov ds,ax
    mov es,ax
    # FS/GS bases were restored by arch::activate. Reloading a selector
    # here would replace the TLS base with the descriptor's base.
    mov rsp, rdi
    pop r15
    pop r14
    pop r13
    pop r12
    pop r11
    pop r10
    pop r9
    pop r8
    pop rbp
    pop rdi
    pop rsi
    pop rdx
    pop rcx
    pop rbx
    pop rax
    add rsp, 16
    iretq

# SYSCALL puts the next user RIP in RCX and RFLAGS in R11. It leaves
# RSP untouched. FMASK blocks interrupts and single stepping before we
# touch the per-CPU scratch slot (this kernel currently has one CPU).
# Form the same iretq frame as the interrupt stubs on a trusted stack.
.global syscall_entry
syscall_entry:
    mov [rip+user_rsp], rsp
    mov rsp, {trap_top}
    push 0x1b
    push qword ptr [rip+user_rsp]
    push r11
    push 0x23
    push rcx
    push 0
    push {syscall_vector}
    jmp trap_common

.macro isr n
isr_\n:
    .if (\n == 32)
        # In the idle loop the clock interrupts ring 0, with no active task.
        test byte ptr [rsp+8], 3
        jnz 1f
        iretq
    1:
    .endif
    .if !(\n == 8 || (\n >= 10 && \n <= 14) || \n == 17 || \n == 21 || \n == 29 || \n == 30)
        push 0
    .endif
    push \n
    jmp trap_common
.endm
.irp i,0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31,32
    isr \i
.endr
trap_common:
    cld
    test byte ptr [rsp+24], 3
    jz kernel_fault
    push rax
    push rbx
    push rcx
    push rdx
    push rsi
    push rdi
    push rbp
    push r8
    push r9
    push r10
    push r11
    push r12
    push r13
    push r14
    push r15
    mov ax, 16
    mov ds,ax
    mov es,ax
    rdfsbase rax
    rdgsbase rdx
    xor ecx,ecx
    mov fs,cx
    mov gs,cx
    mov rsi, rsp
    mov rsp, [rip+saved_rsp]
    pop rdi
    mov ecx, 22
    rep movsq
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret
kernel_fault:
    mov rdi, [rsp]
    mov rsi, [rsp+8]
    mov rdx, [rsp+16]
    and rsp, -16
    call fatal_trap
    ud2
isr_255:
    iretq
.section .rodata
.global vectors
vectors:
.irp i,0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31,32
    .quad isr_\i
.endr
    .quad isr_255
