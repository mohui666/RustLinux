# Position independent native guest module. User space fills callback with
# the address of the named symbol returned by get_kernel_syms.
.section .rodata.rustlinux_probe,"a"
.balign 8
.global probe_begin, probe_init, probe_cleanup, probe_end
probe_begin:
    .quad 0
probe_init:
    sub rsp,8
    mov edi,71
    call qword ptr [rip+probe_begin]
    add rsp,8
    xor eax,eax
    ret
probe_cleanup:
    mov edi,72
    jmp qword ptr [rip+probe_begin]
probe_end:
