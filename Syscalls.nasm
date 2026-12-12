; Syscalls.nasm Obfuscated NASM/win64 direct syscall stubs
;
; Each stub uses a different instruction sequence to avoid
; repeating the canonical 4C 8B D1 / B8 xx / 0F 05 / C3 pattern.
;
; Build:
;   nasm -f win64 Syscalls.nasm -o Syscalls.obj

section .text

; ── Macro library: 6 distinct stub styles ──────────────────
;
; All are functionally identical:
;   mov r10, rcx  (or equivalent)
;   mov eax, SSN  (or equivalent)
;   syscall
;   ret
;
; But each emits different bytes.

; Style A: push/pop for r10 transfer, xor+or for SSN
%macro STUB_A 2
global %1
%1:
    push rcx
    pop  r10
    xor  eax, eax
    or   al, %2
    syscall
    ret
    db 0xCC
%endmacro

; Style B: mov r10, arithmetic xor to build SSN
%macro STUB_B 2
global %1
%1:
    mov  r10, rcx
    mov  eax, (%2) ^ 0x77
    xor  eax, 0x77
    syscall
    ret
    db 0xCC, 0xCC
%endmacro

; Style C: lea for r10, push imm / pop rax for SSN
%macro STUB_C 2
global %1
%1:
    lea  r10, [rcx]
    push %2
    pop  rax
    syscall
    ret
    db 0xCC, 0xCC, 0xCC
%endmacro

; Style D: mov r10, add/sub arithmetic for SSN
%macro STUB_D 2
global %1
%1:
    mov  r10, rcx
    mov  eax, (%2) + 0x1F
    sub  eax, 0x1F
    syscall
    ret
%endmacro

; Style E: xchg-based r10, neg/not trick for SSN
%macro STUB_E 2
global %1
%1:
    push rcx
    pop  r10
    mov  eax, ~(%2)
    not  eax
    syscall
    ret
    db 0xCC, 0xCC
%endmacro

; Style F: mov r10, rol/ror encoded SSN
%macro STUB_F 2
global %1
%1:
    lea  r10, [rcx]
    mov  eax, ((%2) << 4) | ((%2) >> 28)
    ror  eax, 4
    syscall
    ret
    db 0xCC
%endmacro


; ─────────────────────────────────────────────────────────────
; Windows 7 SP1 / Server 2008 R2  (build 7601)
; ─────────────────────────────────────────────────────────────

STUB_A ZwOpenProcess7SP1,            0x23
STUB_B ZwClose7SP1,                  0x0C
STUB_C ZwWriteVirtualMemory7SP1,     0x37
STUB_D ZwProtectVirtualMemory7SP1,   0x4D
STUB_E ZwQuerySystemInformation7SP1, 0x33
STUB_F NtAllocateVirtualMemory7SP1,  0x15
STUB_A NtFreeVirtualMemory7SP1,      0x1B
STUB_B NtCreateFile7SP1,             0x52
STUB_C NtReadVirtualMemory7SP1,      0x3C
STUB_D NtQueryVirtualMemory7SP1,     0x20

align 16
db 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC

; ─────────────────────────────────────────────────────────────
; Windows 8 / Server 2012  (build 9200)
; ─────────────────────────────────────────────────────────────

STUB_D ZwOpenProcess80,              0x24
STUB_E ZwClose80,                    0x0D
STUB_F ZwWriteVirtualMemory80,       0x38
STUB_A ZwProtectVirtualMemory80,     0x4E
STUB_B ZwQuerySystemInformation80,   0x34
STUB_C NtAllocateVirtualMemory80,    0x16
STUB_D NtFreeVirtualMemory80,        0x1C
STUB_E NtCreateFile80,               0x53
STUB_F NtReadVirtualMemory80,        0x3D
STUB_A NtQueryVirtualMemory80,       0x21

align 16
db 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC

; ─────────────────────────────────────────────────────────────
; Windows 8.1 / Server 2012 R2  (build 9600)
; ─────────────────────────────────────────────────────────────

STUB_C ZwOpenProcess81,              0x25
STUB_F ZwClose81,                    0x0E
STUB_A ZwWriteVirtualMemory81,       0x39
STUB_E ZwProtectVirtualMemory81,     0x4F
STUB_D ZwQuerySystemInformation81,   0x35
STUB_B NtAllocateVirtualMemory81,    0x17
STUB_F NtFreeVirtualMemory81,        0x1D
STUB_A NtCreateFile81,               0x54
STUB_E NtReadVirtualMemory81,        0x3E
STUB_C NtQueryVirtualMemory81,       0x22

align 16
db 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC

; ─────────────────────────────────────────────────────────────
; Windows 10 / 11 / Server 2016 / 2019 / 2022 / 2025
; ─────────────────────────────────────────────────────────────

STUB_E ZwOpenProcess10,              0x26
STUB_A ZwClose10,                    0x0F
STUB_D ZwWriteVirtualMemory10,       0x3A
STUB_F ZwProtectVirtualMemory10,     0x50
STUB_C ZwQuerySystemInformation10,   0x36
STUB_B NtAllocateVirtualMemory10,    0x18
STUB_E NtFreeVirtualMemory10,        0x1E
STUB_D NtCreateFile10,               0x55
STUB_A NtReadVirtualMemory10,        0x3F
STUB_F NtQueryVirtualMemory10,       0x23
