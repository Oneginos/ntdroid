// Syscall stubs in the exact shape Windows ARM64 ntdll uses: svc #N; ret
    .text

    .p2align 4
    .globl NtQuerySystemTime
NtQuerySystemTime:
    svc     #0x5a
    ret
    .globl ZwQuerySystemTime
    .set   ZwQuerySystemTime, NtQuerySystemTime

    .p2align 4
    .globl NtFakeUnimplemented
NtFakeUnimplemented:
    svc     #0x1234
    ret

    .p2align 4
    .globl NtNtdroidTestArgs
NtNtdroidTestArgs:
    svc     #0x77
    ret

// Returns x18, to prove the TEB is set while Windows code runs.
    .p2align 4
    .globl TestTeb
TestTeb:
    mov     x0, x18
    ret

// An svc that is NOT a patchable stub. Only the seccomp backstop catches it.
// Calls NtQuerySystemTime (#0x5a) on a stack slot and returns the time.
    .p2align 4
    .globl TestRawSvc
TestRawSvc:
    sub     sp, sp, #16
    str     xzr, [sp]
    mov     x0, sp
    svc     #0x5a
    ldr     x0, [sp]
    add     sp, sp, #16
    ret
