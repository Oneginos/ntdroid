/*
 * Crossings between Windows code and ntdroid.
 *
 * x18 rule: in Windows code x18 always holds the TEB. Our C code is built
 * with -ffixed-x18 so it never touches it, but libc might, so every
 * crossing saves and restores it explicitly.
 */
    .text
    .p2align 2

/*
 * Reached from a patched ntdll stub (via the veneer):
 *   x0-x7 = syscall args, x17 = Windows syscall number,
 *   x30   = return address in the caller of NtXxx,
 *   sp    = caller's sp (stack args 9+ live here),
 *   x18   = TEB.
 */
    .globl win_syscall_entry
    .type  win_syscall_entry, %function
win_syscall_entry:
    stp     x29, x30, [sp, #-32]!
    str     x18, [sp, #16]
    mov     x29, sp
    sub     sp, sp, #64
    stp     x0, x1, [sp]
    stp     x2, x3, [sp, #16]
    stp     x4, x5, [sp, #32]
    stp     x6, x7, [sp, #48]
    mov     w0, w17                 /* num   */
    mov     x1, sp                  /* args  */
    add     x2, x29, #32            /* stack */
    mov     x3, x18                 /* teb   */
    bl      ntd_dispatch
    add     sp, sp, #64
    ldr     x18, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
    .size win_syscall_entry, . - win_syscall_entry

/*
 * uint64_t win_call(void *fn, void *teb, a0, a1, a2, a3)
 * Call into Windows code with x18 = teb, restore our x18 afterwards.
 */
    .globl win_call
    .type  win_call, %function
win_call:
    stp     x29, x30, [sp, #-32]!
    str     x18, [sp, #16]
    mov     x29, sp
    mov     x16, x0
    mov     x18, x1
    mov     x0, x2
    mov     x1, x3
    mov     x2, x4
    mov     x3, x5
    blr     x16
    ldr     x18, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
    .size win_call, . - win_call

    .section .note.GNU-stack, "", %progbits
