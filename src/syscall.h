/*
 * Windows system call layer.
 *
 * Windows ARM64 ntdll enters the kernel through tiny stubs:
 *     NtXxx:  svc #<number>
 *             ret
 * On Android the Linux kernel would take that `svc` and misread it, so we
 * rewrite every stub at load time into
 *     NtXxx:  movz x17, #<number>
 *             b    <veneer>          ; veneer jumps to win_syscall_entry
 * which turns each Windows syscall into a plain function call. No trap,
 * no kernel features, so it works on any kernel version (5.10 included).
 *
 * Handlers are bound by NAME, not number: Windows renumbers syscalls between
 * builds, and the numbers are read straight out of the ntdll we load.
 */
#ifndef NTDROID_SYSCALL_H
#define NTDROID_SYSCALL_H

#include <stdint.h>
#include "nt.h"
#include "pe.h"

/* args[0..7] = x0..x7, stack = caller's stack arguments 9+, teb = x18. */
typedef NTSTATUS (*nt_handler)(uint64_t *args, uint64_t *stack, void *teb);

typedef struct {
    uint32_t patched;        /* stubs rewritten */
    uint32_t odd_stubs;      /* Nt* exports that did not match the pattern */
    uint32_t stray_svc;      /* other svc sites (caught by seccomp backstop) */
} sys_patch_stats;

/* Find and rewrite all syscall stubs in an image (must still be writable). */
int  sys_patch_image(pe_image *img, sys_patch_stats *st, int verbose);

/* Name for a Windows syscall number, or NULL. */
const char *sys_name(uint32_t num);

/* Write "name,number,calls" for every known syscall. */
int  sys_write_table(const char *csv_path);

/* Print the census: every syscall that was actually called. */
void sys_print_census(void);

/* Entry point from asm (patched stubs) and from the seccomp backstop. */
uint64_t ntd_dispatch(uint32_t num, uint64_t *args, uint64_t *stack, void *teb);

/* asm helpers (entry.S) */
void     win_syscall_entry(void);
uint64_t win_call(void *fn, void *teb, uint64_t a0, uint64_t a1,
                  uint64_t a2, uint64_t a3);

#endif
