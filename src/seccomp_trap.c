/*
 * seccomp backstop.
 *
 * Patching covers ntdll's syscall stubs, but any `svc` we missed would go
 * straight to the Linux kernel with nonsense arguments. This filter traps
 * every syscall whose instruction pointer lies inside the Windows arena and
 * hands it to ntd_dispatch through SIGSYS. Syscalls from our own code (outside
 * the arena) pass untouched. seccomp needs no root and exists since Linux 3.5.
 *
 * Do not enable under qemu-user: qemu would forward the filter to the host.
 */
#include "seccomp_trap.h"
#include "arena.h"
#include "syscall.h"

#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <signal.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <sys/prctl.h>
#include <ucontext.h>
#include <unistd.h>

#define IP_HI_OFF (offsetof(struct seccomp_data, instruction_pointer) + 4)

static void on_sigsys(int sig, siginfo_t *si, void *ctx)
{
    (void)sig; (void)si;
    ucontext_t *uc = ctx;
    uint64_t pc = uc->uc_mcontext.pc;        /* already past the svc */
    uint32_t insn;
    memcpy(&insn, (void *)(uintptr_t)(pc - 4), 4);

    if ((insn & 0xFFE0001Fu) != 0xD4000001u) {
        static const char msg[] = "[ntdroid] SIGSYS not from an svc, aborting\n";
        ssize_t r = write(2, msg, sizeof msg - 1);
        (void)r;
        _exit(127);
    }
    uint64_t args[8];
    for (int i = 0; i < 8; i++)
        args[i] = uc->uc_mcontext.regs[i];

    uc->uc_mcontext.regs[0] =
        ntd_dispatch((insn >> 5) & 0xFFFF, args,
                     (uint64_t *)(uintptr_t)uc->uc_mcontext.sp,
                     (void *)(uintptr_t)uc->uc_mcontext.regs[18]);
}

int seccomp_trap_install(void)
{
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_sigaction = on_sigsys;
    sa.sa_flags = SA_SIGINFO;
    sigemptyset(&sa.sa_mask);
    if (sigaction(SIGSYS, &sa, NULL)) {
        perror("seccomp: sigaction");
        return -1;
    }

    uint32_t lo = (uint32_t)(arena_base() >> 32);
    uint32_t hi = (uint32_t)(arena_end() >> 32);   /* arena is 4 GB aligned */

    struct sock_filter prog[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_AARCH64, 0, 4),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, IP_HI_OFF),
        BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, lo, 0, 2),   /* below arena -> allow */
        BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, hi, 1, 0),   /* above arena -> allow */
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    };
    struct sock_fprog fp = { (unsigned short)(sizeof prog / sizeof *prog), prog };

    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)) {
        perror("seccomp: no_new_privs");
        return -1;
    }
    if (prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &fp)) {
        perror("seccomp: install");
        return -1;
    }
    return 0;
}
