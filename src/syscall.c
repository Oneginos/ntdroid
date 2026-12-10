#include "syscall.h"

#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define NSYS 0x10000

static char      *g_name[NSYS];
static uint32_t   g_calls[NSYS];
static nt_handler g_bound[NSYS];
static uint8_t    g_warned[NSYS];

/* ---- A64 encodings ---------------------------------------------------- */
#define A64_SVC_MASK   0xFFE0001Fu
#define A64_SVC        0xD4000001u   /* svc #imm16 */
#define A64_RET        0xD65F03C0u   /* ret */
#define A64_MOVZ_X17   0xD2800011u   /* movz x17, #imm16 */
#define A64_LDR_X16_8  0x58000050u   /* ldr x16, [pc, #8] */
#define A64_BR_X16     0xD61F0200u   /* br x16 */
#define A64_B          0x14000000u   /* b <imm26*4> */

static uint32_t rd32(const uint8_t *p) { uint32_t v; memcpy(&v, p, 4); return v; }
static void     wr32(uint8_t *p, uint32_t v) { memcpy(p, &v, 4); }

/* ---- handlers --------------------------------------------------------- */

static NTSTATUS h_NtQuerySystemTime(uint64_t *a, uint64_t *stk, void *teb)
{
    (void)stk; (void)teb;
    int64_t *out = (int64_t *)(uintptr_t)a[0];
    if (!out)
        return STATUS_ACCESS_VIOLATION;
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    *out = (int64_t)(ts.tv_sec * 10000000ULL + ts.tv_nsec / 100 + NT_EPOCH_DELTA);
    return STATUS_SUCCESS;
}

static NTSTATUS h_NtYieldExecution(uint64_t *a, uint64_t *stk, void *teb)
{
    (void)a; (void)stk; (void)teb;
    sched_yield();
    return STATUS_SUCCESS;
}

static NTSTATUS h_NtTerminateProcess(uint64_t *a, uint64_t *stk, void *teb)
{
    (void)stk; (void)teb;
    /* Only NtCurrentProcess() (-1) or NULL (all other threads) for now. */
    if (a[0] == (uint64_t)-1 || a[0] == 0) {
        sys_print_census();
        exit((int)(uint32_t)a[1]);
    }
    return STATUS_NOT_IMPLEMENTED;
}

/* Test-only syscall used by the fake ntdll: checks all ten arguments. */
static NTSTATUS h_NtNtdroidTestArgs(uint64_t *a, uint64_t *stk, void *teb)
{
    (void)teb;
    for (int i = 0; i < 8; i++)
        if (a[i] != (uint64_t)(i + 1))
            return (NTSTATUS)0xBAD;
    return (stk[0] == 9 && stk[1] == 10) ? (NTSTATUS)0xA9 : (NTSTATUS)0xBAD;
}

static const struct { const char *name; nt_handler fn; } k_handlers[] = {
    { "NtNtdroidTestArgs",  h_NtNtdroidTestArgs  },
    { "NtQuerySystemTime",  h_NtQuerySystemTime  },
    { "NtYieldExecution",   h_NtYieldExecution   },
    { "NtTerminateProcess", h_NtTerminateProcess },
};

static void bind(uint32_t num)
{
    g_bound[num] = NULL;
    for (size_t i = 0; i < sizeof k_handlers / sizeof *k_handlers; i++)
        if (!strcmp(k_handlers[i].name, g_name[num]))
            g_bound[num] = k_handlers[i].fn;
}

/* Prefer the Nt* spelling over the Zw* alias. */
static void set_name(uint32_t num, const char *name)
{
    if (g_name[num] && !(g_name[num][0] == 'Z' && name[0] == 'N'))
        return;
    free(g_name[num]);
    g_name[num] = strdup(name);
    bind(num);
}

/* ---- patching --------------------------------------------------------- */

struct patch_ctx {
    pe_image        *img;
    sys_patch_stats *st;
    int              verbose;
};

static int patch_cb(const char *name, uint8_t *addr, int fwd, void *user)
{
    struct patch_ctx *c = user;
    if (fwd || !((name[0] == 'N' && name[1] == 't') ||
                 (name[0] == 'Z' && name[1] == 'w')))
        return 0;

    const pe_section *s = pe_section_of(c->img, (uint32_t)(addr - c->img->base));
    if (!s || !(s->characteristics & IMAGE_SCN_MEM_EXECUTE))
        return 0;   /* data export, not code */

    uint32_t i0 = rd32(addr), i1 = rd32(addr + 4);

    if ((i0 & A64_SVC_MASK) == A64_SVC && i1 == A64_RET) {
        uint32_t num = (i0 >> 5) & 0xFFFF;
        int64_t off = (int64_t)(c->img->veneer - (addr + 4));
        if (off < -(1LL << 27) || off >= (1LL << 27)) {
            fprintf(stderr, "sys: veneer out of branch range for %s\n", name);
            return 0;
        }
        wr32(addr, A64_MOVZ_X17 | (num << 5));
        wr32(addr + 4, A64_B | ((uint32_t)(off >> 2) & 0x03FFFFFF));
        set_name(num, name);
        c->st->patched++;
    } else if ((i0 & 0xFFE0001Fu) == A64_MOVZ_X17) {
        /* Alias of a stub we already rewrote (Zw/Nt share code). */
        set_name((i0 >> 5) & 0xFFFF, name);
    } else if (name[0] == 'N') {
        c->st->odd_stubs++;
        if (c->verbose && c->st->odd_stubs <= 25)
            fprintf(stderr, "sys: %-40s does not match svc;ret (%08x %08x)\n",
                    name, i0, i1);
    }
    return 0;
}

int sys_patch_image(pe_image *img, sys_patch_stats *st, int verbose)
{
    memset(st, 0, sizeof *st);

    /* Shared veneer: ldr x16, [pc,#8]; br x16; .quad win_syscall_entry */
    uint64_t target = (uint64_t)(uintptr_t)&win_syscall_entry;
    wr32(img->veneer, A64_LDR_X16_8);
    wr32(img->veneer + 4, A64_BR_X16);
    memcpy(img->veneer + 8, &target, 8);

    struct patch_ctx c = { img, st, verbose };
    pe_for_each_export(img, patch_cb, &c);

    /* Count svc instructions we did not rewrite. */
    for (uint32_t i = 0; i < img->nsections; i++) {
        const pe_section *s = &img->sec[i];
        if (!(s->characteristics & IMAGE_SCN_MEM_EXECUTE))
            continue;
        for (uint32_t o = 0; o + 4 <= s->vsize; o += 4)
            if ((rd32(img->base + s->rva + o) & A64_SVC_MASK) == A64_SVC)
                st->stray_svc++;
    }

    __builtin___clear_cache((char *)img->base, (char *)img->base + img->size);
    __builtin___clear_cache((char *)img->veneer, (char *)img->veneer + 16);
    return 0;
}

/* ---- dispatch & census ------------------------------------------------ */

const char *sys_name(uint32_t num)
{
    return num < NSYS ? g_name[num] : NULL;
}

uint64_t ntd_dispatch(uint32_t num, uint64_t *args, uint64_t *stack, void *teb)
{
    num &= 0xFFFF;
    g_calls[num]++;
    if (g_bound[num])
        return (uint32_t)g_bound[num](args, stack, teb);

    if (!g_warned[num]) {
        g_warned[num] = 1;
        fprintf(stderr,
                "[ntdroid] UNIMPLEMENTED %s (#0x%x) x0=%llx x1=%llx x2=%llx x3=%llx\n",
                g_name[num] ? g_name[num] : "?", num,
                (unsigned long long)args[0], (unsigned long long)args[1],
                (unsigned long long)args[2], (unsigned long long)args[3]);
    }
    return (uint32_t)STATUS_NOT_IMPLEMENTED;
}

int sys_write_table(const char *path)
{
    FILE *f = fopen(path, "w");
    if (!f) {
        perror(path);
        return -1;
    }
    fprintf(f, "name,number,implemented,calls\n");
    for (uint32_t n = 0; n < NSYS; n++)
        if (g_name[n])
            fprintf(f, "%s,0x%x,%d,%u\n", g_name[n], n, g_bound[n] != NULL,
                    g_calls[n]);
    fclose(f);
    return 0;
}

void sys_print_census(void)
{
    fprintf(stderr, "---- syscall census ----\n");
    for (uint32_t n = 0; n < NSYS; n++)
        if (g_calls[n])
            fprintf(stderr, "  %-40s #0x%-4x calls=%-6u %s\n",
                    g_name[n] ? g_name[n] : "?", n, g_calls[n],
                    g_bound[n] ? "impl" : "MISSING");
}
