/*
 * ntdroid - Windows 11 ARM64 userland on Android, without emulation.
 *
 *   ntdroid probe    <ntdll.dll> [--seccomp] [--table out.csv] [-v]
 *   ntdroid selftest <fake_ntdll.dll> [--seccomp]
 */
#include "arena.h"
#include "nt.h"
#include "pe.h"
#include "seccomp_trap.h"
#include "syscall.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <time.h>

#ifndef MAP_FIXED_NOREPLACE
#define MAP_FIXED_NOREPLACE 0x100000
#endif

static struct {
    int         seccomp;
    int         verbose;
    const char *table;
} opt;

static void *g_teb;

/* ---- process scaffolding ---------------------------------------------- */

static void map_kuser_shared_data(void)
{
    void *p = mmap((void *)KUSER_SHARED_DATA_ADDR, 0x1000, PROT_READ | PROT_WRITE,
                   MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
    if (p != (void *)KUSER_SHARED_DATA_ADDR) {
        fprintf(stderr, "warn: KUSER_SHARED_DATA not mapped at 0x7FFE0000\n");
        if (p != MAP_FAILED)
            munmap(p, 0x1000);
        return;
    }
    /* Fields get filled in milestone 3 (time, NtMajorVersion, ...). */
    mprotect(p, 0x1000, PROT_READ);
}

static int make_teb(void)
{
    uint8_t *teb = arena_alloc(0x2000);
    uint8_t *peb = arena_alloc(0x1000);
    if (!teb || !peb)
        return -1;
    void *self = teb;
    memcpy(teb + 0x30, &self, 8);          /* NT_TIB.Self               */
    memcpy(teb + 0x60, &peb, 8);           /* TEB.ProcessEnvironmentBlock */
    g_teb = teb;
    return 0;
}

static int boot(const char *dll, pe_image *img)
{
    if (arena_init(ARENA_DEFAULT_SIZE))
        return -1;
    map_kuser_shared_data();
    if (make_teb())
        return -1;
    if (pe_load(dll, img))
        return -1;

    sys_patch_stats st;
    sys_patch_image(img, &st, opt.verbose);
    if (pe_protect(img))
        return -1;

    printf("image      %s\n", dll);
    printf("machine    0x%04x%s\n", img->machine,
           img->machine == IMAGE_FILE_MACHINE_ARM64EC ? " (ARM64EC)" : "");
    printf("loaded at  %p (preferred 0x%llx, %u relocs applied)\n",
           (void *)img->base, (unsigned long long)img->preferred, img->relocs_applied);
    printf("arena      0x%lx-0x%lx\n", (unsigned long)arena_base(),
           (unsigned long)arena_end());
    printf("sections   %u\n", img->nsections);
    printf("stubs      %u patched, %u odd Nt* exports, %u stray svc sites\n",
           st.patched, st.odd_stubs, st.stray_svc);
    if (img->imp_size)
        printf("note       image has imports (resolver arrives in milestone 3)\n");

    if (opt.seccomp) {
        if (seccomp_trap_install())
            return -1;
        printf("seccomp    backstop active\n");
    }
    return 0;
}

/* Standard CRC-32 (same as zlib / RtlComputeCrc32). */
static uint32_t crc32_ref(uint32_t crc, const uint8_t *p, size_t n)
{
    crc = ~crc;
    while (n--) {
        crc ^= *p++;
        for (int k = 0; k < 8; k++)
            crc = (crc >> 1) ^ (0xEDB88320u & -(crc & 1));
    }
    return ~crc;
}

static int check_crc(pe_image *img)
{
    void *fn = pe_export(img, "RtlComputeCrc32");
    if (!fn) {
        printf("crc        RtlComputeCrc32 not exported, skipped\n");
        return 0;
    }
    static const char text[] = "ntdroid runs real Windows code";
    uint32_t got = (uint32_t)win_call(fn, g_teb, 0, (uint64_t)(uintptr_t)text,
                                      sizeof text - 1, 0);
    uint32_t want = crc32_ref(0, (const uint8_t *)text, sizeof text - 1);
    printf("crc        RtlComputeCrc32 = %08x, expected %08x -> %s\n", got, want,
           got == want ? "PASS" : "FAIL");
    return got == want ? 0 : 1;
}

/* ---- commands --------------------------------------------------------- */

static int cmd_probe(const char *dll)
{
    pe_image img;
    if (boot(dll, &img))
        return 2;

    int fails = check_crc(&img);

    void *qst = pe_export(&img, "NtQuerySystemTime");
    if (qst) {
        int64_t t = 0;
        uint32_t s = (uint32_t)win_call(qst, g_teb, (uint64_t)(uintptr_t)&t, 0, 0, 0);
        time_t unix_s = (time_t)((t - (int64_t)NT_EPOCH_DELTA) / 10000000);
        printf("syscall    NtQuerySystemTime -> status 0x%08x, time %s", s,
               s == 0 ? ctime(&unix_s) : "n/a\n");
    }
    void *yield = pe_export(&img, "NtYieldExecution");
    if (yield) {
        uint32_t s = (uint32_t)win_call(yield, g_teb, 0, 0, 0, 0);
        printf("syscall    NtYieldExecution -> status 0x%08x\n", s);
    }

    sys_print_census();
    if (opt.table && !sys_write_table(opt.table))
        printf("table      written to %s\n", opt.table);
    return fails;
}

static int g_fail;
#define CHECK(cond, what) do { \
        int ok_ = (cond); g_fail += !ok_; \
        printf("  [%s] %s\n", ok_ ? "PASS" : "FAIL", what); } while (0)

static int cmd_selftest(const char *dll)
{
    pe_image img;
    if (boot(dll, &img))
        return 2;
    printf("selftest\n");

    void *f;
    CHECK(img.relocs_applied > 0, "image was rebased (relocations applied)");

    if ((f = pe_export(&img, "TestReloc"))) {
        const char *s = (const char *)(uintptr_t)win_call(f, g_teb, 0, 0, 0, 0);
        CHECK(s && !strcmp(s, "hello from windows code"), "DIR64 relocation resolves");
    } else CHECK(0, "TestReloc exported");

    if ((f = pe_export(&img, "TestTeb")))
        CHECK((void *)(uintptr_t)win_call(f, g_teb, 0, 0, 0, 0) == g_teb,
              "x18 holds the TEB inside Windows code");
    else CHECK(0, "TestTeb exported");

    if ((f = pe_export(&img, "TestQueryTime"))) {
        int64_t t = (int64_t)win_call(f, g_teb, 0, 0, 0, 0);
        int64_t now = (int64_t)time(NULL) * 10000000 + (int64_t)NT_EPOCH_DELTA;
        CHECK(t > 0 && llabs(t - now) < 50000000LL,
              "patched NtQuerySystemTime stub reaches our handler");
    } else CHECK(0, "TestQueryTime exported");

    if ((f = pe_export(&img, "TestUnimpl")))
        CHECK((uint32_t)win_call(f, g_teb, 0, 0, 0, 0) == (uint32_t)STATUS_NOT_IMPLEMENTED,
              "unknown syscall returns STATUS_NOT_IMPLEMENTED and is logged");
    else CHECK(0, "TestUnimpl exported");

    if ((f = pe_export(&img, "TestManyArgs")))
        CHECK(win_call(f, g_teb, 0, 0, 0, 0) == 0xA9,
              "stack arguments 9+ reach the dispatcher");
    else CHECK(0, "TestManyArgs exported");

    g_fail += check_crc(&img);

    if (opt.seccomp) {
        if ((f = pe_export(&img, "TestRawSvc"))) {
            int64_t t = (int64_t)win_call(f, g_teb, 0, 0, 0, 0);
            CHECK(t > 0, "stray svc is caught by the seccomp backstop");
        } else CHECK(0, "TestRawSvc exported");
    } else {
        printf("  [SKIP] seccomp backstop (run with --seccomp on a real device)\n");
    }

    sys_print_census();
    printf("%s\n", g_fail ? "SELFTEST FAILED" : "SELFTEST OK");
    return g_fail ? 1 : 0;
}

static void usage(void)
{
    fprintf(stderr,
            "usage:\n"
            "  ntdroid probe    <ntdll.dll> [--seccomp] [--table out.csv] [-v]\n"
            "  ntdroid selftest <fake_ntdll.dll> [--seccomp]\n");
}

int main(int argc, char **argv)
{
    if (argc < 3) {
        usage();
        return 2;
    }
    for (int i = 3; i < argc; i++) {
        if (!strcmp(argv[i], "--seccomp"))
            opt.seccomp = 1;
        else if (!strcmp(argv[i], "-v"))
            opt.verbose = 1;
        else if (!strcmp(argv[i], "--table") && i + 1 < argc)
            opt.table = argv[++i];
        else {
            usage();
            return 2;
        }
    }
    setvbuf(stdout, NULL, _IONBF, 0);

    if (!strcmp(argv[1], "probe"))
        return cmd_probe(argv[2]);
    if (!strcmp(argv[1], "selftest"))
        return cmd_selftest(argv[2]);
    usage();
    return 2;
}
