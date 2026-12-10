/*
 * A tiny ARM64 Windows DLL that imitates ntdll, built with clang + lld-link.
 * It lets CI test the loader, relocations, stub patching and dispatch
 * without shipping or needing any Microsoft binaries.
 */
typedef long long i64;

long NtQuerySystemTime(i64 *t);
long NtFakeUnimplemented(void);
long NtNtdroidTestArgs(i64, i64, i64, i64, i64, i64, i64, i64, i64, i64);

static const char msg[] = "hello from windows code";
const char *volatile g_ptr = msg;               /* forces a DIR64 relocation */

__declspec(dllexport) const char *TestReloc(void)
{
    return g_ptr;
}

__declspec(dllexport) i64 TestQueryTime(void)
{
    i64 t = 0;
    return NtQuerySystemTime(&t) == 0 ? t : -1;
}

__declspec(dllexport) unsigned TestUnimpl(void)
{
    return (unsigned)NtFakeUnimplemented();
}

__declspec(dllexport) unsigned TestManyArgs(void)
{
    return (unsigned)NtNtdroidTestArgs(1, 2, 3, 4, 5, 6, 7, 8, 9, 10);
}

__declspec(dllexport) unsigned RtlComputeCrc32(unsigned crc,
                                               const unsigned char *p,
                                               unsigned n)
{
    crc = ~crc;
    while (n--) {
        crc ^= *p++;
        for (int k = 0; k < 8; k++)
            crc = (crc >> 1) ^ (0xEDB88320u & -(crc & 1));
    }
    return ~crc;
}
