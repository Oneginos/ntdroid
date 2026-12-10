#include "arena.h"

#include <stdio.h>
#include <sys/mman.h>

#define ALIGN_4G (1ULL << 32)

static uintptr_t g_base, g_end, g_next;

int arena_init(uint64_t size)
{
    /* Over-reserve by 4 GB so a 4 GB-aligned window always fits inside. */
    uint64_t span = size + ALIGN_4G;
    void *raw = mmap(NULL, span, PROT_NONE,
                     MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
    if (raw == MAP_FAILED) {
        perror("arena: reserve");
        return -1;
    }
    uintptr_t r = (uintptr_t)raw;
    uintptr_t base = (r + ALIGN_4G - 1) & ~(ALIGN_4G - 1);

    if (base > r)
        munmap(raw, base - r);
    uintptr_t tail = base + size;
    if (r + span > tail)
        munmap((void *)tail, r + span - tail);

    g_base = g_next = base;
    g_end = tail;
    return 0;
}

void *arena_alloc(uint64_t size)
{
    size = (size + ARENA_GRANULARITY - 1) & ~(ARENA_GRANULARITY - 1);
    if (g_next + size > g_end) {
        fprintf(stderr, "arena: out of space (%llu bytes asked)\n",
                (unsigned long long)size);
        return NULL;
    }
    void *p = mmap((void *)g_next, size, PROT_READ | PROT_WRITE,
                   MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
    if (p == MAP_FAILED) {
        perror("arena: commit");
        return NULL;
    }
    g_next += size;
    return p;
}

uintptr_t arena_base(void) { return g_base; }
uintptr_t arena_end(void)  { return g_end; }

int arena_contains(uintptr_t a)
{
    return a >= g_base && a < g_end;
}
