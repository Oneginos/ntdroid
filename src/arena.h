/*
 * The Windows arena: one contiguous, 4 GB-aligned virtual range that holds
 * every Windows image and allocation. Keeping Windows code inside one range
 * lets the seccomp backstop tell Windows `svc` instructions apart from our
 * own Linux syscalls with a two-compare BPF filter.
 */
#ifndef NTDROID_ARENA_H
#define NTDROID_ARENA_H

#include <stddef.h>
#include <stdint.h>

/* Default 8 GB fits easily in Android's 39-bit (512 GB) user address space. */
#define ARENA_DEFAULT_SIZE   (8ULL << 30)
#define ARENA_GRANULARITY    0x10000ULL   /* Windows allocation granularity */

int       arena_init(uint64_t size);
void     *arena_alloc(uint64_t size);     /* RW, zeroed, 64 KB aligned */
uintptr_t arena_base(void);
uintptr_t arena_end(void);
int       arena_contains(uintptr_t addr);

#endif
