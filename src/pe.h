/* PE32+ (ARM64) image loader. */
#ifndef NTDROID_PE_H
#define NTDROID_PE_H

#include <stddef.h>
#include <stdint.h>

#define PE_MAX_SECTIONS 96

typedef struct {
    char     name[9];
    uint32_t rva;
    uint32_t vsize;
    uint32_t characteristics;
} pe_section;

typedef struct {
    const char *path;
    uint8_t    *base;          /* where the image lives in the arena */
    uint64_t    size;          /* SizeOfImage */
    uint64_t    preferred;     /* ImageBase from the header */
    uint16_t    machine;
    uint32_t    entry_rva;
    uint32_t    nsections;
    pe_section  sec[PE_MAX_SECTIONS];

    uint32_t    exp_rva, exp_size;     /* export directory */
    uint32_t    imp_rva, imp_size;     /* import directory */

    uint8_t    *veneer;        /* 64 KB scratch right after the image */
    uint32_t    relocs_applied;
} pe_image;

#define IMAGE_FILE_MACHINE_ARM64    0xAA64
#define IMAGE_FILE_MACHINE_ARM64EC  0xA641

#define IMAGE_SCN_MEM_EXECUTE  0x20000000u
#define IMAGE_SCN_MEM_READ     0x40000000u
#define IMAGE_SCN_MEM_WRITE    0x80000000u

/* Load, map and relocate. Leaves the image RW so it can be patched. */
int  pe_load(const char *path, pe_image *img);

/* Apply final per-section page protections. */
int  pe_protect(pe_image *img);

/* Look up an export by name. Returns NULL if missing or forwarded. */
void *pe_export(const pe_image *img, const char *name);

/* Walk exports: cb(name, address, forwarded, user). Stops if cb returns != 0. */
typedef int (*pe_export_cb)(const char *name, uint8_t *addr, int forwarded,
                            void *user);
void pe_for_each_export(const pe_image *img, pe_export_cb cb, void *user);

/* Section that contains rva, or NULL. */
const pe_section *pe_section_of(const pe_image *img, uint32_t rva);

#endif
