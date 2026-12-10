#include "pe.h"
#include "arena.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#define VENEER_SIZE 0x10000u

static uint16_t rd16(const uint8_t *p) { return (uint16_t)(p[0] | p[1] << 8); }
static uint32_t rd32(const uint8_t *p)
{
    return (uint32_t)p[0] | (uint32_t)p[1] << 8 |
           (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}
static uint64_t rd64(const uint8_t *p)
{
    return (uint64_t)rd32(p) | (uint64_t)rd32(p + 4) << 32;
}

static uint8_t *read_file(const char *path, size_t *len)
{
    FILE *f = fopen(path, "rb");
    if (!f) {
        perror(path);
        return NULL;
    }
    fseek(f, 0, SEEK_END);
    long n = ftell(f);
    fseek(f, 0, SEEK_SET);
    uint8_t *buf = n > 0 ? malloc((size_t)n) : NULL;
    if (!buf || fread(buf, 1, (size_t)n, f) != (size_t)n) {
        fprintf(stderr, "%s: read failed\n", path);
        free(buf);
        fclose(f);
        return NULL;
    }
    fclose(f);
    *len = (size_t)n;
    return buf;
}

static int apply_relocs(pe_image *img, uint32_t rva, uint32_t size)
{
    int64_t delta = (int64_t)((uint64_t)(uintptr_t)img->base - img->preferred);
    uint8_t *p = img->base + rva, *end = p + size;

    while (p + 8 <= end) {
        uint32_t page = rd32(p), bsize = rd32(p + 4);
        if (bsize < 8 || p + bsize > end)
            break;
        for (uint32_t i = 8; i + 2 <= bsize; i += 2) {
            uint16_t e = rd16(p + i);
            uint32_t type = e >> 12, off = page + (e & 0xFFF);
            if (off + 8 > img->size && type != 0) {
                fprintf(stderr, "pe: reloc outside image (rva 0x%x)\n", off);
                return -1;
            }
            uint8_t *t = img->base + off;
            switch (type) {
            case 0:  /* IMAGE_REL_BASED_ABSOLUTE: padding */
                break;
            case 3: { /* HIGHLOW */
                uint32_t v = rd32(t) + (uint32_t)delta;
                memcpy(t, &v, 4);
                img->relocs_applied++;
                break;
            }
            case 10: { /* DIR64 */
                uint64_t v = rd64(t) + (uint64_t)delta;
                memcpy(t, &v, 8);
                img->relocs_applied++;
                break;
            }
            default:
                fprintf(stderr, "pe: unsupported reloc type %u at rva 0x%x\n",
                        type, off);
                return -1;
            }
        }
        p += bsize;
    }
    return 0;
}

int pe_load(const char *path, pe_image *img)
{
    memset(img, 0, sizeof *img);
    img->path = path;

    size_t len;
    uint8_t *f = read_file(path, &len);
    if (!f)
        return -1;

    int rc = -1;
    if (len < 0x40 || f[0] != 'M' || f[1] != 'Z') {
        fprintf(stderr, "%s: not an MZ file\n", path);
        goto out;
    }
    uint32_t nt = rd32(f + 0x3C);
    if (nt + 24 + 240 > len || memcmp(f + nt, "PE\0\0", 4)) {
        fprintf(stderr, "%s: no PE signature\n", path);
        goto out;
    }
    const uint8_t *fh = f + nt + 4;          /* IMAGE_FILE_HEADER */
    img->machine = rd16(fh);
    uint16_t nsec = rd16(fh + 2);
    uint16_t optsz = rd16(fh + 16);
    const uint8_t *oh = fh + 20;             /* IMAGE_OPTIONAL_HEADER64 */

    if (img->machine != IMAGE_FILE_MACHINE_ARM64 &&
        img->machine != IMAGE_FILE_MACHINE_ARM64EC) {
        fprintf(stderr, "%s: machine 0x%04x is not ARM64\n", path, img->machine);
        goto out;
    }
    if (rd16(oh) != 0x20B) {
        fprintf(stderr, "%s: not PE32+\n", path);
        goto out;
    }
    img->entry_rva = rd32(oh + 16);
    img->preferred = rd64(oh + 24);
    img->size = rd32(oh + 56);
    uint32_t hdrsize = rd32(oh + 60);
    uint32_t ndirs = rd32(oh + 108);
    const uint8_t *dirs = oh + 112;

    if (ndirs > 0) { img->exp_rva = rd32(dirs);      img->exp_size = rd32(dirs + 4); }
    if (ndirs > 1) { img->imp_rva = rd32(dirs + 8);  img->imp_size = rd32(dirs + 12); }
    uint32_t rel_rva = 0, rel_size = 0;
    if (ndirs > 5) { rel_rva = rd32(dirs + 40); rel_size = rd32(dirs + 44); }

    if (nsec > PE_MAX_SECTIONS) {
        fprintf(stderr, "%s: too many sections (%u)\n", path, nsec);
        goto out;
    }

    /* Image plus a veneer block directly after it, so `b` (+/-128 MB)
     * from any stub in the image can reach it. */
    img->base = arena_alloc(img->size + VENEER_SIZE);
    if (!img->base)
        goto out;
    img->veneer = img->base + ((img->size + 0xFFF) & ~0xFFFu);

    memcpy(img->base, f, hdrsize < len ? hdrsize : len);

    const uint8_t *sh = oh + optsz;
    for (uint32_t i = 0; i < nsec; i++, sh += 40) {
        pe_section *s = &img->sec[i];
        memcpy(s->name, sh, 8);
        s->name[8] = 0;
        s->vsize = rd32(sh + 8);
        s->rva = rd32(sh + 12);
        uint32_t rawsz = rd32(sh + 16), rawoff = rd32(sh + 20);
        s->characteristics = rd32(sh + 36);
        if (!s->vsize)
            s->vsize = rawsz;

        uint32_t copy = rawsz < s->vsize ? rawsz : s->vsize;
        if ((uint64_t)s->rva + s->vsize > img->size ||
            (uint64_t)rawoff + copy > len) {
            fprintf(stderr, "%s: section %s out of bounds\n", path, s->name);
            goto out;
        }
        memcpy(img->base + s->rva, f + rawoff, copy);
    }
    img->nsections = nsec;

    if ((uint64_t)(uintptr_t)img->base != img->preferred && rel_size) {
        if (apply_relocs(img, rel_rva, rel_size))
            goto out;
    }
    rc = 0;
out:
    free(f);
    return rc;
}

int pe_protect(pe_image *img)
{
    long pg = sysconf(_SC_PAGESIZE);
    for (uint32_t i = 0; i < img->nsections; i++) {
        pe_section *s = &img->sec[i];
        uintptr_t a = (uintptr_t)img->base + s->rva;
        uintptr_t lo = a & ~(uintptr_t)(pg - 1);
        uintptr_t hi = (a + s->vsize + pg - 1) & ~(uintptr_t)(pg - 1);
        int prot = 0;
        if (s->characteristics & IMAGE_SCN_MEM_READ)    prot |= PROT_READ;
        if (s->characteristics & IMAGE_SCN_MEM_WRITE)   prot |= PROT_WRITE;
        if (s->characteristics & IMAGE_SCN_MEM_EXECUTE) prot |= PROT_EXEC | PROT_READ;
        /* Sections smaller than a host page may share one: never drop
         * access another section on the same page still needs. */
        if (s->vsize && (s->rva & (pg - 1)))
            prot |= PROT_READ | PROT_WRITE;
        if (mprotect((void *)lo, hi - lo, prot)) {
            perror("pe: mprotect");
            return -1;
        }
    }
    /* Veneer page: executable. */
    if (mprotect(img->veneer, 0x1000, PROT_READ | PROT_EXEC)) {
        perror("pe: mprotect veneer");
        return -1;
    }
    return 0;
}

const pe_section *pe_section_of(const pe_image *img, uint32_t rva)
{
    for (uint32_t i = 0; i < img->nsections; i++) {
        const pe_section *s = &img->sec[i];
        if (rva >= s->rva && rva < s->rva + s->vsize)
            return s;
    }
    return NULL;
}

void pe_for_each_export(const pe_image *img, pe_export_cb cb, void *user)
{
    if (!img->exp_rva)
        return;
    const uint8_t *d = img->base + img->exp_rva;
    uint32_t nfuncs = rd32(d + 20), nnames = rd32(d + 24);
    const uint8_t *funcs = img->base + rd32(d + 28);
    const uint8_t *names = img->base + rd32(d + 32);
    const uint8_t *ords  = img->base + rd32(d + 36);

    for (uint32_t i = 0; i < nnames; i++) {
        const char *name = (const char *)img->base + rd32(names + 4 * i);
        uint16_t ord = rd16(ords + 2 * i);
        if (ord >= nfuncs)
            continue;
        uint32_t frva = rd32(funcs + 4 * ord);
        int fwd = frva >= img->exp_rva && frva < img->exp_rva + img->exp_size;
        if (cb(name, img->base + frva, fwd, user))
            return;
    }
}

struct find_ctx { const char *want; void *hit; };

static int find_cb(const char *name, uint8_t *addr, int fwd, void *user)
{
    struct find_ctx *c = user;
    if (!fwd && !strcmp(name, c->want)) {
        c->hit = addr;
        return 1;
    }
    return 0;
}

void *pe_export(const pe_image *img, const char *name)
{
    struct find_ctx c = { name, NULL };
    pe_for_each_export(img, find_cb, &c);
    return c.hit;
}
