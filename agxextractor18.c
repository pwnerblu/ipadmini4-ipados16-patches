/*
 * agxextractor18.c
 *
 * Extract AGXMetalA8 (or another image) from a tvOS 18.x arm64 dyld shared
 * cache and rebuild it as a standalone Mach-O dylib that dyld can load from
 * the root filesystem of the (unofficial) iPadOS 18.x iPad mini 4 port.
 *
 * tvOS 18 version of agxextractor17.c; same command line. Difference:
 *   - The tvOS 18 compiler loads the page of a GOT slot long before it is used, and
 *     uses it for several loads. Every ADRP is now followed through the code to all
 *     of its uses (see trace_adrp). agxextractor17 only looks a few instructions
 *     ahead and only patches the first use.
 *
 * Differences between agxextractor17.c and the tvOS 16 version, agxextractor.c:
 *   - The tvOS 17 cache builder packs __TEXT segments on 4K boundaries (tvOS 16
 *     used 16K), so __TEXT is rebased from its own start instead of from the
 *     16K page containing it. The mach header still lands at offset 0, and the
 *     move is a multiple of 4K, so ADRP page offsets stay valid.
 *   - The cache builder sets "categories optimized by dyld" in every
 *     __objc_imageinfo; it is cleared along with the other cache flags.
 * No addresses or offsets are hardcoded: everything is read from the cache.
 *
 * Usage:
 *   cc -O2 -Wall -Wextra -o agxextractor18 agxextractor18.c
 *   ./agxextractor18 [-v] [-f] [-i image] [-p profile] <tvOS dyld cache dir> <out>
 *
 *   <tvOS dyld cache dir>  e.g. rootfs16tv/System/Library/Caches/com.apple.dyld
 *                          (a path to dyld_shared_cache_arm64 itself also works)
 *   <out>                  output AGXMetalA8 binary
 *   -i image               install path of the image to extract
 *                          (default /System/Library/Extensions/AGXMetalA8.bundle/AGXMetalA8)
 *   -p profile             force the value returned by -[AGX*Device featureProfile]
 *                          (default: tvOS family -> matching iOS family, A8 -> 1)
 *   -f                     write the output even if some references stayed unresolved
 *   -v                     verbose
 *
 * The output is unsigned: sign it (ldid -S / codesign -f -s -) and get it
 * trusted the same way as the rest of the port before installing it to
 * /System/Library/Extensions/AGXMetalA8.bundle/AGXMetalA8.
 *
 * What it does (tvOS 18 split caches, arm64, slide info v2):
 *   - Gathers __TEXT/__DATA_CONST/__DATA from the subcaches and lays them out
 *     contiguously with 16K segment alignment instead of the ~750 MB cache gaps.
 *     ADRPs and the few TEXT->DATA relative references are re-encoded.
 *   - Walks the slide info chains of the image: internal pointers become
 *     rebases, pointers into other dylibs become named binds (names and
 *     library ordinals restored from the image's own undefined symbols), and
 *     pointers into the cache-wide selector / string pools go back to the
 *     image's own __objc_methname/__cstring copies.
 *   - Rebuilds __got from the indirect symbol table (the cache builder zeroed
 *     it and moved the GOT out of the image), regenerates __stubs, re-routes
 *     BL/B through branch islands back to __stubs, turns uniqued-GOT loads
 *     back into loads from __got, and turns direct selector ADRP+ADDs back
 *     into ADRP+LDR from __objc_selrefs.
 *   - Zeroes the method cache pointers that the cache builder prebuilds for some classes (seen
 *     from tvOS 17.5 on).
 *   - ObjC: clears OptimizedByDyld, converts relative method lists that use
 *     shared-cache selector offsets back to selref offsets, clears the
 *     fixed-up bits of method lists and protocols.
 *   - Fixes the __unwind_info personality and LSDA type tables.
 *   - Emits LC_DYLD_INFO_ONLY rebase/bind opcodes, a symbol table (locals
 *     from the .symbols subcache when present), clears MH_DYLIB_IN_CACHE.
 *   - LC_BUILD_VERSION platform -> 2 (iOS).
 *   - featureProfile: tvOS GPU family 1 (30000) -> MTLFeatureSet_iOS_GPUFamily2_v1 (1).
 *   - Shader compiles that failed are no longer remembered, so QuartzCore's retry without
 *     the binary archive really compiles (see patch_failed_compiles).
 *   - Texture descriptor loads follow iPadOS's layout, so memoryless textures stay out of the
 *     kernel's resource lists (see patch_texture_descriptor).
 *
 * Needs on-device validation.
 */

#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

/* ---------------------------------------------------------------- consts */

#define MH_MAGIC_64              0xfeedfacfu
#define MH_DYLIB_IN_CACHE        0x80000000u

#define LC_REQ_DYLD              0x80000000u
#define LC_SEGMENT_64            0x19u
#define LC_SYMTAB                0x2u
#define LC_DYSYMTAB              0xbu
#define LC_LOAD_DYLIB            0xcu
#define LC_ID_DYLIB              0xdu
#define LC_LOAD_WEAK_DYLIB       (0x18u | LC_REQ_DYLD)
#define LC_REEXPORT_DYLIB        (0x1fu | LC_REQ_DYLD)
#define LC_LOAD_UPWARD_DYLIB     (0x23u | LC_REQ_DYLD)
#define LC_LAZY_LOAD_DYLIB       0x20u
#define LC_CODE_SIGNATURE        0x1du
#define LC_SEGMENT_SPLIT_INFO    0x1eu
#define LC_DYLD_INFO             0x22u
#define LC_DYLD_INFO_ONLY        (0x22u | LC_REQ_DYLD)
#define LC_VERSION_MIN_IPHONEOS  0x25u
#define LC_FUNCTION_STARTS       0x26u
#define LC_DATA_IN_CODE          0x29u
#define LC_VERSION_MIN_TVOS      0x2fu
#define LC_BUILD_VERSION         0x32u
#define LC_DYLD_EXPORTS_TRIE     (0x33u | LC_REQ_DYLD)
#define LC_DYLD_CHAINED_FIXUPS   (0x34u | LC_REQ_DYLD)

#define PLATFORM_IOS             2u
#define PLATFORM_TVOS            3u

#define S_ZEROFILL               0x1u
#define S_CSTRING_LITERALS       0x2u
#define S_NON_LAZY_SYMBOL_POINTERS 0x6u
#define S_SYMBOL_STUBS           0x8u
#define S_ATTR_PURE_INSTRUCTIONS 0x80000000u
#define S_ATTR_SOME_INSTRUCTIONS 0x00000400u

#define INDIRECT_SYMBOL_LOCAL    0x80000000u
#define INDIRECT_SYMBOL_ABS      0x40000000u

#define N_WEAK_REF               0x0040
#define N_TYPE                   0x0e
#define N_SECT                   0x0e
#define N_STAB                   0xe0

#define EXPORT_SYMBOL_FLAGS_KIND_MASK      0x03
#define EXPORT_SYMBOL_FLAGS_KIND_ABSOLUTE  0x02
#define EXPORT_SYMBOL_FLAGS_REEXPORT       0x08
#define EXPORT_SYMBOL_FLAGS_STUB_AND_RESOLVER 0x10

#define REBASE_TYPE_POINTER                1
#define REBASE_OPCODE_DONE                 0x00
#define REBASE_OPCODE_SET_TYPE_IMM         0x10
#define REBASE_OPCODE_SET_SEGMENT_AND_OFFSET_ULEB 0x20
#define REBASE_OPCODE_DO_REBASE_IMM_TIMES  0x50
#define REBASE_OPCODE_DO_REBASE_ULEB_TIMES 0x60

#define BIND_TYPE_POINTER                  1
#define BIND_SYMBOL_FLAGS_WEAK_IMPORT      0x1
#define BIND_SPECIAL_DYLIB_SELF            0
#define BIND_SPECIAL_DYLIB_MAIN_EXECUTABLE (-1)
#define BIND_SPECIAL_DYLIB_FLAT_LOOKUP     (-2)
#define BIND_OPCODE_DONE                   0x00
#define BIND_OPCODE_SET_DYLIB_ORDINAL_IMM  0x10
#define BIND_OPCODE_SET_DYLIB_ORDINAL_ULEB 0x20
#define BIND_OPCODE_SET_DYLIB_SPECIAL_IMM  0x30
#define BIND_OPCODE_SET_SYMBOL_TRAILING_FLAGS_IMM 0x40
#define BIND_OPCODE_SET_TYPE_IMM           0x50
#define BIND_OPCODE_SET_ADDEND_SLEB        0x60
#define BIND_OPCODE_SET_SEGMENT_AND_OFFSET_ULEB 0x70
#define BIND_OPCODE_DO_BIND                0x90

#define SLIDE_PAGE_ATTR_EXTRA     0x8000
#define SLIDE_PAGE_ATTR_NO_REBASE 0x4000
#define SLIDE_PAGE_VALUE          0x3fff

#define PAGE4K                    0x1000ull
#define PAGE16K                   0x4000ull

/* objc */
#define OBJC_IMAGE_DYLD_CATEGORIES_OPTIMIZED (1u << 0)
#define OBJC_IMAGE_OPTIMIZED_BY_DYLD        (1u << 3)
#define OBJC_IMAGE_OPTIMIZED_BY_DYLD_CLOSURE (1u << 7)
#define OBJC_IMAGE_CACHE_FLAGS              (OBJC_IMAGE_DYLD_CATEGORIES_OPTIMIZED | \
                                             OBJC_IMAGE_OPTIMIZED_BY_DYLD | OBJC_IMAGE_OPTIMIZED_BY_DYLD_CLOSURE)
#define METHOD_LIST_SMALL                   0x80000000u
#define METHOD_LIST_SELECTORS_DIRECT        0x40000000u
#define METHOD_LIST_FLAGS_MASK              0xffff0003u
#define PROTOCOL_CACHE_FLAGS                (7u << 29) /* FIXED_UP_1/2, IS_CANONICAL */
#define FAST_DATA_MASK                      0x00007ffffffffff8ull

/* MTLFeatureSet values */
#define MTL_FS_IOS_GPUFAMILY2_V1   1u
#define MTL_FS_IOS_GPUFAMILY3_V1   4u
#define MTL_FS_TVOS_FIRST          30000u
#define MTL_FS_TVOS_LAST           30005u

/* ---------------------------------------------------------------- utils */

static int verbose;

static void die(const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    fprintf(stderr, "error: ");
    vfprintf(stderr, fmt, ap);
    fprintf(stderr, "\n");
    va_end(ap);
    exit(1);
}

static void note(const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    vfprintf(stdout, fmt, ap);
    va_end(ap);
}

static void vnote(const char *fmt, ...)
{
    va_list ap;
    if (!verbose)
        return;
    va_start(ap, fmt);
    vfprintf(stdout, fmt, ap);
    va_end(ap);
}

static void *xcalloc(size_t n, size_t s)
{
    void *p = calloc(n ? n : 1, s ? s : 1);
    if (!p)
        die("out of memory");
    return p;
}

static void *xrealloc(void *p, size_t n)
{
    p = realloc(p, n ? n : 1);
    if (!p)
        die("out of memory");
    return p;
}

static inline uint32_t rd32(const void *p) { uint32_t v; memcpy(&v, p, 4); return v; }
static inline uint64_t rd64(const void *p) { uint64_t v; memcpy(&v, p, 8); return v; }
static inline void wr32(void *p, uint32_t v) { memcpy(p, &v, 4); }
static inline void wr64(void *p, uint64_t v) { memcpy(p, &v, 8); }
static inline uint64_t align_up(uint64_t v, uint64_t a) { return (v + a - 1) & ~(a - 1); }
static inline int64_t sext(uint64_t v, int bits) { return (int64_t)(v << (64 - bits)) >> (64 - bits); }

static uint64_t read_uleb(const uint8_t **pp, const uint8_t *end)
{
    uint64_t r = 0;
    int s = 0;
    const uint8_t *p = *pp;
    while (p < end) {
        uint8_t b = *p++;
        if (s < 64)
            r |= (uint64_t)(b & 0x7f) << s;
        s += 7;
        if (!(b & 0x80))
            break;
    }
    *pp = p;
    return r;
}

static int64_t read_sleb(const uint8_t **pp, const uint8_t *end)
{
    int64_t r = 0;
    int s = 0;
    uint8_t b = 0;
    const uint8_t *p = *pp;
    while (p < end) {
        b = *p++;
        if (s < 64)
            r |= (int64_t)(b & 0x7f) << s;
        s += 7;
        if (!(b & 0x80))
            break;
    }
    if (s < 64 && (b & 0x40))
        r |= -((int64_t)1 << s);
    *pp = p;
    return r;
}

/* growable byte buffer */
typedef struct { uint8_t *d; size_t n, cap; } buf_t;

static void buf_put(buf_t *b, const void *p, size_t n)
{
    if (b->n + n > b->cap) {
        b->cap = (b->n + n) * 2 + 256;
        b->d = xrealloc(b->d, b->cap);
    }
    memcpy(b->d + b->n, p, n);
    b->n += n;
}
static void buf_u8(buf_t *b, uint8_t v) { buf_put(b, &v, 1); }
static void buf_uleb(buf_t *b, uint64_t v)
{
    do {
        uint8_t c = v & 0x7f;
        v >>= 7;
        if (v)
            c |= 0x80;
        buf_u8(b, c);
    } while (v);
}
static void buf_sleb(buf_t *b, int64_t v)
{
    int more = 1;
    while (more) {
        uint8_t c = v & 0x7f;
        v >>= 7;
        if ((v == 0 && !(c & 0x40)) || (v == -1 && (c & 0x40)))
            more = 0;
        else
            c |= 0x80;
        buf_u8(b, c);
    }
}
static void buf_align(buf_t *b, size_t a)
{
    while (b->n % a)
        buf_u8(b, 0);
}

/* string -> value hash map (strings are not copied) */
typedef struct { const char *k; uint64_t v; } hent_t;
typedef struct { hent_t *e; size_t cap, n; } hmap_t;

static uint64_t hstr(const char *s)
{
    uint64_t h = 1469598103934665603ull;
    while (*s)
        h = (h ^ (uint8_t)*s++) * 1099511628211ull;
    return h;
}

static void hm_grow(hmap_t *m);
static void hm_put(hmap_t *m, const char *k, uint64_t v, int overwrite)
{
    if ((m->n + 1) * 2 > m->cap)
        hm_grow(m);
    size_t i = hstr(k) & (m->cap - 1);
    while (m->e[i].k) {
        if (!strcmp(m->e[i].k, k)) {
            if (overwrite)
                m->e[i].v = v;
            return;
        }
        i = (i + 1) & (m->cap - 1);
    }
    m->e[i].k = k;
    m->e[i].v = v;
    m->n++;
}
static void hm_grow(hmap_t *m)
{
    hmap_t n = { 0 };
    n.cap = m->cap ? m->cap * 2 : 1024;
    n.e = xcalloc(n.cap, sizeof(hent_t));
    for (size_t i = 0; i < m->cap; i++)
        if (m->e[i].k)
            hm_put(&n, m->e[i].k, m->e[i].v, 0);
    free(m->e);
    *m = n;
}
static int hm_get(const hmap_t *m, const char *k, uint64_t *v)
{
    if (!m->cap)
        return 0;
    size_t i = hstr(k) & (m->cap - 1);
    while (m->e[i].k) {
        if (!strcmp(m->e[i].k, k)) {
            if (v)
                *v = m->e[i].v;
            return 1;
        }
        i = (i + 1) & (m->cap - 1);
    }
    return 0;
}

/* ---------------------------------------------------------------- cache */

typedef struct {
    const uint8_t *d;
    size_t size;
    char name[96];
} cfile_t;

typedef struct {
    uint64_t addr, size, fileoff;
    uint32_t maxprot, initprot;
    const cfile_t *f;
    const uint8_t *slide; /* dyld_cache_slide_info2, or NULL */
    uint64_t delta_mask, value_add;
} cmap_t;

typedef struct {
    char name[17];
    uint64_t vm, vmsize, fileoff, filesize;
} iseg_t;

typedef struct export_s {
    const char *name;
    uint64_t addr;
} export_t;

typedef struct {
    const char *path;
    const char *install;
    uint64_t base;
    int nsegs;
    iseg_t segs[12];
    int ndeps;
    int *deps;          /* image indexes, -1 when missing */
    uint32_t *depkind;  /* load command */
    const uint8_t *trie;
    uint32_t trie_size;
    export_t *exps;     /* lazily built, sorted by addr */
    int nexps, exps_loaded;
} image_t;

typedef struct { uint64_t start, end; int img, kind; } range_t;

#define RANGE_PLAIN    0
#define RANGE_OBJC_RO  1 /* libobjc __OBJC_RO: cache-wide selector/string pool */
#define RANGE_OBJC_RW  2 /* libobjc __OBJC_RW: canonical protocols */

static cfile_t files[128];
static int nfiles;
static cmap_t maps[256];
static int nmaps;
static const uint8_t *mainhdr;
static uint64_t cache_base;
static image_t *images;
static int nimages;
static hmap_t path_map;
static range_t *ranges;   /* image segments, sorted */
static int nranges;
static range_t *sranges;  /* cstring sections of all images, sorted */
static int nsranges;
static const cfile_t *symfile;

static const cfile_t *map_file(const char *path, int must)
{
    int fd = open(path, O_RDONLY);
    if (fd < 0) {
        if (must)
            die("open %s: %s", path, strerror(errno));
        return NULL;
    }
    struct stat st;
    if (fstat(fd, &st) < 0)
        die("stat %s: %s", path, strerror(errno));
    void *p = mmap(NULL, (size_t)st.st_size, PROT_READ, MAP_PRIVATE, fd, 0);
    if (p == MAP_FAILED)
        die("mmap %s: %s", path, strerror(errno));
    close(fd);
    if (nfiles >= (int)(sizeof(files) / sizeof(files[0])))
        die("too many cache files");
    cfile_t *f = &files[nfiles++];
    f->d = p;
    f->size = (size_t)st.st_size;
    const char *b = strrchr(path, '/');
    snprintf(f->name, sizeof(f->name), "%s", b ? b + 1 : path);
    return f;
}

static void add_mappings(const cfile_t *f)
{
    const uint8_t *h = f->d;
    if (f->size < 0x200 || memcmp(h, "dyld_v1", 7))
        die("%s: not a dyld shared cache", f->name);
    uint32_t moff = rd32(h + 0x10), mcnt = rd32(h + 0x14);
    uint32_t msoff = 0, mscnt = 0;
    if (moff > 0x138) {
        msoff = rd32(h + 0x138);
        mscnt = rd32(h + 0x13c);
    }
    for (uint32_t i = 0; i < mcnt; i++) {
        const uint8_t *m = h + moff + 32 * i;
        cmap_t *c = &maps[nmaps++];
        if (nmaps > (int)(sizeof(maps) / sizeof(maps[0])))
            die("too many mappings");
        memset(c, 0, sizeof(*c));
        c->addr = rd64(m);
        c->size = rd64(m + 8);
        c->fileoff = rd64(m + 16);
        c->maxprot = rd32(m + 24);
        c->initprot = rd32(m + 28);
        c->f = f;
        if (mscnt == mcnt) {
            const uint8_t *s = h + msoff + 56 * i;
            uint64_t so = rd64(s + 24), ss = rd64(s + 32);
            if (so && ss) {
                if (so + ss > f->size)
                    die("%s: bad slide info", f->name);
                c->slide = f->d + so;
                uint32_t ver = rd32(c->slide);
                if (ver != 2)
                    die("%s: slide info v%u unsupported (expected v2, arm64 cache)", f->name, ver);
                c->delta_mask = rd64(c->slide + 24);
                c->value_add = rd64(c->slide + 32);
            }
        }
    }
}

static const cmap_t *find_map(uint64_t a)
{
    for (int i = 0; i < nmaps; i++)
        if (a >= maps[i].addr && a < maps[i].addr + maps[i].size)
            return &maps[i];
    return NULL;
}

static const uint8_t *vmp(uint64_t a, uint64_t n)
{
    const cmap_t *m = find_map(a);
    if (!m || a + n > m->addr + m->size)
        return NULL;
    uint64_t o = m->fileoff + (a - m->addr);
    if (o + n > m->f->size)
        return NULL;
    return m->f->d + o;
}

static const uint8_t *vmp_must(uint64_t a, uint64_t n)
{
    const uint8_t *p = vmp(a, n);
    if (!p)
        die("cache address 0x%llx (+0x%llx) not mapped", (unsigned long long)a, (unsigned long long)n);
    return p;
}

/* C string at a cache address, NULL if unmapped or unterminated */
static const char *vmstr(uint64_t a)
{
    const cmap_t *m = find_map(a);
    if (!m)
        return NULL;
    uint64_t o = m->fileoff + (a - m->addr);
    uint64_t lim = m->fileoff + m->size;
    if (lim > m->f->size)
        lim = m->f->size;
    if (o >= lim)
        return NULL;
    const char *s = (const char *)m->f->d + o;
    if (!memchr(s, 0, lim - o))
        return NULL;
    return s;
}

/* read a pointer in the cache, undoing slide-info v2 chain encoding */
static uint64_t vmptr(uint64_t a)
{
    const cmap_t *m = find_map(a);
    const uint8_t *p = vmp_must(a, 8);
    uint64_t raw = rd64(p);
    if (m && m->slide) {
        uint64_t v = raw & ~m->delta_mask;
        return v ? v + m->value_add : 0;
    }
    return raw;
}

static void open_cache(const char *arg)
{
    char dir[1024], path[1200];
    struct stat st;
    if (stat(arg, &st) < 0)
        die("%s: %s", arg, strerror(errno));
    if (S_ISDIR(st.st_mode)) {
        snprintf(dir, sizeof(dir), "%s", arg);
        snprintf(path, sizeof(path), "%s/dyld_shared_cache_arm64", dir);
    } else {
        snprintf(path, sizeof(path), "%s", arg);
        snprintf(dir, sizeof(dir), "%s", arg);
        char *s = strrchr(dir, '/');
        if (s)
            *s = 0;
        else
            strcpy(dir, ".");
    }
    const cfile_t *mf = map_file(path, 1);
    mainhdr = mf->d;
    if (memcmp(mainhdr, "dyld_v1   arm64", 16))
        die("%s: expected an arm64 (not arm64e) dyld cache, magic is '%.16s'", path, (const char *)mainhdr);
    uint32_t moff = rd32(mainhdr + 0x10);
    uint32_t platform = rd32(mainhdr + 0xd8);
    if (platform != PLATFORM_TVOS)
        note("warning: cache platform is %u, expected 3 (tvOS)\n", platform);
    add_mappings(mf);
    cache_base = maps[0].addr;

    /* subcaches */
    if (moff > 0x18c) {
        uint32_t soff = rd32(mainhdr + 0x188), scnt = rd32(mainhdr + 0x18c);
        int v2 = moff > 0x1c8; /* entries with fileSuffix */
        for (uint32_t i = 0; i < scnt; i++) {
            char sub[1300];
            if (v2) {
                const char *suf = (const char *)mainhdr + soff + 56 * i + 24;
                snprintf(sub, sizeof(sub), "%s.%.31s", path, suf[0] == '.' ? suf + 1 : suf);
            } else {
                snprintf(sub, sizeof(sub), "%s.%u", path, i + 1);
            }
            const cfile_t *sf = map_file(sub, 1);
            if (memcmp(sf->d + 0x58, mainhdr + soff + (v2 ? 56 : 24) * i, 16))
                die("%s: UUID does not match the main cache", sub);
            add_mappings(sf);
        }
    }
    /* .symbols (optional, local symbols) */
    char sympath[1300];
    snprintf(sympath, sizeof(sympath), "%s.symbols", path);
    symfile = map_file(sympath, 0);
    if (symfile && memcmp(symfile->d + 0x58, mainhdr + 0x190, 16)) {
        note("warning: %s UUID mismatch, ignoring local symbols\n", symfile->name);
        symfile = NULL;
    }
    (void)dir;
}

/* ---------------------------------------------------------------- images */

static int cmp_range(const void *a, const void *b)
{
    const range_t *x = a, *y = b;
    return x->start < y->start ? -1 : x->start > y->start;
}

static int find_range(const range_t *r, int n, uint64_t a)
{
    int lo = 0, hi = n - 1, best = -1;
    while (lo <= hi) {
        int mid = (lo + hi) / 2;
        if (r[mid].start <= a) {
            best = mid;
            lo = mid + 1;
        } else {
            hi = mid - 1;
        }
    }
    if (best >= 0 && a < r[best].end)
        return best;
    return -1;
}

static int owner_of(uint64_t a)
{
    int i = find_range(ranges, nranges, a);
    return i < 0 ? -1 : ranges[i].img;
}

static int range_kind(uint64_t a)
{
    int i = find_range(ranges, nranges, a);
    return i < 0 ? -1 : ranges[i].kind;
}

static int in_any_cstring(uint64_t a)
{
    return find_range(sranges, nsranges, a) >= 0;
}

static const uint8_t *img_lc(const image_t *im, uint32_t *ncmds)
{
    const uint8_t *h = vmp_must(im->base, 32);
    if (rd32(h) != MH_MAGIC_64)
        die("bad mach header at 0x%llx (%s)", (unsigned long long)im->base, im->path);
    *ncmds = rd32(h + 16);
    return vmp_must(im->base + 32, rd32(h + 20));
}

static const iseg_t *img_seg(const image_t *im, const char *name)
{
    for (int i = 0; i < im->nsegs; i++)
        if (!strcmp(im->segs[i].name, name))
            return &im->segs[i];
    return NULL;
}

/* translate a linkedit file offset of an image into a pointer */
static const uint8_t *img_le(const image_t *im, uint64_t off, uint64_t size)
{
    const iseg_t *le = img_seg(im, "__LINKEDIT");
    if (!le || off < le->fileoff)
        return NULL;
    return vmp(le->vm + (off - le->fileoff), size);
}

static void load_images(void)
{
    uint32_t moff = rd32(mainhdr + 0x10);
    uint32_t ioff, icnt;
    if (moff >= 0x1c8) {
        ioff = rd32(mainhdr + 0x1c0);
        icnt = rd32(mainhdr + 0x1c4);
    } else {
        ioff = rd32(mainhdr + 0x18);
        icnt = rd32(mainhdr + 0x1c);
    }
    nimages = (int)icnt;
    images = xcalloc(icnt, sizeof(image_t));
    int rcap = 4096, scap = 4096;
    ranges = xcalloc(rcap, sizeof(range_t));
    sranges = xcalloc(scap, sizeof(range_t));

    for (uint32_t i = 0; i < icnt; i++) {
        const uint8_t *e = mainhdr + ioff + 32 * i;
        image_t *im = &images[i];
        im->base = rd64(e);
        im->path = (const char *)mainhdr + rd32(e + 24);
        hm_put(&path_map, im->path, i, 0);
    }
    for (int i = 0; i < nimages; i++) {
        image_t *im = &images[i];
        uint32_t ncmds;
        const uint8_t *lc = img_lc(im, &ncmds);
        int dcap = 0;
        for (uint32_t k = 0; k < ncmds; k++) {
            uint32_t cmd = rd32(lc), cs = rd32(lc + 4);
            if (cmd == LC_SEGMENT_64 && im->nsegs < 12) {
                iseg_t *s = &im->segs[im->nsegs++];
                memcpy(s->name, lc + 8, 16);
                s->vm = rd64(lc + 24);
                s->vmsize = rd64(lc + 32);
                s->fileoff = rd64(lc + 40);
                s->filesize = rd64(lc + 48);
                if (strcmp(s->name, "__LINKEDIT")) {
                    if (nranges == rcap)
                        ranges = xrealloc(ranges, sizeof(range_t) * (rcap *= 2));
                    int kind = !strcmp(s->name, "__OBJC_RO") ? RANGE_OBJC_RO
                               : !strcmp(s->name, "__OBJC_RW") ? RANGE_OBJC_RW : RANGE_PLAIN;
                    ranges[nranges++] = (range_t){ s->vm, s->vm + s->vmsize, i, kind };
                }
                uint32_t nsect = rd32(lc + 64);
                for (uint32_t j = 0; j < nsect; j++) {
                    const uint8_t *sp = lc + 72 + 80 * j;
                    if ((rd32(sp + 64) & 0xff) == S_CSTRING_LITERALS) {
                        if (nsranges == scap)
                            sranges = xrealloc(sranges, sizeof(range_t) * (scap *= 2));
                        sranges[nsranges++] = (range_t){ rd64(sp + 32), rd64(sp + 32) + rd64(sp + 40), i, 0 };
                    }
                }
            } else if (cmd == LC_ID_DYLIB) {
                im->install = (const char *)lc + rd32(lc + 8);
            } else if (cmd == LC_LOAD_DYLIB || cmd == LC_LOAD_WEAK_DYLIB || cmd == LC_REEXPORT_DYLIB ||
                       cmd == LC_LOAD_UPWARD_DYLIB || cmd == LC_LAZY_LOAD_DYLIB) {
                if (im->ndeps == dcap) {
                    dcap = dcap ? dcap * 2 : 16;
                    im->deps = xrealloc(im->deps, sizeof(int) * dcap);
                    im->depkind = xrealloc(im->depkind, sizeof(uint32_t) * dcap);
                }
                /* stash the path pointer temporarily in deps via path_map lookup later */
                im->depkind[im->ndeps] = cmd;
                im->deps[im->ndeps] = -1;
                im->ndeps++;
            } else if (cmd == LC_DYLD_EXPORTS_TRIE || cmd == LC_DYLD_INFO || cmd == LC_DYLD_INFO_ONLY) {
                uint32_t off = cmd == LC_DYLD_EXPORTS_TRIE ? rd32(lc + 8) : rd32(lc + 40);
                uint32_t sz = cmd == LC_DYLD_EXPORTS_TRIE ? rd32(lc + 12) : rd32(lc + 44);
                if (sz) {
                    im->trie = img_le(im, off, sz);
                    im->trie_size = im->trie ? sz : 0;
                }
            }
            lc += cs;
        }
        if (im->install)
            hm_put(&path_map, im->install, (uint64_t)i, 0);
    }
    /* resolve dependency paths now that every install name is known */
    for (int i = 0; i < nimages; i++) {
        image_t *im = &images[i];
        uint32_t ncmds;
        const uint8_t *lc = img_lc(im, &ncmds);
        int d = 0;
        for (uint32_t k = 0; k < ncmds && d < im->ndeps; k++) {
            uint32_t cmd = rd32(lc), cs = rd32(lc + 4);
            if (cmd == LC_LOAD_DYLIB || cmd == LC_LOAD_WEAK_DYLIB || cmd == LC_REEXPORT_DYLIB ||
                cmd == LC_LOAD_UPWARD_DYLIB || cmd == LC_LAZY_LOAD_DYLIB) {
                uint64_t v;
                if (hm_get(&path_map, (const char *)lc + rd32(lc + 8), &v))
                    im->deps[d] = (int)v;
                d++;
            }
            lc += cs;
        }
    }
    qsort(ranges, nranges, sizeof(range_t), cmp_range);
    qsort(sranges, nsranges, sizeof(range_t), cmp_range);
}

/* --- export tries --- */

/* returns pointer to terminal info of `sym`, or NULL */
static const uint8_t *trie_find(const uint8_t *start, uint32_t size, const char *sym)
{
    const uint8_t *end = start + size, *p = start;
    const char *s = sym;
    int guard = 0;
    while (p < end && guard++ < 4096) {
        const uint8_t *q = p;
        uint64_t term = read_uleb(&q, end);
        if (*s == 0 && term)
            return q;
        const uint8_t *ch = q + term;
        if (ch >= end)
            return NULL;
        uint8_t n = *ch++;
        const uint8_t *c = ch;
        uint64_t next = 0;
        int found = 0;
        for (uint8_t i = 0; i < n && c < end; i++) {
            const char *ss = s;
            int match = 1;
            while (c < end && *c) {
                if (match && *ss && (char)*c == *ss)
                    ss++;
                else
                    match = 0;
                c++;
            }
            c++;
            uint64_t off = read_uleb(&c, end);
            if (match) {
                s = ss;
                next = off;
                found = 1;
                break;
            }
        }
        if (!found || next >= size)
            return NULL;
        p = start + next;
    }
    return NULL;
}

static int resolve_in(int img, const char *sym, int depth, uint64_t *out);

static int resolve_ordinal(int img, int ord, const char *sym, int depth, uint64_t *out)
{
    image_t *im = &images[img];
    if (ord == 0)
        return resolve_in(img, sym, depth + 1, out);
    if (ord == 0xfe || ord == -2) { /* flat */
        for (int d = 0; d < im->ndeps; d++)
            if (im->deps[d] >= 0 && resolve_in(im->deps[d], sym, depth + 1, out))
                return 1;
        return 0;
    }
    if (ord < 1 || ord > im->ndeps || im->deps[ord - 1] < 0)
        return 0;
    return resolve_in(im->deps[ord - 1], sym, depth + 1, out);
}

static int resolve_in(int img, const char *sym, int depth, uint64_t *out)
{
    if (img < 0 || depth > 24)
        return 0;
    image_t *im = &images[img];
    if (im->trie) {
        const uint8_t *end = im->trie + im->trie_size;
        const uint8_t *t = trie_find(im->trie, im->trie_size, sym);
        if (t) {
            uint64_t flags = read_uleb(&t, end);
            if (flags & EXPORT_SYMBOL_FLAGS_REEXPORT) {
                int ord = (int)read_uleb(&t, end);
                const char *imp = (const char *)t;
                return resolve_ordinal(img, ord, *imp ? imp : sym, depth, out);
            }
            uint64_t v = read_uleb(&t, end);
            if ((flags & EXPORT_SYMBOL_FLAGS_KIND_MASK) == EXPORT_SYMBOL_FLAGS_KIND_ABSOLUTE)
                *out = v;
            else
                *out = im->base + v;
            return 1;
        }
    }
    for (int d = 0; d < im->ndeps; d++)
        if (im->depkind[d] == LC_REEXPORT_DYLIB && resolve_in(im->deps[d], sym, depth + 1, out))
            return 1;
    return 0;
}

/* enumerate all non-reexport exports of an image (for reverse lookups) */
typedef struct { export_t *v; int n, cap; } explist_t;

static void trie_walk(const image_t *im, const uint8_t *node, char *name, int nlen, explist_t *L, int depth)
{
    const uint8_t *start = im->trie, *end = im->trie + im->trie_size;
    if (node >= end || depth > 128)
        return;
    const uint8_t *p = node;
    uint64_t term = read_uleb(&p, end);
    if (term) {
        const uint8_t *t = p;
        uint64_t flags = read_uleb(&t, end);
        if (!(flags & EXPORT_SYMBOL_FLAGS_REEXPORT) &&
            (flags & EXPORT_SYMBOL_FLAGS_KIND_MASK) != EXPORT_SYMBOL_FLAGS_KIND_ABSOLUTE) {
            uint64_t v = read_uleb(&t, end);
            if (L->n == L->cap) {
                L->cap = L->cap ? L->cap * 2 : 256;
                L->v = xrealloc(L->v, sizeof(export_t) * L->cap);
            }
            name[nlen] = 0;
            L->v[L->n].name = strdup(name);
            L->v[L->n].addr = im->base + v;
            L->n++;
        }
    }
    const uint8_t *c = p + term;
    if (c >= end)
        return;
    uint8_t n = *c++;
    for (uint8_t i = 0; i < n && c < end; i++) {
        int l = nlen;
        while (c < end && *c) {
            if (l < 4095)
                name[l++] = (char)*c;
            c++;
        }
        c++;
        uint64_t off = read_uleb(&c, end);
        if (off < im->trie_size)
            trie_walk(im, start + off, name, l, L, depth + 1);
    }
}

static int cmp_export(const void *a, const void *b)
{
    const export_t *x = a, *y = b;
    return x->addr < y->addr ? -1 : x->addr > y->addr;
}

static void load_exports(image_t *im)
{
    if (im->exps_loaded)
        return;
    im->exps_loaded = 1;
    if (!im->trie)
        return;
    explist_t L = { 0 };
    char name[4096];
    trie_walk(im, im->trie, name, 0, &L, 0);
    qsort(L.v, L.n, sizeof(export_t), cmp_export);
    im->exps = L.v;
    im->nexps = L.n;
}

/* export of image `img` at or just below `a` (within maxdelta) */
static const export_t *export_near(int img, uint64_t a, uint64_t maxdelta)
{
    image_t *im = &images[img];
    load_exports(im);
    int lo = 0, hi = im->nexps - 1, best = -1;
    while (lo <= hi) {
        int mid = (lo + hi) / 2;
        if (im->exps[mid].addr <= a) {
            best = mid;
            lo = mid + 1;
        } else {
            hi = mid - 1;
        }
    }
    if (best < 0 || a - im->exps[best].addr > maxdelta)
        return NULL;
    /* prefer the first export with that address */
    while (best > 0 && im->exps[best - 1].addr == im->exps[best].addr)
        best--;
    return &im->exps[best];
}

static int reexports(int from, int target, int depth)
{
    if (from == target)
        return 1;
    if (from < 0 || depth > 16)
        return 0;
    image_t *im = &images[from];
    for (int d = 0; d < im->ndeps; d++)
        if (im->depkind[d] == LC_REEXPORT_DYLIB && reexports(im->deps[d], target, depth + 1))
            return 1;
    return 0;
}

/* ---------------------------------------------------------------- target */

typedef struct {
    char segname[17], sectname[17];
    uint64_t addr, size;
    uint32_t align, flags, r1, r2;
    int seg;
} sect_t;

typedef struct {
    char name[17];
    uint64_t vm, vmsize, filesize;
    uint32_t maxprot, initprot, flags;
    uint64_t abase;          /* old address that maps to new_vm: __TEXT start, else vm rounded down to 16K */
    uint64_t new_vm, new_vmsize, new_fileoff, new_filesize;
    uint8_t *buf;            /* new contents, new_filesize bytes */
    int first_sect, nsects;
} seg_t;

typedef struct {
    const char *name;
    uint8_t type, sect;
    uint16_t desc;
    int ordinal;     /* as encoded in n_desc */
    int weak;
    int resolved;
    uint64_t addr;   /* tvOS cache address */
    int got_slot;    /* -1 if none */
    int stub;        /* -1 if none */
} import_t;

typedef struct {
    uint64_t loc;     /* new vm address */
    int seg;
    int bind;
    uint64_t target;  /* rebase: new vm target */
    const char *name; /* bind */
    int ordinal;
    int weak;
    int64_t addend;
} fix_t;

static int tgt;                 /* image index */
static image_t *T;
static seg_t segs[12];
static int nsegs, le_seg = -1;
static sect_t sects[64];
static int nsects;
static const uint8_t *tlc;      /* original load commands */
static uint32_t tncmds, tsizeofcmds, tflags;
static import_t *imports;
static int nimports;
static uint32_t *indirect;
static uint32_t nindirect;
static fix_t *fixes;
static int nfixes, capfixes;
static uint64_t selbase;
static int unresolved;
static hmap_t own_strings;      /* string -> old address in image */
static hmap_t selref_by_str;    /* selector string -> old selref address */

typedef struct { uint64_t addr; int imp; } aimp_t;
static aimp_t *imp_by_addr;
static int nimp_by_addr;

static int sect_by_name(const char *seg, const char *sect)
{
    for (int i = 0; i < nsects; i++)
        if (!strcmp(sects[i].sectname, sect) && (!seg || !strcmp(sects[i].segname, seg)))
            return i;
    return -1;
}

static int seg_of_old(uint64_t a)
{
    for (int i = 0; i < nsegs; i++)
        if (i != le_seg && a >= segs[i].abase && a < segs[i].vm + segs[i].vmsize)
            return i;
    return -1;
}

static int in_image(uint64_t a)
{
    for (int i = 0; i < nsegs; i++)
        if (i != le_seg && a >= segs[i].vm && a < segs[i].vm + segs[i].vmsize)
            return 1;
    return 0;
}

/* inside the image, or one past the end of a segment */
static int in_image_or_end(uint64_t a)
{
    for (int i = 0; i < nsegs; i++)
        if (i != le_seg && a >= segs[i].vm && a <= segs[i].vm + segs[i].vmsize)
            return 1;
    return 0;
}

static uint64_t map_old(uint64_t a)
{
    int s = seg_of_old(a);
    if (s < 0) {
        /* allow one-past-the-end pointers */
        for (int i = 0; i < nsegs; i++)
            if (i != le_seg && a == segs[i].vm + segs[i].vmsize)
                return segs[i].new_vm + (a - segs[i].abase);
        die("internal: address 0x%llx is not in the image", (unsigned long long)a);
    }
    return segs[s].new_vm + (a - segs[s].abase);
}

/* pointer into the new segment buffers for an old address */
static uint8_t *outp(uint64_t a, uint64_t n)
{
    int s = seg_of_old(a);
    if (s < 0)
        die("internal: no output for 0x%llx", (unsigned long long)a);
    uint64_t o = a - segs[s].abase;
    if (o + n > segs[s].new_filesize)
        die("internal: 0x%llx outside file data of %s", (unsigned long long)a, segs[s].name);
    return segs[s].buf + o;
}

static void add_fix(fix_t f)
{
    if (nfixes == capfixes) {
        capfixes = capfixes ? capfixes * 2 : 4096;
        fixes = xrealloc(fixes, sizeof(fix_t) * capfixes);
    }
    fixes[nfixes++] = f;
}

static void fix_rebase(uint64_t oldloc, uint64_t newtarget)
{
    int s = seg_of_old(oldloc);
    wr64(outp(oldloc, 8), newtarget);
    add_fix((fix_t){ .loc = map_old(oldloc), .seg = s, .bind = 0, .target = newtarget });
}

static void fix_bind(uint64_t oldloc, const char *name, int ordinal, int weak, int64_t addend)
{
    int s = seg_of_old(oldloc);
    wr64(outp(oldloc, 8), 0);
    add_fix((fix_t){ .loc = map_old(oldloc), .seg = s, .bind = 1, .name = name, .ordinal = ordinal,
                     .weak = weak, .addend = addend });
}

static void remove_fix_at(uint64_t oldloc)
{
    uint64_t nl = map_old(oldloc);
    for (int i = 0; i < nfixes; i++)
        if (fixes[i].loc == nl) {
            fixes[i] = fixes[--nfixes];
            i--;
        }
}

static void unres(const char *what, uint64_t where, uint64_t target)
{
    unresolved++;
    if (verbose || unresolved <= 40)
        note("  unresolved %s at 0x%llx -> 0x%llx\n", what, (unsigned long long)where, (unsigned long long)target);
}

static void parse_target(const char *ipath)
{
    uint64_t v;
    if (!hm_get(&path_map, ipath, &v))
        die("image %s not found in the cache", ipath);
    tgt = (int)v;
    T = &images[tgt];
    const uint8_t *h = vmp_must(T->base, 32);
    if (rd32(h + 4) != 0x0100000c)
        die("%s is not arm64", ipath);
    tncmds = rd32(h + 16);
    tsizeofcmds = rd32(h + 20);
    tflags = rd32(h + 24);
    tlc = vmp_must(T->base + 32, tsizeofcmds);
    const uint8_t *lc = tlc;
    for (uint32_t k = 0; k < tncmds; k++) {
        uint32_t cmd = rd32(lc), cs = rd32(lc + 4);
        if (cmd == LC_SEGMENT_64) {
            if (nsegs >= 12)
                die("too many segments");
            seg_t *s = &segs[nsegs];
            memcpy(s->name, lc + 8, 16);
            s->vm = rd64(lc + 24);
            s->vmsize = rd64(lc + 32);
            s->filesize = rd64(lc + 48);
            s->maxprot = rd32(lc + 56);
            s->initprot = rd32(lc + 60);
            s->flags = rd32(lc + 68);
            /* __TEXT is only 4K aligned in tvOS 17 caches, but the header must be at offset 0 */
            s->abase = nsegs ? s->vm & ~(PAGE16K - 1) : s->vm;
            s->first_sect = nsects;
            s->nsects = (int)rd32(lc + 64);
            if (!strcmp(s->name, "__LINKEDIT"))
                le_seg = nsegs;
            for (int j = 0; j < s->nsects; j++) {
                const uint8_t *sp = lc + 72 + 80 * j;
                if (nsects >= 64)
                    die("too many sections");
                sect_t *x = &sects[nsects++];
                memcpy(x->sectname, sp, 16);
                memcpy(x->segname, sp + 16, 16);
                x->addr = rd64(sp + 32);
                x->size = rd64(sp + 40);
                x->align = rd32(sp + 52);
                x->flags = rd32(sp + 64);
                x->r1 = rd32(sp + 68);
                x->r2 = rd32(sp + 72);
                x->seg = nsegs;
            }
            nsegs++;
        }
        lc += cs;
    }
    if (nsegs < 2 || strcmp(segs[0].name, "__TEXT") || le_seg != nsegs - 1)
        die("unexpected segment layout");
    if (segs[0].vm != T->base)
        die("__TEXT does not start at the mach header");
    /* ADRP+ADD/LDR pairs only survive a move by a multiple of 4K */
    if (segs[0].vm & (PAGE4K - 1))
        die("__TEXT is not 4K aligned (0x%llx)", (unsigned long long)segs[0].vm);
}

static const uint8_t *find_lc(uint32_t want)
{
    const uint8_t *lc = tlc;
    for (uint32_t k = 0; k < tncmds; k++) {
        if (rd32(lc) == want)
            return lc;
        lc += rd32(lc + 4);
    }
    return NULL;
}

static void layout(void)
{
    uint64_t vm = 0, fo = 0;
    for (int i = 0; i < nsegs; i++) {
        seg_t *s = &segs[i];
        if (i == le_seg)
            continue;
        uint64_t pad = s->vm - s->abase;
        s->new_vm = vm;
        s->new_fileoff = fo;
        s->new_vmsize = align_up(pad + s->vmsize, PAGE16K);
        s->new_filesize = s->filesize ? align_up(pad + s->filesize, PAGE16K) : 0;
        s->buf = xcalloc(s->new_filesize, 1);
        if (s->filesize)
            memcpy(s->buf + pad, vmp_must(s->vm, s->filesize), s->filesize);
        vm += s->new_vmsize;
        fo += s->new_filesize;
        vnote("  %-14s 0x%09llx-0x%09llx -> 0x%07llx-0x%07llx\n", s->name, (unsigned long long)s->vm,
              (unsigned long long)(s->vm + s->vmsize), (unsigned long long)s->new_vm,
              (unsigned long long)(s->new_vm + s->new_vmsize));
    }
    segs[le_seg].new_vm = vm;
    segs[le_seg].new_fileoff = fo;
}

/* ---------------------------------------------------------------- imports */

static int cmp_aimp(const void *a, const void *b)
{
    const aimp_t *x = a, *y = b;
    if (x->addr != y->addr)
        return x->addr < y->addr ? -1 : 1;
    return x->imp - y->imp;
}

static void load_imports(void)
{
    const uint8_t *st = find_lc(LC_SYMTAB), *dy = find_lc(LC_DYSYMTAB);
    if (!st || !dy)
        die("image has no LC_SYMTAB/LC_DYSYMTAB");
    uint32_t symoff = rd32(st + 8), nsyms = rd32(st + 12), stroff = rd32(st + 16), strsize = rd32(st + 20);
    uint32_t iundef = rd32(dy + 24), nundef = rd32(dy + 28);
    uint32_t indoff = rd32(dy + 56);
    nindirect = rd32(dy + 60);
    const uint8_t *nl = img_le(T, symoff, (uint64_t)nsyms * 16);
    const char *strs = (const char *)img_le(T, stroff, strsize);
    if (!nl || !strs)
        die("symbol table not mapped");
    const uint8_t *ind = img_le(T, indoff, (uint64_t)nindirect * 4);
    if (!ind && nindirect)
        die("indirect symbol table not mapped");
    indirect = xcalloc(nindirect, 4);
    for (uint32_t i = 0; i < nindirect; i++)
        indirect[i] = rd32(ind + 4 * i);

    /* imports are indexed by original symbol index */
    nimports = (int)nsyms;
    imports = xcalloc(nsyms, sizeof(import_t));
    int nres = 0, nund = 0;
    for (uint32_t i = 0; i < nsyms; i++) {
        import_t *im = &imports[i];
        const uint8_t *n = nl + 16 * i;
        uint32_t sx = rd32(n);
        im->name = sx < strsize ? strs + sx : "";
        im->type = n[4];
        im->sect = n[5];
        im->desc = (uint16_t)(n[6] | (n[7] << 8));
        im->ordinal = (im->desc >> 8) & 0xff;
        im->weak = (im->desc & N_WEAK_REF) != 0;
        im->got_slot = -1;
        im->stub = -1;
        if (i < iundef || i >= iundef + nundef)
            continue;
        nund++;
        uint64_t a;
        if (resolve_ordinal(tgt, im->ordinal, im->name, 0, &a)) {
            im->resolved = 1;
            im->addr = a;
            nres++;
        } else {
            vnote("  note: %s not found in the tvOS cache%s\n", im->name, im->weak ? " (weak)" : "");
        }
    }
    imp_by_addr = xcalloc(nsyms, sizeof(aimp_t));
    for (int i = 0; i < nimports; i++)
        if (imports[i].resolved)
            imp_by_addr[nimp_by_addr++] = (aimp_t){ imports[i].addr, i };
    qsort(imp_by_addr, nimp_by_addr, sizeof(aimp_t), cmp_aimp);
    note("imports: %d undefined symbols, %d resolved in the tvOS cache\n", nund, nres);
}

/* first index in imp_by_addr with addr >= a */
static int aimp_lower(uint64_t a)
{
    int lo = 0, hi = nimp_by_addr;
    while (lo < hi) {
        int mid = (lo + hi) / 2;
        if (imp_by_addr[mid].addr < a)
            lo = mid + 1;
        else
            hi = mid;
    }
    return lo;
}

/* an import resolving to exactly `a`; prefer one with a GOT slot / stub */
static int import_at(uint64_t a, int want_got, int want_stub)
{
    int best = -1;
    for (int i = aimp_lower(a); i < nimp_by_addr && imp_by_addr[i].addr == a; i++) {
        int k = imp_by_addr[i].imp;
        if (want_got && imports[k].got_slot < 0)
            continue;
        if (want_stub && imports[k].stub < 0)
            continue;
        if (best < 0)
            best = k;
    }
    return best;
}

/* ---------------------------------------------------------------- GOT/stubs */

static int got_sect = -1, stub_sect = -1;

static uint64_t got_slot_old(int slot) { return sects[got_sect].addr + 8ull * slot; }

static void setup_got_stubs(void)
{
    got_sect = sect_by_name("__DATA_CONST", "__got");
    if (got_sect < 0)
        got_sect = sect_by_name(NULL, "__got");
    stub_sect = sect_by_name("__TEXT", "__stubs");
    if (got_sect >= 0) {
        sect_t *g = &sects[got_sect];
        int n = (int)(g->size / 8);
        for (int j = 0; j < n; j++) {
            uint32_t ix = g->r1 + (uint32_t)j;
            if (ix >= nindirect)
                die("__got indirect index out of range");
            uint32_t sym = indirect[ix];
            uint64_t old = got_slot_old(j);
            wr64(outp(old, 8), 0);
            if (sym & (INDIRECT_SYMBOL_LOCAL | INDIRECT_SYMBOL_ABS))
                continue; /* filled in when a reference to it is found */
            if (sym >= (uint32_t)nimports)
                die("__got symbol index out of range");
            import_t *im = &imports[sym];
            if (im->got_slot < 0)
                im->got_slot = j;
            fix_bind(old, im->name, im->ordinal, im->weak, 0);
        }
        g->flags = (g->flags & ~0xffu) | S_NON_LAZY_SYMBOL_POINTERS;
        note("__got: %d slots rebuilt from the indirect symbol table\n", n);
    }
    if (stub_sect >= 0) {
        sect_t *s = &sects[stub_sect];
        uint32_t esz = s->r2 ? s->r2 : 12;
        if (esz != 12)
            die("unexpected stub size %u", esz);
        int n = (int)(s->size / esz);
        for (int i = 0; i < n; i++) {
            uint32_t sym = indirect[s->r1 + (uint32_t)i];
            if (sym & (INDIRECT_SYMBOL_LOCAL | INDIRECT_SYMBOL_ABS) || sym >= (uint32_t)nimports)
                die("stub %d has no symbol", i);
            import_t *im = &imports[sym];
            if (im->stub < 0)
                im->stub = i;
            int slot = im->got_slot;
            if (slot < 0) {
                /* same address under another name? */
                int k = im->resolved ? import_at(im->addr, 1, 0) : -1;
                if (k < 0)
                    die("stub for %s has no __got slot", im->name);
                slot = imports[k].got_slot;
            }
            uint64_t pc_old = s->addr + 12ull * i;
            uint64_t pc = map_old(pc_old), g = map_old(got_slot_old(slot));
            int64_t pd = (int64_t)(g >> 12) - (int64_t)(pc >> 12);
            uint8_t *o = outp(pc_old, 12);
            wr32(o, 0x90000000u | ((uint32_t)(pd & 3) << 29) | ((uint32_t)((pd >> 2) & 0x7ffff) << 5) | 16);
            wr32(o + 4, 0xf9400000u | (uint32_t)((g & 0xfff) / 8) << 10 | (16 << 5) | 16);
            wr32(o + 8, 0xd61f0200u);
        }
        note("__stubs: %d stubs regenerated\n", n);
    }
}

/* GOT slot (old address) holding `v`; may claim a local slot for internal targets */
static int got_for_value(uint64_t v, uint64_t *slot_old)
{
    int k = import_at(v, 1, 0);
    if (k >= 0) {
        *slot_old = got_slot_old(imports[k].got_slot);
        return 1;
    }
    return 0;
}

/* ---------------------------------------------------------------- strings */

static void build_own_strings(void)
{
    static const char *order[] = { "__objc_methname", "__objc_classname", "__objc_methtype", "__cstring", NULL };
    for (int pass = 0; pass < 2; pass++) {
        for (int i = 0; i < nsects; i++) {
            sect_t *s = &sects[i];
            if ((s->flags & 0xff) != S_CSTRING_LITERALS || segs[s->seg].initprot & 2)
                continue;
            int pri = 0;
            for (int k = 0; order[k]; k++)
                if (!strcmp(s->sectname, order[k]))
                    pri = 1;
            if ((pass == 0) != (pri == 1))
                continue;
            const char *d = (const char *)vmp_must(s->addr, s->size);
            uint64_t o = 0;
            while (o < s->size) {
                const char *str = d + o;
                size_t l = strnlen(str, s->size - o);
                if (o + l >= s->size)
                    break;
                hm_put(&own_strings, str, s->addr + o, 0);
                o += l + 1;
            }
        }
    }
}

/* address (old) of an identical string in the image for a cache string address */
static int own_string_for(uint64_t a, uint64_t *out)
{
    const char *s = vmstr(a);
    if (!s)
        return 0;
    return hm_get(&own_strings, s, out);
}

static int looks_like_pool_string(uint64_t a)
{
    int k = range_kind(a);
    return k < 0 || k == RANGE_OBJC_RO || in_any_cstring(a);
}

/* own protocol_t for a canonical (shared cache) protocol, by mangled name */
static hmap_t own_protocols;

static void build_own_protocols(void)
{
    int si = -1;
    for (int i = 0; i < nsects; i++)
        if (!strcmp(sects[i].sectname, "__objc_protolist"))
            si = i;
    if (si < 0)
        return;
    for (uint64_t o = 0; o < sects[si].size; o += 8) {
        uint64_t p = vmptr(sects[si].addr + o);
        if (!p || !in_image(p))
            continue;
        const char *n = vmstr(vmptr(p + 8));
        if (n)
            hm_put(&own_protocols, n, p, 0);
    }
}

static int own_protocol_for(uint64_t a, uint64_t *out)
{
    if (range_kind(a) != RANGE_OBJC_RW)
        return 0;
    const uint8_t *q = vmp(a + 8, 8);
    if (!q)
        return 0;
    const char *n = vmstr(vmptr(a + 8));
    return n && hm_get(&own_protocols, n, out);
}

/* ---------------------------------------------------------------- data fixups */

typedef struct {
    int kind; /* 0 none, 1 internal, 2 bind */
    uint64_t newaddr;
    const char *name;
    int ordinal, weak;
    int64_t addend;
} res_t;

static int dep_ordinal_for(int owner)
{
    for (int d = 0; d < T->ndeps; d++)
        if (reexports(T->deps[d], owner, 0))
            return d + 1;
    return BIND_SPECIAL_DYLIB_FLAT_LOOKUP;
}

static int bind_ordinal(const import_t *im)
{
    if (im->ordinal == 0xfe)
        return BIND_SPECIAL_DYLIB_FLAT_LOOKUP;
    if (im->ordinal == 0xff)
        return BIND_SPECIAL_DYLIB_MAIN_EXECUTABLE;
    return im->ordinal;
}

static res_t resolve_target(uint64_t t, int allow_strings)
{
    res_t r = { 0 };
    if (in_image_or_end(t)) {
        r.kind = 1;
        r.newaddr = map_old(t);
        return r;
    }
    int k = import_at(t, 0, 0);
    if (k >= 0) {
        r.kind = 2;
        r.name = imports[k].name;
        r.ordinal = bind_ordinal(&imports[k]);
        r.weak = imports[k].weak;
        return r;
    }
    uint64_t own;
    if (own_protocol_for(t, &own)) {
        r.kind = 1;
        r.newaddr = map_old(own);
        return r;
    }
    if (allow_strings && looks_like_pool_string(t) && own_string_for(t, &own)) {
        r.kind = 1;
        r.newaddr = map_old(own);
        return r;
    }
    int owner = owner_of(t);
    if (owner < 0)
        return r;
    /* named import + addend (e.g. vtable + 16) */
    int i = aimp_lower(t + 1) - 1;
    if (i >= 0 && t - imp_by_addr[i].addr < 0x1000 && owner_of(imp_by_addr[i].addr) == owner) {
        const import_t *im = &imports[imp_by_addr[i].imp];
        r.kind = 2;
        r.name = im->name;
        r.ordinal = bind_ordinal(im);
        r.weak = im->weak;
        r.addend = (int64_t)(t - im->addr);
        return r;
    }
    const export_t *e = export_near(owner, t, 0x1000);
    if (e) {
        r.kind = 2;
        r.name = e->name;
        r.ordinal = dep_ordinal_for(owner);
        r.addend = (int64_t)(t - e->addr);
        vnote("  note: 0x%llx bound by reverse lookup to %s+%lld (%s)\n", (unsigned long long)t, e->name,
              (long long)r.addend, images[owner].path);
        return r;
    }
    return r;
}

static int in_sect(int si, uint64_t a)
{
    return si >= 0 && a >= sects[si].addr && a < sects[si].addr + sects[si].size;
}

typedef struct { uint64_t loc, val; } chainloc_t;
static chainloc_t *clocs;
static int nclocs;

static void collect_chains(void)
{
    int cap = 0;
    for (int si = 0; si < nsegs; si++) {
        if (si == le_seg || !(segs[si].initprot & 2) || !segs[si].filesize)
            continue;
        uint64_t lo = segs[si].vm, hi = segs[si].vm + segs[si].filesize;
        for (int mi = 0; mi < nmaps; mi++) {
            const cmap_t *m = &maps[mi];
            if (!m->slide || hi <= m->addr || lo >= m->addr + m->size)
                continue;
            const uint8_t *s = m->slide;
            uint32_t psize = rd32(s + 4), pso = rd32(s + 8), psc = rd32(s + 12), peo = rd32(s + 16);
            uint64_t dm = m->delta_mask;
            int shift = __builtin_ctzll(dm) - 2;
            uint64_t p0 = (lo > m->addr ? lo - m->addr : 0) / psize;
            uint64_t p1 = (hi - m->addr + psize - 1) / psize;
            for (uint64_t p = p0; p < p1 && p < psc; p++) {
                uint16_t st = (uint16_t)(s[pso + 2 * p] | (s[pso + 2 * p + 1] << 8));
                if (st == SLIDE_PAGE_ATTR_NO_REBASE)
                    continue;
                uint32_t starts[64];
                int ns = 0;
                if (st & SLIDE_PAGE_ATTR_EXTRA) {
                    uint32_t j = st & SLIDE_PAGE_VALUE;
                    for (;;) {
                        uint16_t e = (uint16_t)(s[peo + 2 * j] | (s[peo + 2 * j + 1] << 8));
                        if (ns < 64)
                            starts[ns++] = (uint32_t)(e & SLIDE_PAGE_VALUE) * 4;
                        j++;
                        if (e & 0x8000)
                            break;
                    }
                } else {
                    starts[ns++] = (uint32_t)st * 4;
                }
                for (int k = 0; k < ns; k++) {
                    uint64_t off = starts[k];
                    for (int guard = 0; guard < 4096 && off + 8 <= psize; guard++) {
                        uint64_t a = m->addr + p * psize + off;
                        uint64_t raw = rd64(m->f->d + m->fileoff + p * psize + off);
                        uint64_t v = raw & ~dm;
                        if (v)
                            v += m->value_add;
                        if (a >= lo && a < hi) {
                            if (nclocs == cap) {
                                cap = cap ? cap * 2 : 8192;
                                clocs = xrealloc(clocs, sizeof(chainloc_t) * cap);
                            }
                            clocs[nclocs++] = (chainloc_t){ a, v };
                        }
                        uint64_t d = (raw & dm) >> shift;
                        if (!d)
                            break;
                        off += d;
                    }
                }
            }
        }
    }
}

/* Classes and metaclasses of the image, by old address. */
static uint64_t *own_classes;
static int nown_classes;

static void build_own_classes(void)
{
    for (int i = 0; i < nsects; i++) {
        if (strcmp(sects[i].sectname, "__objc_classlist"))
            continue;
        own_classes = xrealloc(own_classes, sizeof(uint64_t) * (nown_classes + sects[i].size / 8 * 2));
        for (uint64_t o = 0; o + 8 <= sects[i].size; o += 8) {
            uint64_t c = vmptr(sects[i].addr + o);
            if (!c || !in_image(c))
                continue;
            own_classes[nown_classes++] = c;
            uint64_t meta = vmptr(c);
            if (meta && in_image(meta))
                own_classes[nown_classes++] = meta;
        }
    }
}

/* objc_class is { isa, superclass, cache (2 words), data }. In the shared cache (seen from tvOS 17.5 on) the
 * second cache word can point to a prebuilt method cache. It is zero in a dylib: libobjc fills it in. */
static int is_prebuilt_method_cache(uint64_t loc, uint64_t v)
{
    if (in_image_or_end(v))
        return 0;
    for (int i = 0; i < nown_classes; i++)
        if (loc == own_classes[i] + 24)
            return 1;
    return 0;
}

static void fix_data_pointers(void)
{
    int nint = 0, nbind = 0, nstr = 0, nnull = 0, nproto = 0, ncache = 0;
    for (int i = 0; i < nclocs; i++) {
        uint64_t loc = clocs[i].loc, v = clocs[i].val;
        if (in_sect(got_sect, loc))
            continue; /* rebuilt from the indirect symbol table */
        if (!v) {
            wr64(outp(loc, 8), 0);
            nnull++;
            continue;
        }
        if (is_prebuilt_method_cache(loc, v)) {
            wr64(outp(loc, 8), 0);
            ncache++;
            continue;
        }
        res_t r = resolve_target(v, 1);
        if (r.kind == 1) {
            if (range_kind(v) == RANGE_OBJC_RW)
                nproto++;
            else if (!in_image(v))
                nstr++;
            else
                nint++;
            fix_rebase(loc, r.newaddr);
        } else if (r.kind == 2) {
            nbind++;
            fix_bind(loc, r.name, r.ordinal, r.weak, r.addend);
        } else {
            wr64(outp(loc, 8), 0);
            unres("data pointer", loc, v);
        }
    }
    note("data pointers: %d internal, %d binds, %d -> own strings, %d canonical protocols -> own, %d null\n",
         nint, nbind, nstr, nproto, nnull);
    if (ncache)
        note("method caches: %d prebuilt for the tvOS cache removed\n", ncache);
}

/* ---------------------------------------------------------------- code */

static inline int is_adrp(uint32_t i) { return (i & 0x9f000000u) == 0x90000000u; }
static inline uint64_t adrp_target(uint32_t i, uint64_t pc)
{
    uint64_t imm = ((i >> 29) & 3) | (((i >> 5) & 0x7ffff) << 2);
    return (pc & ~0xfffull) + (uint64_t)(sext(imm, 21) * 4096);
}
static uint32_t enc_adrp(uint32_t rd, uint64_t pc, uint64_t target)
{
    int64_t d = (int64_t)(target >> 12) - (int64_t)(pc >> 12);
    if (d < -(1 << 20) || d >= (1 << 20))
        die("ADRP out of range");
    return 0x90000000u | ((uint32_t)(d & 3) << 29) | ((uint32_t)((d >> 2) & 0x7ffff) << 5) | rd;
}
static inline int is_add_imm(uint32_t i) { return (i & 0x7f800000u) == 0x11000000u; }
static inline int is_ldst_uimm(uint32_t i) { return (i & 0x3b000000u) == 0x39000000u; }
static inline int is_ldst_pair(uint32_t i) { return (i & 0x3a000000u) == 0x28000000u; }
static inline int is_ldr_x_uimm(uint32_t i) { return (i & 0xffc00000u) == 0xf9400000u; }
static inline int is_add_x_imm(uint32_t i) { return (i & 0xffc00000u) == 0x91000000u; }
static uint64_t pair_offset(uint32_t i)
{
    if (is_ldst_pair(i)) {
        uint32_t opc = i >> 30, v = (i >> 26) & 1;
        int scale = v ? 2 + (int)opc : 2 + (int)(opc >> 1);
        return (uint64_t)(sext((i >> 15) & 0x7f, 7) * (1 << scale));
    }
    if (is_add_imm(i))
        return (uint64_t)((i >> 10) & 0xfff) << ((i >> 22) & 1 ? 12 : 0);
    uint32_t size = i >> 30, v = (i >> 26) & 1, opc = (i >> 22) & 3;
    uint32_t scale = size;
    if (v && size == 0 && (opc & 2))
        scale = 4;
    return (uint64_t)((i >> 10) & 0xfff) << scale;
}

/* follow branch islands / stub-island code to the real function */
static int follow_island(uint64_t t, uint64_t *out)
{
    for (int depth = 0; depth < 8; depth++) {
        if (owner_of(t) >= 0) {
            *out = t;
            return 1;
        }
        const uint8_t *p = vmp(t, 12);
        if (!p)
            return 0;
        uint32_t i0 = rd32(p), i1 = rd32(p + 4), i2 = rd32(p + 8);
        if ((i0 & 0xfc000000u) == 0x14000000u) {
            t = t + (uint64_t)(sext(i0 & 0x3ffffff, 26) * 4);
            continue;
        }
        if (is_adrp(i0) && (i2 & 0xfffffc1fu) == 0xd61f0000u) {
            uint64_t pg = adrp_target(i0, t);
            if (is_add_x_imm(i1)) {
                t = pg + pair_offset(i1);
                continue;
            }
            if (is_ldr_x_uimm(i1)) {
                t = vmptr(pg + pair_offset(i1));
                continue;
            }
        }
        return 0;
    }
    return 0;
}

static int read_encoded(const uint8_t **pp, const uint8_t *end, uint8_t enc, uint64_t *out)
{
    const uint8_t *p = *pp;
    switch (enc & 0x0f) {
    case 0x00: if (p + 8 > end) return 0; *out = rd64(p); p += 8; break;
    case 0x01: *out = read_uleb(&p, end); break;
    case 0x02: if (p + 2 > end) return 0; *out = (uint16_t)(p[0] | p[1] << 8); p += 2; break;
    case 0x03: if (p + 4 > end) return 0; *out = rd32(p); p += 4; break;
    case 0x04: if (p + 8 > end) return 0; *out = rd64(p); p += 8; break;
    case 0x09: *out = (uint64_t)read_sleb(&p, end); break;
    case 0x0a: if (p + 2 > end) return 0; *out = (uint64_t)(int16_t)(p[0] | p[1] << 8); p += 2; break;
    case 0x0b: if (p + 4 > end) return 0; *out = (uint64_t)(int64_t)(int32_t)rd32(p); p += 4; break;
    case 0x0c: if (p + 8 > end) return 0; *out = rd64(p); p += 8; break;
    default: return 0;
    }
    *pp = p;
    return 1;
}

/*
 * ADRP tracing.
 *
 * The tvOS 18 compiler loads the page of a GOT slot once and uses it much later: behind branches, in loops,
 * and for several loads. So each ADRP that leaves the image is followed along every path until its register is
 * overwritten, and all its uses are patched. Anything that cannot be followed is reported as unresolved.
 */

/* general purpose registers an instruction reads and writes, as bit masks (31 is left out) */
static void reg_use(uint32_t i, uint32_t *rmask, uint32_t *wmask)
{
    uint32_t d = 1u << (i & 31), n = 1u << ((i >> 5) & 31), m = 1u << ((i >> 16) & 31), a = 1u << ((i >> 10) & 31);
    uint32_t r = 0, w = 0;
    int v = (i >> 26) & 1;
    if ((i & 0x1c000000u) == 0x14000000u) {                 /* branches, exceptions, system */
        if ((i & 0x7c000000u) == 0x34000000u)               /* cbz, cbnz, tbz, tbnz */
            r = d;
        else if ((i & 0xfe000000u) == 0xd6000000u)          /* br, blr, ret */
            r = n;
        else if ((i & 0xfff00000u) == 0xd5100000u)          /* msr */
            r = d;
        else if ((i & 0xfff00000u) == 0xd5300000u)          /* mrs */
            w = d;
        else if ((i & 0xfff80000u) == 0xd5080000u)          /* sys */
            r = d;
    } else if ((i & 0x1c000000u) == 0x10000000u) {          /* data processing, immediate */
        uint32_t op = (i >> 23) & 7;
        w = d;
        if (op >= 2 && op != 5)
            r = op == 7 ? n | m : n;
        if (op == 6)
            r = n | (((i >> 29) & 3) == 1 ? d : 0);         /* bitfield; bfm keeps the rest */
        if (op == 5)
            r = ((i >> 29) & 3) == 3 ? d : 0;               /* movk */
    } else if ((i & 0x0e000000u) == 0x0a000000u) {          /* data processing, register */
        r = n | m;
        w = d;
        if ((i & 0x1f000000u) == 0x1b000000u)               /* madd and friends */
            r |= a;
        else if ((i & 0x1fe00000u) == 0x1a400000u) {        /* ccmp, ccmn */
            w = 0;
            if (i & 0x800u)
                r = n;
        } else if ((i & 0x5fe00000u) == 0x5ac00000u)        /* one source */
            r = n;
    } else if ((i & 0x0a000000u) == 0x08000000u) {          /* loads and stores */
        if ((i & 0x3b000000u) == 0x18000000u) {             /* literal */
            w = v || (i >> 30) == 3 ? 0 : d;
        } else if ((i & 0x3a000000u) == 0x28000000u) {      /* pair */
            r = n;
            if (!v) {
                if ((i >> 22) & 1) w |= d | a;
                else r |= d | a;
            }
            if ((i >> 23) & 1) w |= n;                      /* pre/post index */
        } else if ((i & 0x3a000000u) == 0x38000000u) {      /* single register */
            uint32_t opc = (i >> 22) & 3;
            int prfm = !v && (i >> 30) == 3 && opc == 2;
            r = n;
            if ((i & 0x01200c00u) == 0x00200000u) {         /* atomic */
                r |= m;
                w |= d;
            } else {
                if (!v && !prfm) {
                    if (opc) w |= d;
                    else r |= d;
                }
                if (!((i >> 24) & 1)) {
                    if ((i & 0x00200c00u) == 0x00200800u) r |= m;              /* register offset */
                    else if (!((i >> 21) & 1) && ((i >> 10) & 1)) w |= n;      /* pre/post index */
                }
            }
        } else if (v) {                                     /* vector structures */
            r = n;
            if ((i >> 23) & 1) {
                r |= m;
                w |= n;
            }
        } else {                                            /* exclusive, acquire/release */
            r = n;
            if ((i >> 22) & 1) w |= d;
            else r |= d;
            if (!((i >> 23) & 1) || ((i >> 21) & 1)) {      /* status, compare or second register */
                r |= m | a | d;
                w |= m;
                if (((i >> 22) & 1) && ((i >> 21) & 1)) w |= a;
            }
        }
    } else if ((i & 0x0e000000u) == 0x0e000000u) {          /* floating point and vector */
        if ((i & 0x5f200000u) == 0x1e200000u && !(i & 0xfc00u)) {             /* integer conversions, fmov */
            uint32_t op = (i >> 16) & 7;
            if (op == 2 || op == 3 || op == 7) r = n;
            else w = d;
        } else if ((i & 0x5f200000u) == 0x1e000000u) {                        /* fixed point conversions */
            if (((i >> 16) & 7) == 2 || ((i >> 16) & 7) == 3) r = n;
            else w = d;
        } else if ((i & 0xbfe08400u) == 0x0e000400u) {                        /* vector copy */
            uint32_t op = (i >> 11) & 15;
            if (op == 1 || op == 3) r = n;                                    /* dup, ins */
            else if (op == 5 || op == 7) w = d;                               /* smov, umov */
        }
    }
    *rmask = r & 0x7fffffffu;
    *wmask = w & 0x7fffffffu;
}

static uint64_t *fstarts; /* function starts, sorted, with an end marker */
static int nfstarts;

static void load_function_starts(void)
{
    const uint8_t *lc = find_lc(LC_FUNCTION_STARTS);
    if (!lc)
        die("image has no LC_FUNCTION_STARTS");
    uint32_t size = rd32(lc + 12);
    const uint8_t *p = img_le(T, rd32(lc + 8), size), *end = p + size;
    if (!p)
        die("function starts not mapped");
    fstarts = xcalloc((size_t)size + 1, 8);
    uint64_t a = T->base;
    while (p < end) {
        uint64_t d = read_uleb(&p, end);
        if (!d)
            break;
        fstarts[nfstarts++] = a += d;
    }
}

/* index of the function containing `a`, or -1 */
static int function_of(uint64_t a)
{
    int lo = 0, hi = nfstarts;
    while (lo < hi) {
        int mid = (lo + hi) / 2;
        if (fstarts[mid] <= a) lo = mid + 1;
        else hi = mid;
    }
    return lo - 1;
}

/* C++ exceptions: where a call continues if it throws */
typedef struct { uint64_t start, end, pad; } lpad_t;
static lpad_t *lpads;
static int nlpads;

static void load_landing_pads(void)
{
    int ui = sect_by_name("__TEXT", "__unwind_info");
    if (ui < 0)
        return;
    const uint8_t *u = vmp_must(sects[ui].addr, sects[ui].size);
    uint32_t io = rd32(u + 20), ic = rd32(u + 24);
    if (ic < 2)
        return;
    int cap = 0;
    uint32_t l0 = rd32(u + io + 8), l1 = rd32(u + io + 12 * (ic - 1) + 8);
    for (uint32_t o = l0; o + 8 <= l1; o += 8) {
        uint64_t fn = T->base + rd32(u + o), lsda = T->base + rd32(u + o + 4), tmp;
        uint64_t lim = lsda;
        for (int i = 0; i < nsects; i++)
            if (in_sect(i, lsda))
                lim = sects[i].addr + sects[i].size;
        const uint8_t *p = vmp(lsda, lim - lsda), *end = p + (lim - lsda);
        if (!p || lim == lsda)
            die("LSDA 0x%llx is not in the image", (unsigned long long)lsda);
        uint64_t lpbase = fn;
        uint8_t enc = *p++;
        if (enc != 0xff)
            die("LSDA 0x%llx has its own landing pad base", (unsigned long long)lsda);
        if (*p++ != 0xff)
            read_uleb(&p, end);
        enc = *p++;
        uint64_t len = read_uleb(&p, end);
        const uint8_t *csend = p + len;
        if (csend > end)
            die("LSDA 0x%llx is cut off", (unsigned long long)lsda);
        while (p < csend) {
            uint64_t a = 0, b = 0, c = 0;
            if (!read_encoded(&p, csend, enc, &a) || !read_encoded(&p, csend, enc, &b) ||
                !read_encoded(&p, csend, enc, &c))
                die("LSDA 0x%llx: call sites not understood", (unsigned long long)lsda);
            tmp = read_uleb(&p, csend);
            (void)tmp;
            if (!c)
                continue;
            if (nlpads == cap) {
                cap = cap ? cap * 2 : 1024;
                lpads = xrealloc(lpads, sizeof(*lpads) * (size_t)cap);
            }
            lpads[nlpads++] = (lpad_t){ fn + a, fn + a + b, lpbase + c };
        }
    }
}

typedef struct { uint64_t pc; uint32_t ins; } use_t;
static use_t *uses; /* of the ADRP traced last */
static int nuses, capuses;

/*
 * Collect every instruction that reads the register set by the ADRP at `pc`. Returns a reason if there may be
 * uses that were not found.
 */
static const char *trace_adrp(const sect_t *s, const uint8_t *in, uint64_t pc)
{
    static uint64_t *work, *seen;
    static uint64_t cap;
    nuses = 0;
    int f = function_of(pc);
    if (f < 0)
        return "outside any function";
    uint64_t lo = fstarts[f] > s->addr ? fstarts[f] : s->addr, hi = s->addr + s->size;
    if (f + 1 < nfstarts && fstarts[f + 1] < hi)
        hi = fstarts[f + 1];
    uint64_t n = (hi - lo) / 4;
    if (n > cap) {
        cap = n;
        work = xrealloc(work, n * 8);
        seen = xrealloc(seen, n * 8);
    }
    memset(seen, 0, n * 8);
    uint32_t bit = 1u << (rd32(in + (pc - s->addr)) & 31);
    const char *why = NULL;
    uint64_t nw = 0;
#define GO(t) do { uint64_t t_ = (t); \
        if (t_ >= lo && t_ < hi && !seen[(t_ - lo) / 4]) { seen[(t_ - lo) / 4] = 1; work[nw++] = t_; } } while (0)
    GO(pc + 4);
    while (nw) {
        uint64_t a = work[--nw];
        uint32_t i = rd32(in + (a - s->addr)), r, w;
        if ((i & 0xfc000000u) == 0x94000000u || (i & 0xfffffc1fu) == 0xd63f0000u) { /* bl, blr */
            if ((i & 0xfffffc1fu) == 0xd63f0000u && (1u << ((i >> 5) & 31)) == bit)
                why = "called as a function";
            if (bit & 0x4007ffffu) /* x0-x18 and x30 do not survive a call */
                continue;
            for (int l = 0; l < nlpads; l++)
                if (a >= lpads[l].start && a < lpads[l].end)
                    GO(lpads[l].pad);
            GO(a + 4);
            continue;
        }
        reg_use(i, &r, &w);
        if (r & bit) {
            if (nuses == capuses) {
                capuses = capuses ? capuses * 2 : 64;
                uses = xrealloc(uses, sizeof(*uses) * (size_t)capuses);
            }
            uses[nuses++] = (use_t){ a, i };
        }
        if (w & bit)
            continue;
        if ((i & 0xfc000000u) == 0x14000000u) { /* b; registers are dead if it leaves the function */
            GO(a + (uint64_t)(sext(i & 0x3ffffff, 26) * 4));
            continue;
        }
        if ((i & 0xfffffc1fu) == 0xd65f0000u || (i & 0xffe0001fu) == 0xd4200000u) /* ret, brk */
            continue;
        if ((i & 0xfffffc1fu) == 0xd61f0000u) { /* br: a tail call, unless a saved register is still in use */
            if (bit & 0x3ff80000u)
                why = "still in use at a jump table";
            continue;
        }
        if ((i & 0xff000000u) == 0x54000000u || (i & 0x7e000000u) == 0x34000000u)
            GO(a + (uint64_t)(sext((i >> 5) & 0x7ffff, 19) * 4));
        else if ((i & 0x7e000000u) == 0x36000000u)
            GO(a + (uint64_t)(sext((i >> 5) & 0x3fff, 14) * 4));
        GO(a + 4);
    }
#undef GO
    return why;
}

typedef struct { int ngot, nsel, nlocal; } codestat_t;

/* Where the value at old address `full`, outside the image, is now: the new address and the instruction to
 * use it with. Returns what went wrong, or NULL. */
static const char *retarget(uint32_t q, uint64_t full, uint64_t *na, uint32_t *ni, codestat_t *st)
{
    uint64_t slot;
    if (is_ldr_x_uimm(q)) {
        /* load from a uniqued GOT slot */
        if (owner_of(full) >= 0)
            return "direct load from another image";
        uint64_t v = vmp(full, 8) ? vmptr(full) : 0;
        if (v && in_image(v)) {
            /* GOT entry for a local symbol: materialise the address directly */
            *na = map_old(v);
            *ni = 0x91000000u | (uint32_t)(*na & 0xfff) << 10 | (q & 0x3ff);
            st->nlocal++;
            return NULL;
        }
        if (!v || !got_for_value(v, &slot))
            return "GOT load";
        *na = map_old(slot);
        *ni = (q & ~(0xfffu << 10)) | (uint32_t)((*na & 0xfff) / 8) << 10;
        st->ngot++;
        return NULL;
    }
    if (!is_add_x_imm(q) || ((q >> 22) & 1))
        return "adrp pair";
    const char *str = looks_like_pool_string(full) ? vmstr(full) : NULL;
    int sel = str && sect_by_name(NULL, "__objc_selrefs") >= 0 && hm_get(&selref_by_str, str, &slot);
    if (sel || got_for_value(full, &slot)) {
        /* ADD Xd, Xn, #off  ->  LDR Xd, [Xn, #ref] */
        *na = map_old(slot);
        *ni = 0xf9400000u | (uint32_t)((*na & 0xfff) / 8) << 10 | (q & 0x3ff);
        if (sel) st->nsel++;
        else st->ngot++;
        return NULL;
    }
    if (str && own_string_for(full, &slot)) {
        *na = map_old(slot);
        *ni = (q & ~(0xfffu << 10)) | (uint32_t)(*na & 0xfff) << 10;
        return NULL;
    }
    return "adrp+add";
}

/* what each patched instruction became, to notice two ADRPs that disagree about a shared use */
static hmap_t done_uses;

static int patch_code(void)
{
    int nbl = 0, nadrp = 0, nfar = 0;
    codestat_t st = { 0 };
    load_function_starts();
    load_landing_pads();
    for (int si = 0; si < nsects; si++) {
        sect_t *s = &sects[si];
        if (!(s->flags & (S_ATTR_PURE_INSTRUCTIONS | S_ATTR_SOME_INSTRUCTIONS)) || si == stub_sect)
            continue;
        uint64_t n = s->size / 4;
        const uint8_t *in = vmp_must(s->addr, s->size);
        uint8_t *o = outp(s->addr, s->size);
        for (uint64_t k = 0; k < n; k++) {
            uint64_t pc_old = s->addr + 4 * k;
            uint32_t ins = rd32(in + 4 * k);
            if ((ins & 0x7c000000u) == 0x14000000u) { /* B / BL */
                uint64_t t = pc_old + (uint64_t)(sext(ins & 0x3ffffff, 26) * 4);
                if (in_image(t))
                    continue;
                uint64_t fin;
                int imp = -1;
                if (follow_island(t, &fin))
                    imp = import_at(fin, 0, 1);
                if (imp < 0) {
                    unres("branch", pc_old, t);
                    continue;
                }
                if (stub_sect < 0)
                    die("image has no __stubs");
                uint64_t stub_new = map_old(sects[stub_sect].addr + 12ull * imports[imp].stub);
                int64_t d = ((int64_t)stub_new - (int64_t)map_old(pc_old)) / 4;
                if (d < -(1 << 25) || d >= (1 << 25))
                    die("branch out of range");
                wr32(o + 4 * k, (ins & 0xfc000000u) | ((uint32_t)d & 0x3ffffff));
                nbl++;
                continue;
            }
            if (!is_adrp(ins))
                continue;
            uint32_t rd = ins & 31;
            uint64_t page = adrp_target(ins, pc_old);
            const char *why = trace_adrp(s, in, pc_old);

            /* inside the image, page offsets stay as they are, so moving the page is enough for all uses */
            uint64_t inside = 0;
            int nin = 0, nout = 0;
            for (int u = 0; u < nuses; u++) {
                uint32_t q = uses[u].ins;
                int based = (is_add_imm(q) || is_ldst_uimm(q) || is_ldst_pair(q)) && ((q >> 5) & 31) == rd;
                uint64_t full = based ? page + pair_offset(q) : page;
                int is_in = in_image_or_end(full);
                for (int sg = 0; !based && !is_in && sg < nsegs; sg++) /* the bare page: does it overlap the image? */
                    if (sg != le_seg && page < segs[sg].vm + segs[sg].vmsize && page + 0x1000 > segs[sg].vm) {
                        full = page > segs[sg].vm ? page : segs[sg].vm;
                        is_in = 1;
                    }
                if (!is_in) {
                    nout++;
                    continue;
                }
                uint64_t np = map_old(full) & ~0xfffull;
                if (nin++ && np != inside)
                    unres("adrp for two segments", pc_old, full);
                inside = np;
            }
            if (!nuses) {
                unres("adrp (no use found)", pc_old, page);
                continue;
            }
            if (nin && nout) {
                unres("adrp used inside and outside the image", pc_old, page);
                continue;
            }
            if (nin) {
                wr32(o + 4 * k, enc_adrp(rd, map_old(pc_old), inside));
                nadrp++;
                continue;
            }
            if (why) {
                note("  0x%llx: %s\n", (unsigned long long)pc_old, why);
                unres("adrp", pc_old, page);
                continue;
            }

            uint64_t npage = 0;
            for (int u = 0; u < nuses; u++) {
                uint32_t q = uses[u].ins, nq = 0;
                uint64_t at = uses[u].pc, na = 0, before;
                uint64_t full = is_add_imm(q) || is_ldst_uimm(q) || is_ldst_pair(q) ? page + pair_offset(q) : page;
                codestat_t cnt = st;
                const char *err = ((q >> 5) & 31) != rd ? "use of adrp" : retarget(q, full, &na, &nq, &cnt);
                if (err) {
                    unres(err, at, full);
                    continue;
                }
                na &= ~0xfffull;
                if (npage && npage != na) {
                    unres("adrp for two new pages", at, full);
                    continue;
                }
                npage = na;
                char key[24];
                snprintf(key, sizeof(key), "%llx", (unsigned long long)at);
                uint64_t what = (na >> 12) << 32 | nq;
                if (hm_get(&done_uses, key, &before)) {
                    if (before != what)
                        unres("use shared by two adrps", at, full);
                    continue;
                }
                hm_put(&done_uses, strdup(key), what, 0);
                wr32(o + (at - s->addr), nq);
                st = cnt;
            }
            if (nuses > 1)
                nfar++;
            if (npage)
                wr32(o + 4 * k, enc_adrp(rd, map_old(pc_old), npage));
        }
    }
    note("code: %d branches -> __stubs, %d GOT loads -> __got, %d selector loads -> selrefs, "
         "%d local GOT loads -> adrp+add, %d ADRPs re-encoded, %d shared by several uses\n",
         nbl, st.ngot, st.nsel, st.nlocal, nadrp, nfar);
    return 0;
}

/* ---------------------------------------------------------------- objc */

static void load_selbase(void)
{
    uint32_t moff = rd32(mainhdr + 0x10);
    if (moff <= 0x1d0)
        return;
    /* ObjCOptimizationHeader; objcOptsSize under-reports it, so don't check it */
    uint64_t oo = rd64(mainhdr + 0x1d0);
    if (!oo)
        return;
    const uint8_t *h = vmp(cache_base + oo, 56);
    if (!h || rd32(h) != 1)
        return;
    uint64_t sb = cache_base + rd64(h + 48);
    if (range_kind(sb) == RANGE_OBJC_RO || find_map(sb))
        selbase = sb;
}

static void build_selrefs(void)
{
    int si = sect_by_name(NULL, "__objc_selrefs");
    if (si < 0)
        return;
    for (uint64_t o = 0; o < sects[si].size; o += 8) {
        uint64_t a = sects[si].addr + o;
        uint64_t v = vmptr(a);
        const char *s = v ? vmstr(v) : NULL;
        if (s)
            hm_put(&selref_by_str, s, a, 0);
    }
}

static hmap_t visited;
static int visit(uint64_t a)
{
    char key[32];
    snprintf(key, sizeof(key), "%llx", (unsigned long long)a);
    if (hm_get(&visited, key, NULL))
        return 0;
    hm_put(&visited, strdup(key), 1, 0);
    return 1;
}

static int nml_small, nml_big;

static void fix_method_list(uint64_t ml)
{
    if (!ml || !in_image(ml) || !visit(ml))
        return;
    uint32_t es = rd32(vmp_must(ml, 4)), cnt = rd32(vmp_must(ml + 4, 4));
    uint32_t esz = es & ~METHOD_LIST_FLAGS_MASK;
    uint8_t *o = outp(ml, 8);
    if (es & METHOD_LIST_SMALL) {
        if (esz != 12)
            die("small method list with entsize %u", esz);
        for (uint32_t j = 0; j < cnt; j++) {
            uint64_t f = ml + 8 + 12ull * j;
            const uint8_t *src = vmp_must(f, 12);
            int32_t noff = (int32_t)rd32(src), toff = (int32_t)rd32(src + 4), ioff = (int32_t)rd32(src + 8);
            uint64_t ref;
            if (es & METHOD_LIST_SELECTORS_DIRECT) {
                if (!selbase)
                    die("method list uses selector offsets but the cache has no selector base");
                const char *sel = vmstr(selbase + (uint64_t)(int64_t)noff);
                if (!sel || !hm_get(&selref_by_str, sel, &ref)) {
                    unres("method name (no selref)", f, selbase + (uint64_t)(int64_t)noff);
                    continue;
                }
            } else {
                ref = f + (uint64_t)(int64_t)noff;
            }
            wr32(outp(f, 4), (uint32_t)(int32_t)((int64_t)map_old(ref) - (int64_t)map_old(f)));
            uint64_t ty = f + 4 + (uint64_t)(int64_t)toff, own;
            if (toff && !in_image(ty)) {
                if (own_string_for(ty, &own))
                    wr32(outp(f + 4, 4), (uint32_t)(int32_t)((int64_t)map_old(own) - (int64_t)map_old(f + 4)));
                else
                    unres("method types", f + 4, ty);
            }
            uint64_t imp = f + 8 + (uint64_t)(int64_t)ioff;
            if (ioff && !in_image(imp))
                unres("method imp", f + 8, imp);
        }
        wr32(o, METHOD_LIST_SMALL | 12);
        nml_small++;
    } else {
        wr32(o, esz);
        nml_big++;
    }
}

/* read an internal pointer field of an objc structure (decoded) */
static uint64_t objc_ptr(uint64_t a) { return vmptr(a); }

static uint64_t method_list_ptr(uint64_t field, int apply)
{
    uint64_t v = objc_ptr(field);
    if (v & 1) {
        /* relative list-of-lists (preattached categories): keep this image's list */
        uint64_t lol = v & ~1ull;
        if (!in_image(lol)) {
            if (apply)
                unres("relative list-of-lists", field, v);
            return 0;
        }
        uint32_t cnt = rd32(vmp_must(lol + 4, 4));
        for (uint32_t i = 0; i < cnt; i++) {
            uint64_t e = lol + 8 + 8ull * i;
            int64_t off = sext(rd64(vmp_must(e, 8)) >> 16, 48);
            uint64_t l = e + (uint64_t)off;
            if (in_image(l)) {
                if (apply) {
                    remove_fix_at(field);
                    fix_rebase(field, map_old(l));
                }
                return l;
            }
        }
        return 0;
    }
    return v;
}

static void fix_protocol(uint64_t p)
{
    if (!p || !in_image(p) || !visit(p))
        return;
    uint32_t size = rd32(vmp_must(p + 64, 4));
    /* isa is set by the runtime */
    remove_fix_at(p);
    wr64(outp(p, 8), 0);
    for (int f = 24; f <= 48; f += 8)
        fix_method_list(method_list_ptr(p + (uint64_t)f, 1));
    uint32_t flags = rd32(vmp_must(p + 68, 4));
    wr32(outp(p + 68, 4), flags & ~PROTOCOL_CACHE_FLAGS);
    if (size >= 88) { /* _demangledName */
        remove_fix_at(p + 80);
        wr64(outp(p + 80, 8), 0);
    }
    uint64_t pl = objc_ptr(p + 16);
    if (pl && in_image(pl)) {
        uint64_t n = rd64(vmp_must(pl, 8));
        for (uint64_t i = 0; i < n && i < 4096; i++)
            fix_protocol(objc_ptr(pl + 8 + 8 * i));
    }
}

static void fix_protocol_list(uint64_t pl)
{
    if (!pl || !in_image(pl))
        return;
    uint64_t n = rd64(vmp_must(pl, 8));
    for (uint64_t i = 0; i < n && i < 4096; i++)
        fix_protocol(objc_ptr(pl + 8 + 8 * i));
}

static void fix_class(uint64_t cls)
{
    if (!cls || !in_image(cls) || !visit(cls))
        return;
    uint64_t ro = objc_ptr(cls + 32) & FAST_DATA_MASK;
    /* method cache: _objc_empty_cache, mask/occupied 0 */
    if (rd64(vmp_must(cls + 24, 8))) {
        remove_fix_at(cls + 24);
        wr64(outp(cls + 24, 8), 0);
    }
    if (!ro || !in_image(ro))
        return;
    fix_method_list(method_list_ptr(ro + 32, 1));
    uint64_t bp = objc_ptr(ro + 40);
    if (bp & 1)
        unres("protocol list-of-lists", ro + 40, bp);
    else
        fix_protocol_list(bp);
}

static void fix_objc(void)
{
    int ii = sect_by_name(NULL, "__objc_imageinfo");
    if (ii < 0) {
        note("objc: no __objc_imageinfo, skipping\n");
        return;
    }
    uint32_t fl = rd32(vmp_must(sects[ii].addr + 4, 4));
    wr32(outp(sects[ii].addr + 4, 4), fl & ~OBJC_IMAGE_CACHE_FLAGS);
    int ncls = 0, ncat = 0, nproto = 0;
    static const char *clists[] = { "__objc_classlist", "__objc_nlclslist", NULL };
    for (int k = 0; clists[k]; k++) {
        int si = sect_by_name(NULL, clists[k]);
        if (si < 0)
            continue;
        for (uint64_t o = 0; o < sects[si].size; o += 8) {
            uint64_t c = objc_ptr(sects[si].addr + o);
            fix_class(c);
            fix_class(objc_ptr(c)); /* metaclass */
            ncls++;
        }
    }
    static const char *catl[] = { "__objc_catlist", "__objc_nlcatlist", "__objc_catlist2", NULL };
    for (int k = 0; catl[k]; k++) {
        int si = sect_by_name(NULL, catl[k]);
        if (si < 0)
            continue;
        for (uint64_t o = 0; o < sects[si].size; o += 8) {
            uint64_t cat = objc_ptr(sects[si].addr + o);
            if (!in_image(cat))
                continue;
            fix_method_list(method_list_ptr(cat + 16, 1));
            fix_method_list(method_list_ptr(cat + 24, 1));
            fix_protocol_list(objc_ptr(cat + 32));
            ncat++;
        }
    }
    int pli = sect_by_name(NULL, "__objc_protolist");
    if (pli >= 0)
        for (uint64_t o = 0; o < sects[pli].size; o += 8) {
            fix_protocol(objc_ptr(sects[pli].addr + o));
            nproto++;
        }
    int pri = sect_by_name(NULL, "__objc_protorefs");
    if (pri >= 0)
        for (uint64_t o = 0; o < sects[pri].size; o += 8)
            fix_protocol(objc_ptr(sects[pri].addr + o));
    note("objc: imageinfo flags 0x%x -> 0x%x, %d classes, %d categories, %d protocols, "
         "%d relative + %d pointer method lists fixed\n",
         fl, fl & ~OBJC_IMAGE_CACHE_FLAGS, ncls, ncat, nproto,
         nml_small, nml_big);
}

/* ---------------------------------------------------------------- unwind / LSDA */

/* repoint a 32-bit pc-relative reference located at old address `field` */
static void fix_pcrel32(uint64_t field, uint64_t base_old, int indirect)
{
    int32_t v = (int32_t)rd32(vmp_must(field, 4));
    if (!v)
        return;
    uint64_t t = base_old + (uint64_t)(int64_t)v, nt;
    if (in_image_or_end(t)) {
        nt = map_old(t); /* includes the own __got, rebuilt in place */
    } else if (indirect) {
        uint64_t slot;
        uint64_t val = vmptr(t);
        if (!val || !got_for_value(val, &slot)) {
            unres("pcrel indirect", field, t);
            return;
        }
        nt = map_old(slot);
    } else {
        unres("pcrel", field, t);
        return;
    }
    wr32(outp(field, 4), (uint32_t)(int32_t)((int64_t)nt - (int64_t)map_old(base_old)));
}

static int enc_size(uint8_t enc)
{
    switch (enc & 0x0f) {
    case 0x00: case 0x04: case 0x0c: return 8;
    case 0x02: case 0x0a: return 2;
    case 0x03: case 0x0b: return 4;
    default: return 0;
    }
}

static int nlsda_types;

static void fix_lsda(uint64_t lsda)
{
    if (!in_image(lsda) || !visit(lsda | (1ull << 63)))
        return;
    int gi = sect_by_name("__TEXT", "__gcc_except_tab");
    uint64_t lim = gi >= 0 && in_sect(gi, lsda) ? sects[gi].addr + sects[gi].size : lsda + 0x10000;
    const uint8_t *start = vmp(lsda, lim - lsda);
    if (!start)
        return;
    const uint8_t *p = start, *end = start + (lim - lsda);
    uint64_t tmp;
    uint8_t lpenc = *p++;
    if (lpenc != 0xff && !read_encoded(&p, end, lpenc, &tmp))
        return;
    uint8_t tenc = *p++;
    const uint8_t *classinfo = NULL;
    if (tenc != 0xff) {
        uint64_t off = read_uleb(&p, end);
        classinfo = p + off;
    }
    uint8_t csenc = *p++;
    uint64_t cslen = read_uleb(&p, end);
    const uint8_t *cs = p, *csend = p + cslen, *actions = csend;
    if (!classinfo || tenc == 0xff || csend > end)
        return;
    int64_t maxtype = 0;
    while (cs < csend) {
        uint64_t a, b, c;
        if (!read_encoded(&cs, csend, csenc, &a) || !read_encoded(&cs, csend, csenc, &b) ||
            !read_encoded(&cs, csend, csenc, &c))
            break;
        uint64_t act = read_uleb(&cs, csend);
        if (!act)
            continue;
        const uint8_t *r = actions + act - 1;
        for (int guard = 0; guard < 256 && r < end; guard++) {
            const uint8_t *r0 = r;
            int64_t filter = read_sleb(&r, end);
            const uint8_t *dp = r;
            int64_t disp = read_sleb(&r, end);
            (void)r0;
            if (filter > maxtype)
                maxtype = filter;
            else if (filter < 0) {
                const uint8_t *sp = classinfo + (-filter - 1);
                for (int g2 = 0; g2 < 256 && sp < end; g2++) {
                    uint64_t ix = read_uleb(&sp, end);
                    if (!ix)
                        break;
                    if ((int64_t)ix > maxtype)
                        maxtype = (int64_t)ix;
                }
            }
            if (!disp)
                break;
            r = dp + disp;
        }
    }
    int esz = enc_size(tenc);
    if (!esz || maxtype <= 0)
        return;
    for (int64_t i = 1; i <= maxtype; i++) {
        const uint8_t *e = classinfo - i * esz;
        if (e < start)
            break;
        uint64_t ea = lsda + (uint64_t)(e - start);
        if ((tenc & 0x70) == 0x10 && esz == 4) {
            fix_pcrel32(ea, ea, (tenc & 0x80) != 0);
            nlsda_types++;
        } else if (rd32(e) || (esz == 8 && rd64(e))) {
            unres("LSDA type entry (unsupported encoding)", ea, 0);
        }
    }
}

static void fix_unwind(void)
{
    int ui = sect_by_name("__TEXT", "__unwind_info");
    int npers = 0, nlsda = 0;
    if (ui >= 0) {
        uint64_t ua = sects[ui].addr;
        const uint8_t *u = vmp_must(ua, sects[ui].size);
        uint32_t po = rd32(u + 12), pc = rd32(u + 16), io = rd32(u + 20), ic = rd32(u + 24);
        for (uint32_t i = 0; i < pc; i++) {
            uint64_t field = ua + po + 4ull * i;
            uint64_t t = T->base + rd32(u + po + 4 * i), nt;
            if (in_image(t)) {
                nt = map_old(t);
            } else {
                uint64_t slot, v = vmptr(t);
                if (!v || !got_for_value(v, &slot)) {
                    unres("unwind personality", field, t);
                    continue;
                }
                nt = map_old(slot);
            }
            wr32(outp(field, 4), (uint32_t)(nt - segs[0].new_vm));
            npers++;
        }
        if (ic >= 2) {
            uint32_t l0 = rd32(u + io + 8), l1 = rd32(u + io + 12 * (ic - 1) + 8);
            for (uint32_t o = l0; o + 8 <= l1; o += 8) {
                fix_lsda(T->base + rd32(u + o + 4));
                nlsda++;
            }
        }
    }
    /* __eh_frame: personality ('P') and LSDA ('L') */
    int ei = sect_by_name("__TEXT", "__eh_frame");
    if (ei >= 0) {
        uint64_t ea = sects[ei].addr, esz = sects[ei].size;
        const uint8_t *e = vmp_must(ea, esz), *end = e + esz;
        struct { uint64_t addr; uint8_t lenc, renc; int z; } cies[64];
        int ncies = 0;
        uint64_t off = 0;
        while (off + 8 <= esz) {
            uint32_t len = rd32(e + off);
            if (!len || len == 0xffffffffu)
                break;
            uint64_t rec = off, body = off + 4;
            uint32_t id = rd32(e + body);
            const uint8_t *p = e + body + 4, *rend = e + body + len;
            if (rend > end)
                break;
            if (!id) {
                if (ncies < 64) {
                    int c = ncies++;
                    cies[c].addr = ea + rec;
                    cies[c].lenc = 0xff;
                    cies[c].renc = 0;
                    uint8_t ver = *p++;
                    const char *aug = (const char *)p;
                    p += strnlen(aug, (size_t)(rend - p)) + 1;
                    read_uleb(&p, rend);
                    read_sleb(&p, rend);
                    if (ver == 1)
                        p++;
                    else
                        read_uleb(&p, rend);
                    cies[c].z = aug[0] == 'z';
                    if (cies[c].z) {
                        read_uleb(&p, rend);
                        for (const char *a = aug + 1; *a; a++) {
                            if (*a == 'P') {
                                uint8_t penc = *p++;
                                if ((penc & 0x70) == 0x10 && enc_size(penc) == 4) {
                                    uint64_t fa = ea + (uint64_t)(p - e);
                                    fix_pcrel32(fa, fa, (penc & 0x80) != 0);
                                    npers++;
                                }
                                uint64_t t;
                                read_encoded(&p, rend, penc, &t);
                            } else if (*a == 'L') {
                                cies[c].lenc = *p++;
                            } else if (*a == 'R') {
                                cies[c].renc = *p++;
                            }
                        }
                    }
                }
            } else {
                uint64_t cie = ea + body - id;
                for (int c = 0; c < ncies; c++) {
                    if (cies[c].addr != cie || !cies[c].z || cies[c].lenc == 0xff)
                        continue;
                    uint64_t t;
                    read_encoded(&p, rend, cies[c].renc, &t);
                    read_encoded(&p, rend, cies[c].renc & 0x0f, &t);
                    read_uleb(&p, rend);
                    uint64_t fa = ea + (uint64_t)(p - e);
                    if (read_encoded(&p, rend, cies[c].lenc, &t) && t && (cies[c].lenc & 0x70) == 0x10) {
                        fix_lsda(fa + t);
                        nlsda++;
                    }
                }
            }
            off += 4 + len;
        }
    }
    note("unwind: %d personality refs, %d LSDAs scanned, %d LSDA type entries fixed\n", npers, nlsda,
         nlsda_types);
}

/* ---------------------------------------------------------------- feature profile */

static uint32_t ios_profile_for(uint32_t tv)
{
    switch (tv) {
    case 30000: case 30001: case 30002: case 30004:
        return MTL_FS_IOS_GPUFAMILY2_V1; /* tvOS family 1 (A8)  -> iOS GPU family 2 */
    case 30003: case 30005:
        return MTL_FS_IOS_GPUFAMILY3_V1; /* tvOS family 2 (A10X) -> iOS GPU family 3 */
    }
    return tv;
}

static void patch_feature_profile(long forced)
{
    int found = 0;
    int si = sect_by_name(NULL, "__objc_classlist");
    if (si < 0 || !selbase) {
        note("featureProfile: no objc classes, nothing to patch\n");
        return;
    }
    for (uint64_t o = 0; o < sects[si].size; o += 8) {
        uint64_t cls = objc_ptr(sects[si].addr + o);
        uint64_t ro = objc_ptr(cls + 32) & FAST_DATA_MASK;
        uint64_t ml = method_list_ptr(ro + 32, 0);
        if (!ml || !in_image(ml))
            continue;
        const char *cname = vmstr(objc_ptr(ro + 24));
        uint32_t es = rd32(vmp_must(ml, 4)), cnt = rd32(vmp_must(ml + 4, 4));
        for (uint32_t j = 0; j < cnt; j++) {
            const char *sel;
            uint64_t imp;
            if (es & METHOD_LIST_SMALL) {
                uint64_t f = ml + 8 + 12ull * j;
                int32_t n = (int32_t)rd32(vmp_must(f, 4)), io = (int32_t)rd32(vmp_must(f + 8, 4));
                sel = (es & METHOD_LIST_SELECTORS_DIRECT) ? vmstr(selbase + (uint64_t)(int64_t)n)
                                                          : vmstr(vmptr(f + (uint64_t)(int64_t)n));
                imp = f + 8 + (uint64_t)(int64_t)io;
            } else {
                uint64_t f = ml + 8 + 24ull * j;
                sel = vmstr(vmptr(f));
                imp = vmptr(f + 16);
            }
            if (!sel || strcmp(sel, "featureProfile") || !in_image(imp))
                continue;
            uint8_t *code = outp(imp, 8);
            uint32_t i0 = rd32(code), i1 = rd32(code + 4);
            /* movz w0, #imm ; ret */
            if ((i0 & 0xffe0001fu) != 0x52800000u || i1 != 0xd65f03c0u) {
                note("featureProfile: -[%s featureProfile] is not 'mov w0,#imm; ret', left alone\n",
                     cname ? cname : "?");
                continue;
            }
            uint32_t old = (i0 >> 5) & 0xffff;
            uint32_t nv = forced >= 0 ? (uint32_t)forced : ios_profile_for(old);
            if (nv > 0xffff)
                die("profile value too large");
            wr32(code, 0x52800000u | (nv << 5));
            note("featureProfile: -[%s featureProfile] %u -> %u%s\n", cname ? cname : "?", old, nv,
                 old >= MTL_FS_TVOS_FIRST && old <= MTL_FS_TVOS_LAST ? " (tvOS -> iOS GPU family)" : "");
            found++;
        }
    }
    if (!found)
        note("featureProfile: not implemented by this image, nothing to patch\n");
}

/* ---------------------------------------------------------------- failed compiles */

/*
 * The driver keeps one entry per shader variant and marks it finished once its compile returns, even if
 * the compile failed. The entry key leaves out MTLPipelineOptionFailOnBinaryArchiveMiss. iPadOS 17
 * QuartzCore first asks for each pipeline from its binary archive only (that option set), then retries
 * with runtime compilation allowed. There is no A8 slice in that archive, so the first try fails, the
 * retry is handed the stored failure, and backboardd aborts with "Failed to find reflection in binary
 * archives". tvOS QuartzCore has an A8 pipeline library, so it never gets there.
 *
 * The driver can already leave a failed entry unfinished, but only does so for pipeline libraries with
 * disableRunTimeCompilation. Each compile completion handler ends with:
 *
 *      stp  xP, xS, [xE, #8]     program, status
 *      ...
 *      cbz  wF, 1f               not such a library: finished either way     <- becomes nop
 *      cbz  xP, 2f               no program: leave unfinished
 *   1: mov  wT, #1
 *      strb wT, [xE, #n]         finished
 *   2: ldr  x0, [xE]             leave the dispatch group
 *      bl   ...
 *
 * The tvOS 18 compiler writes the two cbz of the fragment handler as
 *
 *      cmp  xP, #0
 *      csel wD, wzr, wF, ne      no program and such a library               <- becomes cset wD, eq
 *      tbnz wD, #0, 2f           leave unfinished
 *
 * Handlers that always store status 0 (stp xP, xzr) never hold a failure and are left alone. Any other
 * handler that is not recognised counts as unresolved: one missed handler is enough to stop backboardd.
 */
static void patch_failed_compiles(void)
{
    int found = 0, missed = 0;
    for (int si = 0; si < nsects; si++) {
        sect_t *s = &sects[si];
        if (!(s->flags & (S_ATTR_PURE_INSTRUCTIONS | S_ATTR_SOME_INSTRUCTIONS)) || si == stub_sect)
            continue;
        uint64_t n = s->size / 4;
        uint8_t *o = outp(s->addr, s->size);
        for (uint64_t k = 11; k + 4 <= n; k++) {
            /* k: mov wT, #1 ; strb wT, [xE, #n] ; ldr x0, [xE] ; bl */
            uint32_t mv = rd32(o + 4 * k), st = rd32(o + 4 * (k + 1)), ld = rd32(o + 4 * (k + 2));
            uint32_t bl = rd32(o + 4 * (k + 3)), entry = (st >> 5) & 31;
            if ((mv & 0xffffffe0u) != 0x52800020u || (st & 0xffc00000u) != 0x39000000u || (st & 31) != (mv & 31))
                continue;
            if (ld != (0xf9400000u | entry << 5) || (bl & 0xfc000000u) != 0x94000000u)
                continue;
            int prog = -1;
            for (uint64_t j = k - 11; j < k; j++) {
                uint32_t i = rd32(o + 4 * j);
                if ((i & 0xffff83e0u) == (0xa9008000u | entry << 5) && ((i >> 10) & 31) != 31) /* stp xP, xS, [xE, #8] */
                    prog = (int)(i & 31);
            }
            if (prog < 0)
                continue;
            uint32_t c0 = rd32(o + 4 * (k - 2)), c1 = rd32(o + 4 * (k - 1)), cm = rd32(o + 4 * (k - 3));
            if ((c0 & 0xffffffe0u) == 0x34000040u && c1 == (0xb4000060u | (uint32_t)prog)) {
                wr32(o + 4 * (k - 2), 0xd503201fu);
            } else if (cm == (0xf100001fu | (uint32_t)prog << 5) && (c0 & 0xffe0ffe0u) == 0x1a8013e0u &&
                       c1 == (0x37000060u | (c0 & 31))) {
                wr32(o + 4 * (k - 2), 0x1a9f17e0u | (c0 & 31));
            } else {
                fprintf(stderr, "warning: failed compiles: handler at 0x%llx not recognised\n",
                        (unsigned long long)(s->addr + 4 * k));
                missed++;
                continue;
            }
            vnote("failed compiles: patched handler at 0x%llx\n", (unsigned long long)(s->addr + 4 * (k - 2)));
            found++;
        }
    }
    unresolved += missed;
    if (found)
        note("failed compiles: %d completion handlers no longer keep a failed variant\n", found);
    else
        fprintf(stderr, "warning: no shader compile completion handler matched, so failed compiles are still kept;\n"
                        "         backboardd will abort if this is a tvOS 17 or 18 driver\n");
}

/* ---------------------------------------------------------------- texture descriptor */

/*
 * The driver reads texture descriptors straight from the struct returned by -[MTLTextureDescriptorInternal
 * descriptorPrivate]. iPadOS 17 has one field more in there than tvOS 17:
 *
 *      ... compressionType, [colorSpaceConversionMatrix,] resolvedUsage, cpuCacheMode, storageMode
 *
 * so the driver takes the CPU cache mode for the storage mode. It then no longer recognises memoryless
 * textures. Those have no kernel resource (id 0) and must stay out of the resource list of a command
 * buffer; with id 0 in the list the kernel refuses the whole command buffer (Invalid Resource, 9).
 *
 * The tvOS offsets come from the type encoding of the ivar in the cache's own Metal. Every load through a
 * descriptorPrivate pointer that is at or behind the missing field is moved up by its size.
 */
#define TEXDESC_CLASS  "MTLTextureDescriptorInternal"
#define TEXDESC_IVAR   "_private"
#define TEXDESC_NEW    "colorSpaceConversionMatrix" /* the field tvOS lacks ... */
#define TEXDESC_BEFORE "resolvedUsage"              /* ... and the one it comes before */
#define TEXDESC_NEWSZ  8

/* one ObjC type encoding: returns its end, or NULL if not understood. With want set, *found gets the
 * offset of that member if the type is a struct that has it. */
static const char *enc_type(const char *t, uint64_t *size, uint64_t *align, const char *want, int64_t *found)
{
    while (*t && strchr("rnNoORVA", *t))
        t++;
    switch (*t) {
    case 'c': case 'C': case 'B': *size = *align = 1; return t + 1;
    case 's': case 'S': *size = *align = 2; return t + 1;
    case 'i': case 'I': case 'l': case 'L': case 'f': *size = *align = 4; return t + 1;
    case 'q': case 'Q': case 'd': case '*': case '#': case ':': *size = *align = 8; return t + 1;
    case '{': case '(': break;
    default: return NULL;
    }
    char close = *t == '{' ? '}' : ')';
    uint64_t end = 0, al = 1;
    t += strcspn(t, "=})");
    if (*t++ != '=')
        return NULL;
    while (*t && *t != close) {
        const char *name = NULL;
        size_t nlen = 0;
        if (*t == '"') {
            name = t + 1;
            nlen = strcspn(name, "\"");
            t = name + nlen;
            if (*t++ != '"')
                return NULL;
        }
        uint64_t sz, a, at = 0;
        if (!(t = enc_type(t, &sz, &a, NULL, NULL)))
            return NULL;
        if (close == '}') {
            at = align_up(end, a);
            end = at + sz;
        } else if (sz > end) {
            end = sz;
        }
        if (a > al)
            al = a;
        if (want && name && nlen == strlen(want) && !strncmp(name, want, nlen))
            *found = (int64_t)at;
    }
    if (*t != close)
        return NULL;
    *size = align_up(end, al);
    *align = al;
    return t + 1;
}

/* type encoding and size of an ivar of a class of Metal */
static const char *metal_ivar_type(const char *cls_name, const char *ivar, uint32_t *size)
{
    for (int k = 0; k < nimages; k++) {
        const char *base = strrchr(images[k].path, '/');
        uint32_t ncmds;
        if (!base || strcmp(base, "/Metal"))
            continue;
        const uint8_t *lc = img_lc(&images[k], &ncmds);
        for (uint32_t i = 0; i < ncmds; i++, lc += rd32(lc + 4)) {
            if (rd32(lc) != LC_SEGMENT_64)
                continue;
            for (uint32_t j = 0; j < rd32(lc + 64); j++) {
                const uint8_t *se = lc + 72 + 80 * j;
                if (strncmp((const char *)se, "__objc_classlist", 16))
                    continue;
                for (uint64_t o = 0; o < rd64(se + 40); o += 8) {
                    uint64_t ro = objc_ptr(objc_ptr(rd64(se + 32) + o) + 32) & FAST_DATA_MASK;
                    const char *n = vmstr(objc_ptr(ro + 24));
                    uint64_t il = objc_ptr(ro + 48);
                    if (!n || strcmp(n, cls_name) || !il)
                        continue;
                    uint32_t es = rd32(vmp_must(il, 4)), cnt = rd32(vmp_must(il + 4, 4));
                    for (uint32_t v = 0; v < cnt; v++) {
                        uint64_t iv = il + 8 + (uint64_t)es * v;
                        const char *in = vmstr(objc_ptr(iv + 8));
                        if (in && !strcmp(in, ivar)) {
                            *size = rd32(vmp_must(iv + 28, 4));
                            return vmstr(objc_ptr(iv + 16));
                        }
                    }
                }
            }
        }
    }
    return NULL;
}

/* is the function at a an objc_msgSend stub (or island to one) that loads this selector? */
static int stub_sends(uint64_t a, const char *sel)
{
    if (!in_image(a) || !in_image(a + 7))
        return 0;
    const uint8_t *p = vmp(a, 8);
    if (!p)
        return 0;
    uint32_t i0 = rd32(p), i1 = rd32(p + 4);
    if (!is_adrp(i0) || (i0 & 31) != 1 || (i1 & 31) != 1 || ((i1 >> 5) & 31) != 1)
        return 0;
    uint64_t t = adrp_target(i0, a);
    if (is_add_x_imm(i1))
        t += (i1 >> 10) & 0xfff;
    else if (is_ldr_x_uimm(i1))
        t = vmptr(t + 8 * ((i1 >> 10) & 0xfff));
    else
        return 0;
    const char *s = vmstr(t);
    return s && !strcmp(s, sel);
}

static void patch_texture_descriptor(void)
{
    static const char warn[] = "warning: texture descriptor: %s;\n"
                               "         if this is a tvOS 17 or 18 driver, iPadOS will fail command buffers with Invalid Resource\n";
    uint32_t isize = 0;
    uint64_t sz, al;
    int64_t from = -1, have = -1;
    const char *enc = metal_ivar_type(TEXDESC_CLASS, TEXDESC_IVAR, &isize);
    if (!enc || !enc_type(enc, &sz, &al, TEXDESC_BEFORE, &from) || from < 0 || sz != isize) {
        fprintf(stderr, warn, "could not read its layout from the cache's Metal");
        return;
    }
    enc_type(enc, &sz, &al, TEXDESC_NEW, &have);
    if (have >= 0) {
        note("texture descriptor: tvOS already has " TEXDESC_NEW ", nothing to patch\n");
        return;
    }

    int found = 0;
    for (int si = 0; si < nsects; si++) {
        sect_t *s = &sects[si];
        if (!(s->flags & (S_ATTR_PURE_INSTRUCTIONS | S_ATTR_SOME_INSTRUCTIONS)) || si == stub_sect)
            continue;
        uint64_t n = s->size / 4;
        const uint8_t *in = vmp_must(s->addr, s->size);
        uint8_t *out = outp(s->addr, s->size);
        for (uint64_t k = 0; k < n; k++) {
            uint32_t w = rd32(in + 4 * k);
            if ((w & 0xfc000000u) != 0x94000000u ||
                !stub_sends(s->addr + 4 * k + (uint64_t)(sext(w & 0x3ffffff, 26) * 4), "descriptorPrivate"))
                continue;
            /* registers holding the pointer, up to the end of the function */
            uint32_t live = 1;
            for (uint64_t j = k + 1; j < n && live; j++) {
                uint32_t i = rd32(in + 4 * j), rd = i & 31, rn = (i >> 5) & 31;
                if (i == 0xd65f03c0u)                                       /* ret */
                    break;
                if ((i & 0xfc000000u) == 0x94000000u || (i & 0xfffffc1fu) == 0xd63f0000u) { /* bl, blr */
                    live &= ~0x7ffffu;
                    continue;
                }
                if ((i & 0xffe0ffe0u) == 0xaa0003e0u && rd != 31) {         /* mov xD, xM */
                    uint32_t m = (i >> 16) & 31;
                    live = (m != 31 && (live >> m & 1)) ? live | 1u << rd : live & ~(1u << rd);
                    continue;
                }
                if ((i & 0x1c000000u) == 0x14000000u)                       /* branches, system */
                    continue;
                int gpr = !(i & 0x04000000u), ldst = (i & 0x0a000000u) == 0x08000000u;
                int based = ldst && rn != 31 && (live >> rn & 1);
                if (based) {
                    uint64_t off = 0, len = 8;
                    if (is_ldst_uimm(i)) {
                        len = 1ull << (i >> 30);
                        if (!gpr && (i & 0x00800000u))
                            len = 16;
                        off = (uint64_t)((i >> 10) & 0xfff) * len;
                    } else if (is_ldst_pair(i)) {
                        off = pair_offset(i);
                        len = 16;
                    }
                    if (off + len > (uint64_t)from && off < sz) {
                        if (!is_ldr_x_uimm(i) || rd32(out + 4 * j) != i)
                            die("texture descriptor: unexpected access 0x%08x at 0x%llx", i,
                                (unsigned long long)(s->addr + 4 * j));
                        wr32(out + 4 * j, i + ((TEXDESC_NEWSZ / 8) << 10));
                        vnote("texture descriptor: load at 0x%llx moved from +0x%llx to +0x%llx\n",
                              (unsigned long long)(s->addr + 4 * j), (unsigned long long)off,
                              (unsigned long long)off + TEXDESC_NEWSZ);
                        found++;
                    }
                }
                /* whatever this writes no longer holds the pointer; stores and float loads write no x register */
                if (ldst) {
                    int load = is_ldst_pair(i) ? (i >> 22) & 1 : ((i >> 22) & 3) != 0;
                    if (gpr && load) {
                        live &= ~(1u << rd);
                        if (is_ldst_pair(i))
                            live &= ~(1u << ((i >> 10) & 31));
                    }
                } else if ((i & 0x0e000000u) != 0x0e000000u && rd != 31) {
                    live &= ~(1u << rd);
                }
            }
        }
    }
    if (found)
        note("texture descriptor: %d loads behind " TEXDESC_BEFORE " moved for iPadOS's extra field\n", found);
    else
        fprintf(stderr, warn, "found no load to correct");
}

/* ---------------------------------------------------------------- linkedit */

static int cmp_fix(const void *a, const void *b)
{
    const fix_t *x = a, *y = b;
    return x->loc < y->loc ? -1 : x->loc > y->loc;
}

static void emit_rebases(buf_t *b)
{
    buf_u8(b, REBASE_OPCODE_SET_TYPE_IMM | REBASE_TYPE_POINTER);
    int i = 0;
    while (i < nfixes) {
        if (fixes[i].bind) {
            i++;
            continue;
        }
        /* run of consecutive pointers in one segment (fixes are sorted by loc) */
        uint64_t count = 1, next = fixes[i].loc + 8;
        int j = i + 1;
        while (j < nfixes && !fixes[j].bind && fixes[j].seg == fixes[i].seg && fixes[j].loc == next) {
            count++;
            next += 8;
            j++;
        }
        buf_u8(b, REBASE_OPCODE_SET_SEGMENT_AND_OFFSET_ULEB | (uint8_t)fixes[i].seg);
        buf_uleb(b, fixes[i].loc - segs[fixes[i].seg].new_vm);
        if (count < 16) {
            buf_u8(b, REBASE_OPCODE_DO_REBASE_IMM_TIMES | (uint8_t)count);
        } else {
            buf_u8(b, REBASE_OPCODE_DO_REBASE_ULEB_TIMES);
            buf_uleb(b, count);
        }
        i = j;
    }
    buf_u8(b, REBASE_OPCODE_DONE);
    buf_align(b, 8);
}

static void emit_binds(buf_t *b)
{
    for (int i = 0; i < nfixes; i++) {
        fix_t *f = &fixes[i];
        if (!f->bind)
            continue;
        if (f->ordinal <= 0)
            buf_u8(b, BIND_OPCODE_SET_DYLIB_SPECIAL_IMM | (uint8_t)(f->ordinal & 0xf));
        else if (f->ordinal < 16)
            buf_u8(b, BIND_OPCODE_SET_DYLIB_ORDINAL_IMM | (uint8_t)f->ordinal);
        else {
            buf_u8(b, BIND_OPCODE_SET_DYLIB_ORDINAL_ULEB);
            buf_uleb(b, (uint64_t)f->ordinal);
        }
        buf_u8(b, BIND_OPCODE_SET_SYMBOL_TRAILING_FLAGS_IMM | (f->weak ? BIND_SYMBOL_FLAGS_WEAK_IMPORT : 0));
        buf_put(b, f->name, strlen(f->name) + 1);
        buf_u8(b, BIND_OPCODE_SET_TYPE_IMM | BIND_TYPE_POINTER);
        buf_u8(b, BIND_OPCODE_SET_ADDEND_SLEB);
        buf_sleb(b, f->addend);
        buf_u8(b, BIND_OPCODE_SET_SEGMENT_AND_OFFSET_ULEB | (uint8_t)f->seg);
        buf_uleb(b, f->loc - segs[f->seg].new_vm);
        buf_u8(b, BIND_OPCODE_DO_BIND);
    }
    buf_u8(b, BIND_OPCODE_DONE);
    buf_align(b, 8);
}

typedef struct { uint32_t strx; uint8_t type, sect; uint16_t desc; uint64_t value; } nlist_t;

static void add_str(buf_t *strs, hmap_t *dedup, const char *s, uint32_t *out)
{
    uint64_t v;
    if (hm_get(dedup, s, &v)) {
        *out = (uint32_t)v;
        return;
    }
    *out = (uint32_t)strs->n;
    hm_put(dedup, s, strs->n, 0);
    buf_put(strs, s, strlen(s) + 1);
}

/* ---------------------------------------------------------------- output */

static void lc_put(buf_t *lcs, const void *p, size_t n, uint32_t *ncmds)
{
    buf_put(lcs, p, n);
    (*ncmds)++;
}

static void write_output(const char *outpath)
{
    /* ---- linkedit ---- */
    qsort(fixes, nfixes, sizeof(fix_t), cmp_fix);
    for (int i = 1; i < nfixes; i++)
        if (fixes[i].loc == fixes[i - 1].loc)
            die("internal: two fixups at 0x%llx", (unsigned long long)fixes[i].loc);

    buf_t le = { 0 };
    uint64_t le_base = segs[le_seg].new_fileoff;
    uint32_t rebase_off = (uint32_t)(le_base + le.n);
    emit_rebases(&le);
    uint32_t rebase_size = (uint32_t)(le_base + le.n) - rebase_off;
    uint32_t bind_off = (uint32_t)(le_base + le.n);
    emit_binds(&le);
    uint32_t bind_size = (uint32_t)(le_base + le.n) - bind_off;

    /* exports: copy the trie when it only refers to __TEXT (unchanged offsets) */
    uint32_t export_off = 0, export_size = 0;
    if (T->trie && T->trie_size) {
        load_exports(T);
        int ok = 1, any = T->nexps > 0;
        for (int i = 0; i < T->nexps; i++)
            if (T->exps[i].addr >= segs[0].vm + segs[0].vmsize)
                ok = 0;
        if (!ok)
            die("image exports symbols outside __TEXT; export trie rebuild not implemented");
        if (any) {
            export_off = (uint32_t)(le_base + le.n);
            buf_put(&le, T->trie, T->trie_size);
            export_size = T->trie_size;
            buf_align(&le, 8);
        }
    }

    uint32_t fs_off = 0, fs_size = 0, dic_off = 0, dic_size = 0;
    const uint8_t *lfs = find_lc(LC_FUNCTION_STARTS);
    if (lfs && rd32(lfs + 12)) {
        const uint8_t *d = img_le(T, rd32(lfs + 8), rd32(lfs + 12));
        if (d) {
            fs_off = (uint32_t)(le_base + le.n);
            fs_size = rd32(lfs + 12);
            buf_put(&le, d, fs_size);
            buf_align(&le, 8);
        }
    }
    const uint8_t *ldic = find_lc(LC_DATA_IN_CODE);
    if (ldic && rd32(ldic + 12)) {
        const uint8_t *d = img_le(T, rd32(ldic + 8), rd32(ldic + 12));
        if (d) {
            dic_off = (uint32_t)(le_base + le.n);
            dic_size = rd32(ldic + 12);
            buf_put(&le, d, dic_size); /* offsets are __TEXT relative: unchanged */
            buf_align(&le, 8);
        }
    }

    /* symbol table: locals from .symbols, then the undefined symbols */
    buf_t strs = { 0 };
    hmap_t dedup = { 0 };
    buf_put(&strs, " ", 2);
    nlist_t *syms = NULL;
    int nsyms = 0, cap = 0, nlocal = 0;
    if (symfile) {
        const uint8_t *sh = symfile->d;
        uint64_t lso = rd64(sh + 0x48), lss = rd64(sh + 0x50);
        uint32_t moff = rd32(sh + 0x10);
        if (lso && lss && lso + lss <= symfile->size) {
            const uint8_t *li = sh + lso;
            uint32_t nlo = rd32(li), stro = rd32(li + 8), strsz = rd32(li + 12);
            uint32_t eo = rd32(li + 16), ec = rd32(li + 20);
            int e64 = moff >= 0x190;
            uint64_t want = T->base - cache_base;
            for (uint32_t i = 0; i < ec; i++) {
                const uint8_t *e = li + eo + (e64 ? 16 : 12) * i;
                uint64_t doff = e64 ? rd64(e) : rd32(e);
                if (doff != want)
                    continue;
                uint32_t st = rd32(e + (e64 ? 8 : 4)), cnt = rd32(e + (e64 ? 12 : 8));
                for (uint32_t k = 0; k < cnt; k++) {
                    const uint8_t *n = li + nlo + 16ull * (st + k);
                    uint32_t sx = rd32(n);
                    uint8_t ty = n[4], sc = n[5];
                    uint64_t val = rd64(n + 8);
                    if (sx >= strsz || (ty & N_STAB))
                        continue;
                    if ((ty & N_TYPE) == N_SECT) {
                        if (!sc || sc > nsects || !in_image(val))
                            continue;
                        val = map_old(val);
                    }
                    if (nsyms == cap)
                        syms = xrealloc(syms, sizeof(nlist_t) * (cap = cap ? cap * 2 : 4096));
                    nlist_t *s = &syms[nsyms++];
                    add_str(&strs, &dedup, (const char *)li + stro + sx, &s->strx);
                    s->type = ty;
                    s->sect = sc;
                    s->desc = (uint16_t)(n[6] | n[7] << 8);
                    s->value = val;
                    nlocal++;
                }
                break;
            }
        }
    }
    int nund = 0;
    const uint8_t *dy = find_lc(LC_DYSYMTAB);
    uint32_t iundef = rd32(dy + 24), nundef = rd32(dy + 28);
    for (uint32_t i = iundef; i < iundef + nundef; i++) {
        if (nsyms == cap)
            syms = xrealloc(syms, sizeof(nlist_t) * (cap = cap ? cap * 2 : 4096));
        nlist_t *s = &syms[nsyms++];
        add_str(&strs, &dedup, imports[i].name, &s->strx);
        s->type = imports[i].type;
        s->sect = 0;
        s->desc = imports[i].desc;
        s->value = 0;
        nund++;
    }
    buf_align(&le, 8);
    uint32_t sym_off = (uint32_t)(le_base + le.n);
    for (int i = 0; i < nsyms; i++) {
        uint8_t n[16];
        wr32(n, syms[i].strx);
        n[4] = syms[i].type;
        n[5] = syms[i].sect;
        n[6] = (uint8_t)syms[i].desc;
        n[7] = (uint8_t)(syms[i].desc >> 8);
        wr64(n + 8, syms[i].value);
        buf_put(&le, n, 16);
    }
    uint32_t ind_off = (uint32_t)(le_base + le.n);
    for (uint32_t i = 0; i < nindirect; i++) {
        uint32_t v = indirect[i];
        if (!(v & (INDIRECT_SYMBOL_LOCAL | INDIRECT_SYMBOL_ABS)))
            v = v - iundef + (uint32_t)nlocal;
        uint8_t w[4];
        wr32(w, v);
        buf_put(&le, w, 4);
    }
    buf_align(&le, 8);
    uint32_t str_off = (uint32_t)(le_base + le.n);
    buf_put(&le, strs.d, strs.n);
    buf_align(&le, 16);
    uint32_t str_size = (uint32_t)(le_base + le.n) - str_off;

    seg_t *ls = &segs[le_seg];
    ls->new_filesize = le.n;
    ls->new_vmsize = align_up(le.n, PAGE16K);

    /* ---- load commands ---- */
    buf_t lcs = { 0 };
    uint32_t ncmds = 0;
    const uint8_t *lc = tlc;
    int info_done = 0;
    for (uint32_t k = 0; k < tncmds; k++) {
        uint32_t cmd = rd32(lc), cs = rd32(lc + 4);
        if (cmd == LC_SEGMENT_64) {
            int si = -1;
            for (int i = 0; i < nsegs; i++)
                if (!memcmp(segs[i].name, lc + 8, 16))
                    si = i;
            seg_t *s = &segs[si];
            uint8_t h[72];
            memcpy(h, lc, 72);
            wr64(h + 24, s->new_vm);
            wr64(h + 32, s->new_vmsize);
            wr64(h + 40, s->new_fileoff);
            wr64(h + 48, s->new_filesize);
            buf_put(&lcs, h, 72);
            for (int j = 0; j < s->nsects; j++) {
                sect_t *x = &sects[s->first_sect + j];
                uint8_t sp[80];
                memcpy(sp, lc + 72 + 80 * j, 80);
                uint64_t na = map_old(x->addr);
                wr64(sp + 32, na);
                uint32_t type = x->flags & 0xff;
                wr32(sp + 48, (type == S_ZEROFILL || type == 0x0c || type == 0x12)
                                  ? 0
                                  : (uint32_t)(s->new_fileoff + (na - s->new_vm)));
                wr32(sp + 64, x->flags);
                buf_put(&lcs, sp, 80);
            }
            ncmds++;
        } else if (cmd == LC_SYMTAB) {
            uint8_t c[24];
            wr32(c, LC_SYMTAB); wr32(c + 4, 24);
            wr32(c + 8, sym_off); wr32(c + 12, (uint32_t)nsyms);
            wr32(c + 16, str_off); wr32(c + 20, str_size);
            lc_put(&lcs, c, 24, &ncmds);
        } else if (cmd == LC_DYSYMTAB) {
            uint8_t c[80] = { 0 };
            wr32(c, LC_DYSYMTAB); wr32(c + 4, 80);
            wr32(c + 8, 0); wr32(c + 12, (uint32_t)nlocal);
            wr32(c + 16, (uint32_t)nlocal); wr32(c + 20, 0);
            wr32(c + 24, (uint32_t)nlocal); wr32(c + 28, (uint32_t)nund);
            wr32(c + 56, nindirect ? ind_off : 0); wr32(c + 60, nindirect);
            lc_put(&lcs, c, 80, &ncmds);
        } else if (cmd == LC_DYLD_EXPORTS_TRIE || cmd == LC_DYLD_INFO || cmd == LC_DYLD_INFO_ONLY ||
                   cmd == LC_DYLD_CHAINED_FIXUPS) {
            if (!info_done) {
                uint8_t c[48] = { 0 };
                wr32(c, LC_DYLD_INFO_ONLY); wr32(c + 4, 48);
                wr32(c + 8, rebase_off); wr32(c + 12, rebase_size);
                wr32(c + 16, bind_off); wr32(c + 20, bind_size);
                wr32(c + 40, export_off); wr32(c + 44, export_size);
                lc_put(&lcs, c, 48, &ncmds);
                info_done = 1;
            }
        } else if (cmd == LC_FUNCTION_STARTS || cmd == LC_DATA_IN_CODE) {
            uint8_t c[16];
            wr32(c, cmd); wr32(c + 4, 16);
            wr32(c + 8, cmd == LC_FUNCTION_STARTS ? fs_off : dic_off);
            wr32(c + 12, cmd == LC_FUNCTION_STARTS ? fs_size : dic_size);
            lc_put(&lcs, c, 16, &ncmds);
        } else if (cmd == LC_CODE_SIGNATURE || cmd == LC_SEGMENT_SPLIT_INFO) {
            /* dropped */
        } else if (cmd == LC_BUILD_VERSION) {
            uint8_t *c = xcalloc(cs, 1);
            memcpy(c, lc, cs);
            note("LC_BUILD_VERSION: platform %u -> %u (iOS)\n", rd32(c + 8), PLATFORM_IOS);
            wr32(c + 8, PLATFORM_IOS);
            lc_put(&lcs, c, cs, &ncmds);
            free(c);
        } else if (cmd == LC_VERSION_MIN_TVOS) {
            uint8_t *c = xcalloc(cs, 1);
            memcpy(c, lc, cs);
            wr32(c, LC_VERSION_MIN_IPHONEOS);
            note("LC_VERSION_MIN_TVOS -> LC_VERSION_MIN_IPHONEOS\n");
            lc_put(&lcs, c, cs, &ncmds);
            free(c);
        } else {
            lc_put(&lcs, lc, cs, &ncmds);
        }
        lc += cs;
    }
    if (!info_done) {
        uint8_t c[48] = { 0 };
        wr32(c, LC_DYLD_INFO_ONLY); wr32(c + 4, 48);
        wr32(c + 8, rebase_off); wr32(c + 12, rebase_size);
        wr32(c + 16, bind_off); wr32(c + 20, bind_size);
        wr32(c + 40, export_off); wr32(c + 44, export_size);
        lc_put(&lcs, c, 48, &ncmds);
    }

    /* header lives at the start of __TEXT */
    uint64_t first = ~0ull;
    for (int i = 0; i < nsects; i++)
        if (sects[i].seg == 0 && sects[i].size)
            first = sects[i].addr - segs[0].vm < first ? sects[i].addr - segs[0].vm : first;
    if (32 + lcs.n > first)
        die("load commands (%zu bytes) do not fit before the first section (0x%llx)", lcs.n,
            (unsigned long long)first);
    uint8_t *hdr = segs[0].buf;
    memset(hdr + 32, 0, first - 32);
    wr32(hdr + 16, ncmds);
    wr32(hdr + 20, (uint32_t)lcs.n);
    wr32(hdr + 24, tflags & ~MH_DYLIB_IN_CACHE);
    memcpy(hdr + 32, lcs.d, lcs.n);

    /* ---- write ---- */
    FILE *f = fopen(outpath, "wb");
    if (!f)
        die("%s: %s", outpath, strerror(errno));
    for (int i = 0; i < nsegs; i++) {
        if (i == le_seg)
            continue;
        if (segs[i].new_filesize && fwrite(segs[i].buf, 1, segs[i].new_filesize, f) != segs[i].new_filesize)
            die("write failed");
    }
    if (fwrite(le.d, 1, le.n, f) != le.n || fclose(f))
        die("write failed");
    int nreb = 0, nbnd = 0;
    for (int i = 0; i < nfixes; i++)
        fixes[i].bind ? nbnd++ : nreb++;
    note("wrote %s: %llu bytes, %d rebases, %d binds, %d symbols (%d local)\n", outpath,
         (unsigned long long)(le_base + le.n), nreb, nbnd, nsyms, nlocal);
}

/* ---------------------------------------------------------------- main */

static void usage(const char *p)
{
    fprintf(stderr,
            "usage: %s [-v] [-f] [-i image] [-p profile] <tvOS dyld cache dir> <output AGXMetalA8>\n"
            "  -i image    image install path (default /System/Library/Extensions/AGXMetalA8.bundle/AGXMetalA8)\n"
            "  -p profile  value for -[AGX*Device featureProfile] (default: tvOS family -> iOS family)\n"
            "  -f          write output even with unresolved references\n"
            "  -v          verbose\n",
            p);
    exit(2);
}

int main(int argc, char **argv)
{
    const char *ipath = "/System/Library/Extensions/AGXMetalA8.bundle/AGXMetalA8";
    long profile = -1;
    int force = 0, opt;
    while ((opt = getopt(argc, argv, "vfi:p:h")) != -1) {
        switch (opt) {
        case 'v': verbose = 1; break;
        case 'f': force = 1; break;
        case 'i': ipath = optarg; break;
        case 'p': profile = strtol(optarg, NULL, 0); break;
        default: usage(argv[0]);
        }
    }
    if (argc - optind != 2)
        usage(argv[0]);

    open_cache(argv[optind]);
    load_images();
    note("cache: %d files, %d mappings, %d images\n", nfiles, nmaps, nimages);
    parse_target(ipath);
    note("image: %s at 0x%llx\n", ipath, (unsigned long long)T->base);
    layout();
    load_imports();
    load_selbase();
    build_own_strings();
    build_own_protocols();
    build_own_classes();
    build_selrefs();
    setup_got_stubs();
    collect_chains();
    fix_data_pointers();
    patch_code();
    fix_objc();
    fix_unwind();
    patch_feature_profile(profile);
    patch_failed_compiles();
    patch_texture_descriptor();

    if (unresolved) {
        note("%d unresolved reference(s)%s\n", unresolved, force ? ", writing anyway (-f)" : "");
        if (!force)
            die("refusing to write a broken binary (use -v to list, -f to force)");
    }
    write_output(argv[optind + 1]);
    note("done. Sign it (ldid -S / codesign -f -s -) before installing.\n");
    return 0;
}
