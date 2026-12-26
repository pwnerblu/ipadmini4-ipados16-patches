/*
 * trustcachefix.c
 *
 * Fixes the tvOS 17.x A8 kernel panicking as soon as it execs launchd on the
 * iPad mini 4:
 *
 *   panic: Unexpected fault in kernel static region
 *   (AMFI -> trust cache lookup, binary search over the boot trust cache)
 *
 * 1. Trust cache mapping.  iBoot puts the trust cache right below the kernel,
 *    aligned to 4K only.  The kernel uses 16K pages (RAM > 1GB) and
 *    arm_vm_physmap_init() rounds the "free memory below the trust cache"
 *    range UP to 16K, so that range swallows the first 4K page(s) of the trust
 *    cache.  phystokv() then returns the physical aperture alias, where only
 *    those first pages are mapped, and a lookup in a bigger trust cache faults.
 *    The start of the kernel's static region (segLOWEST) is now rounded DOWN to
 *    16K when the trust cache is added to it, so the free range ends before the
 *    trust cache and phystokv() returns its real, fully mapped address.
 *
 *    This bug is in 16.x too, but there KPlooshFinder stubs out the lookups.
 *
 * 2. Launch constraints.  The AMFI launch constraint hook is made to return 0,
 *    which is what KPlooshFinder does on 16.x.  It does not find the hook in
 *    17.0.  The iPadOS 15 trust cache has no constraint data for 17.x binaries.
 *
 * Usage:
 *   cc -O2 -Wall -Wextra -o trustcachefix trustcachefix.c
 *   ./trustcachefix in.raw out.raw
 *
 * Everything is found by pattern/string reference.  Nothing is written unless
 * both patches are found (or are already applied).
 */

#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

#define MH_MAGIC_64   0xfeedfacfu
#define LC_SEGMENT_64 0x19u
#define MAX_SEGS      64

typedef struct { char name[17]; uint64_t va, foff, fsz; } seg_t;

static uint8_t *kc;
static size_t   kc_size;
static seg_t    segs[MAX_SEGS];
static int      nsegs;

static void die(const char *s)
{
    fprintf(stderr, "error: %s\n", s);
    exit(1);
}

static uint32_t rd32(size_t o) { uint32_t v; memcpy(&v, kc + o, 4); return v; }
static uint64_t rd64(size_t o) { uint64_t v; memcpy(&v, kc + o, 8); return v; }
static void wr32(size_t o, uint32_t v) { memcpy(kc + o, &v, 4); }

static void parse(void)
{
    if (kc_size < 32 || rd32(0) != MH_MAGIC_64)
        die("not a raw 64-bit kernelcache (decompress it first)");
    uint32_t ncmds = rd32(16);
    size_t o = 32;
    for (uint32_t i = 0; i < ncmds; i++) {
        if (o + 8 > kc_size) die("truncated load commands");
        uint32_t cmd = rd32(o), sz = rd32(o + 4);
        if (sz < 8 || sz > kc_size - o) die("bad load command");
        if (cmd == LC_SEGMENT_64) {
            if (sz < 72 || nsegs == MAX_SEGS) die("bad segment command");
            seg_t *s = &segs[nsegs++];
            memcpy(s->name, kc + o + 8, 16);
            s->va = rd64(o + 24); s->foff = rd64(o + 40); s->fsz = rd64(o + 48);
            if (s->foff > kc_size || s->fsz > kc_size - s->foff)
                die("segment outside the file");
        }
        o += sz;
    }
}

static const seg_t *seg(const char *name)
{
    for (int i = 0; i < nsegs; i++)
        if (!strcmp(segs[i].name, name) && segs[i].fsz) return &segs[i];
    fprintf(stderr, "error: no %s segment\n", name);
    exit(1);
}

/* Does the C string at va start with s? */
static int str_at(uint64_t va, const char *s)
{
    size_t n = strlen(s);
    for (int i = 0; i < nsegs; i++)
        if (va >= segs[i].va && va - segs[i].va < segs[i].fsz)
            return segs[i].fsz - (va - segs[i].va) >= n &&
                   !memcmp(kc + segs[i].foff + (va - segs[i].va), s, n);
    return 0;
}

/* Address built by an adrp+add pair at file offset o, or 0. */
static uint64_t adrp_add(const seg_t *t, size_t o)
{
    if (o + 8 > t->foff + t->fsz) return 0;
    uint32_t a = rd32(o), b = rd32(o + 4);
    if ((a & 0x9f000000) != 0x90000000 || (b & 0xffc00000) != 0x91000000 ||
        ((b >> 5) & 31) != (a & 31))
        return 0;
    int64_t imm = (int64_t)((((a >> 5) & 0x7ffff) << 2) | ((a >> 29) & 3));
    if (imm & 0x100000) imm -= 0x200000;
    uint64_t pc = t->va + (o - t->foff);
    return (pc & ~0xfffULL) + (uint64_t)(imm * 4096) + ((b >> 10) & 0xfff);
}

/* Is a string starting with s referenced in [from, from+len)? */
static int refs(const seg_t *t, size_t from, size_t len, const char *s)
{
    size_t end = t->foff + t->fsz;
    if (from < t->foff || from >= end) return 0;
    if (len > end - from) len = end - from;
    for (size_t o = from; o + 8 <= from + len; o += 4) {
        uint64_t v = adrp_add(t, o);
        if (v && str_at(v, s)) return 1;
    }
    return 0;
}

#define RD(i) ((i) & 31)
#define RN(i) (((i) >> 5) & 31)
#define RM(i) (((i) >> 16) & 31)
#define OFF(i) (((i) >> 10) & 0xfff)
#define IS_LDR(i)  (((i) & 0xffc00000) == 0xf9400000)      /* ldr x, [x, #] */
#define IS_STR(i)  (((i) & 0xffc00000) == 0xf9000000)      /* str x, [x, #] */
#define IS_CMP(i)  (((i) & 0xffe0fc1f) == 0xeb00001f)      /* cmp x, x      */
#define IS_BHI(i)  (((i) & 0xff00001f) == 0x54000008)
#define AND_16K(d, n) (0x92000000u | 1u << 22 | 50u << 16 | 49u << 10 | (n) << 5 | (d))

/*
 *     ldr  xB, [xS, #o]        segLOWEST
 *     cmp  xA, xB              xA = trust cache start
 *     b.hi <panic "EXTRADATA is in an unexpected place">
 *     str  xA, [xS, #o]
 *     ldr  xB, [xT, #p]        segLOWESTRO
 *     cmp  xA, xB
 *     b.hi 1f
 *     str  xA, [xT, #p]
 *
 * b.hi becomes "and xB, xA, #~0x3fff" and the first str stores xB.  The check
 * that is lost repeats the "TrustCache region is in an unexpected place" one
 * made just before it.  segLOWESTRO keeps the exact start.
 */
static size_t find_map(int *done)
{
    const seg_t *t = seg("__TEXT_EXEC");
    size_t end = t->foff + t->fsz, hit = 0;
    int n = 0;
    for (size_t o = t->foff; o + 32 <= end; o += 4) {
        uint32_t i[8];
        memcpy(i, kc + o, sizeof(i));
        if (!IS_LDR(i[0]) || !IS_CMP(i[1]) || !IS_STR(i[3]) || !IS_LDR(i[4]) ||
            !IS_CMP(i[5]) || !IS_BHI(i[6]) || !IS_STR(i[7]))
            continue;
        uint32_t B = RD(i[0]), A = RN(i[1]);
        if (A == B || RM(i[1]) != B || RN(i[3]) != RN(i[0]) || OFF(i[3]) != OFF(i[0]) ||
            RD(i[4]) != B || RN(i[5]) != A || RM(i[5]) != B || RD(i[7]) != A ||
            RN(i[7]) != RN(i[4]) || OFF(i[7]) != OFF(i[4]) || RN(i[0]) == B || RN(i[4]) == B)
            continue;
        size_t back = o - t->foff < 0x140 ? o - t->foff : 0x140;
        if (!refs(t, o - back, back, "TrustCache")) continue;
        int patched = i[2] == AND_16K(B, A) && RD(i[3]) == B;
        if (!patched) {
            if (!IS_BHI(i[2]) || RD(i[3]) != A) continue;
            int64_t d = (int64_t)((i[2] >> 5) & 0x7ffff);
            if (d & 0x40000) d -= 0x80000;
            if (!refs(t, (size_t)((int64_t)(o + 8) + d * 4), 0x28, "EXTRADATA is in an unexpected place"))
                continue;
        }
        hit = o; *done = patched; n++;
    }
    if (n != 1) {
        fprintf(stderr, "error: trust cache mapping code: %d matches, expected 1\n", n);
        exit(1);
    }
    return hit;
}

#define MOV_W0_0 0x52800000u
#define RET      0xd65f03c0u

/* AMFI's launch constraint hook, found by the log line only it prints. */
static size_t find_hook(int *done)
{
    static const char msg[] = "AMFI: Validation Category info: current ";
    const seg_t *t = seg("__PLK_TEXT_EXEC");
    size_t end = t->foff + t->fsz, ref = 0;
    int n = 0;
    for (size_t o = t->foff; o + 8 <= end; o += 4) {
        uint64_t v = adrp_add(t, o);
        if (v && str_at(v, msg)) { ref = o; n++; }
    }
    if (n != 1) {
        fprintf(stderr, "error: launch constraint log string: %d references, expected 1\n", n);
        exit(1);
    }
    size_t f = 0;
    for (size_t o = ref; o >= t->foff + 4 && ref - o < 0x400; o -= 4) {
        /* stp x24, x23, [sp, #0x20]: third instruction of the prologue */
        if (rd32(o) != 0xa9025ff8 || o < t->foff + 8) continue;
        uint32_t a = rd32(o - 8), b = rd32(o - 4);
        if (a == 0xa9ba6ffc && b == 0xa90167fa) { f = o - 8; *done = 0; break; }
        if (a == MOV_W0_0 && b == RET)          { f = o - 8; *done = 1; break; }
    }
    if (!f) die("launch constraint hook: start of function not found");

    /*
     * It is a MAC policy hook: AMFI takes its address (adrp+add or adr) when it
     * fills in its policy table, or the table holds a pointer to it.
     */
    uint64_t va = t->va + (f - t->foff);
    for (size_t o = t->foff; o + 8 <= end; o += 4) {
        uint32_t i = rd32(o);
        if ((i & 0x9f000000) == 0x10000000) {
            int64_t imm = (int64_t)((((i >> 5) & 0x7ffff) << 2) | ((i >> 29) & 3));
            if (imm & 0x100000) imm -= 0x200000;
            if (t->va + (o - t->foff) + (uint64_t)imm == va) return f;
        } else if (adrp_add(t, o) == va) {
            return f;
        }
    }
    for (int i = 0; i < nsegs; i++)
        for (uint64_t o = 0; o + 8 <= segs[i].fsz; o += 8)
            if (rd64(segs[i].foff + o) == va) return f;
    die("launch constraint hook: nothing refers to the function found");
    return 0;
}

int main(int argc, char **argv)
{
    if (argc != 3) {
        fprintf(stderr, "usage: %s in.raw out.raw\n", argv[0]);
        return 1;
    }
    FILE *f = fopen(argv[1], "rb");
    if (!f) { perror(argv[1]); return 1; }
    if (fseek(f, 0, SEEK_END)) die("cannot read input");
    long sz = ftell(f);
    if (sz <= 0 || fseek(f, 0, SEEK_SET)) die("cannot read input");
    kc_size = (size_t)sz;
    kc = malloc(kc_size);
    if (!kc) die("out of memory");
    if (fread(kc, 1, kc_size, f) != kc_size) die("cannot read input");
    fclose(f);
    parse();

    int map_done = 0, hook_done = 0;
    size_t map = find_map(&map_done), hook = find_hook(&hook_done);
    const seg_t *t = seg("__TEXT_EXEC"), *p = seg("__PLK_TEXT_EXEC");

    uint32_t A = RN(rd32(map + 4)), B = RD(rd32(map));
    wr32(map + 8, AND_16K(B, A));
    wr32(map + 12, (rd32(map + 12) & ~31u) | B);
    printf("trust cache mapping:     0x%llx %s\n",
           (unsigned long long)(t->va + (map + 8 - t->foff)), map_done ? "already patched" : "patched");
    wr32(hook, MOV_W0_0);
    wr32(hook + 4, RET);
    printf("launch constraint hook:  0x%llx %s\n",
           (unsigned long long)(p->va + (hook - p->foff)), hook_done ? "already patched" : "patched");

    f = fopen(argv[2], "wb");
    if (!f) { perror(argv[2]); return 1; }
    if (fwrite(kc, 1, kc_size, f) != kc_size || fclose(f)) die("cannot write output");
    free(kc);
    return 0;
}
