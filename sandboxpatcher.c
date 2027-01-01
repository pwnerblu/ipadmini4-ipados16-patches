/*
 * sandboxfix.c -- graft an iOS Sandbox platform profile + builtin
 * collection into a tvOS kernelcache, and (TODO) disable Protobox.
 *
 * usage: sandboxfix <tv-kernel-in> <ios-kernel-donor> <tv-kernel-out>
 *
 * Raw Mach-O prelinked kernelcaches. No fixed offsets, no UUID check.
 *
 * How things are located (works on tvOS and iOS 16.1 / 16.2):
 *
 *   A "sandbox blob getter" is a short code sequence that materialises a
 *   (pointer, size) pair for a sandbox profile or collection:
 *
 *       adrp  xP, &blob            ; blob lives in __PRELINK_TEXT
 *       add   xP, xP, #lo12
 *       [str  xP, [...]]           ; optional (getter form)
 *       movz  wS, #size_lo
 *       movk  wS, #size_hi, lsl #16
 *       str/stp xP/xS, ...
 *
 *   Sandbox blobs are recognised by their header: byte[0]==0x00 and
 *   byte[4] = number of sandbox operations (0xb9/0xba on 16.x, 0xbc on
 *   17.0; both kernels must agree). Of those,
 *   byte[1]==0x00 is a profile and byte[1]==0x80 is a collection.
 *
 *   platform profile  = the profile blob (byte[1]==0x00)
 *   builtin collection = the largest collection blob (byte[1]==0x80)
 *
 *   Each blob is referenced exactly once (its getter), which is what
 *   makes grafting safe.
 *
 * Placement:
 *   - The donor platform profile is dropped into a __PLK_TEXT_EXEC zero
 *     run and the getter retargeted. Relocated blocks use the same runs,
 *     then the zero tail of __PRELINK_TEXT.
 *   - The donor builtin collection is large and must be contiguous &
 *     resident, so we reclaim the contiguous __PRELINK_TEXT span that the
 *     tvOS platform profile + builtin collection occupy, relocating out
 *     the live data between them (and the neighbouring secondary collection)
 *     that sit inside the span, fixing their references.
 *   - kextport grows the kernel when the free runs cannot hold these blocks
 *     (kextport/kextport_sandboxroom.h); keep the two in step.
 */

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdbool.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>
#include <errno.h>

#define LC_SEGMENT_64 0x19
#define MAX_SEGS      32
#define MAX_RUNS      256

typedef struct {
    char     name[17];
    uint64_t vm, vmsz, fo, fs;
} seg_t;

typedef struct {
    const char *path;
    uint8_t   *data;
    size_t     size;
    seg_t      segs[MAX_SEGS];
    int        nsegs;
    uint64_t   plk_text_vm, plk_text_sz;    /* __PRELINK_TEXT */

    /* zero-fill free list (built once, consumed by alloc) */
    struct { uint64_t vm; size_t len; } runs[MAX_RUNS];
    int nruns;
    bool best_fit;
} kern_t;

/* ---------- file I/O ---------- */

static int read_file(const char *path, uint8_t **out, size_t *sz) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) { fprintf(stderr, "open %s: %s\n", path, strerror(errno)); return -1; }
    struct stat st;
    if (fstat(fd, &st) < 0) { close(fd); return -1; }
    uint8_t *buf = malloc(st.st_size);
    if (!buf) { close(fd); return -1; }
    if (read(fd, buf, st.st_size) != st.st_size) { free(buf); close(fd); return -1; }
    close(fd);
    *out = buf; *sz = st.st_size;
    return 0;
}

static int write_file(const char *path, const uint8_t *buf, size_t sz) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) { fprintf(stderr, "open %s: %s\n", path, strerror(errno)); return -1; }
    if (write(fd, buf, sz) != (ssize_t)sz) { close(fd); return -1; }
    close(fd); return 0;
}

/* ---------- Mach-O ---------- */

static uint32_t be32(const uint8_t *p) {
    return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3];
}

/* iPadOS 17 kernels can come in a universal wrapper: keep only the arm64
 * slice, since every offset inside it is relative to its own start. */
static int thin_arm64(kern_t *K) {
    if (K->size < 8 || be32(K->data) != 0xcafebabe) return 0;
    uint32_t n = be32(K->data + 4), found = 0, off = 0, len = 0;
    if (!n || n > (K->size - 8) / 20) { fprintf(stderr, "%s: bad universal header\n", K->path); return -1; }
    for (uint32_t i = 0; i < n; i++) {
        const uint8_t *a = K->data + 8 + (size_t)i * 20;
        if (be32(a) != 0x0100000c) continue;
        off = be32(a + 8); len = be32(a + 12); found++;
    }
    if (found != 1 || off > K->size || len > K->size - off || len < 32) {
        fprintf(stderr, "%s: expected exactly one arm64 slice\n", K->path); return -1;
    }
    memmove(K->data, K->data + off, len);
    K->size = len;
    return 0;
}

static int parse_macho(kern_t *K) {
    if (thin_arm64(K)) return -1;
    if (*(uint32_t *)K->data != 0xfeedfacf) { fprintf(stderr, "%s: bad magic\n", K->path); return -1; }
    uint32_t ncmds = *(uint32_t *)(K->data + 16);
    size_t off = 32;
    for (uint32_t i = 0; i < ncmds; i++) {
        uint32_t cmd = *(uint32_t *)(K->data + off), cmdsize = *(uint32_t *)(K->data + off + 4);
        if (cmd == LC_SEGMENT_64 && K->nsegs < MAX_SEGS) {
            seg_t *s = &K->segs[K->nsegs++];
            memset(s, 0, sizeof(*s));
            memcpy(s->name, K->data + off + 8, 16);
            s->vm   = *(uint64_t *)(K->data + off + 24);
            s->vmsz = *(uint64_t *)(K->data + off + 32);
            s->fo   = *(uint64_t *)(K->data + off + 40);
            s->fs   = *(uint64_t *)(K->data + off + 48);
        }
        off += cmdsize;
    }
    return 0;
}

static seg_t *seg_by_name(kern_t *K, const char *name) {
    for (int i = 0; i < K->nsegs; i++)
        if (strcmp(K->segs[i].name, name) == 0) return &K->segs[i];
    return NULL;
}

static uint64_t vm2off(kern_t *K, uint64_t vm, size_t len) {
    for (int i = 0; i < K->nsegs; i++) {
        seg_t *s = &K->segs[i];
        if (s->fs && vm >= s->vm && vm + len <= s->vm + s->fs)
            return s->fo + (vm - s->vm);
    }
    return 0;
}

static uint8_t *vm_ptr(kern_t *K, uint64_t vm, size_t len) {
    uint64_t o = vm2off(K, vm, len);
    return o ? K->data + o : NULL;
}

static uint32_t rd32(kern_t *K, uint64_t vm) {
    uint8_t *p = vm_ptr(K, vm, 4);
    if (!p) { fprintf(stderr, "rd32 OOR %#llx\n", (unsigned long long)vm); exit(1); }
    return *(uint32_t *)p;
}
static void wr32(kern_t *K, uint64_t vm, uint32_t w) {
    uint8_t *p = vm_ptr(K, vm, 4);
    if (!p) { fprintf(stderr, "wr32 OOR %#llx\n", (unsigned long long)vm); exit(1); }
    *(uint32_t *)p = w;
}

static int find_prelink_text(kern_t *K) {
    seg_t *pt = seg_by_name(K, "__PRELINK_TEXT");
    if (!pt || !pt->fs) { fprintf(stderr, "%s: no __PRELINK_TEXT\n", K->path); return -1; }
    K->plk_text_vm = pt->vm; K->plk_text_sz = pt->fs;
    return 0;
}

/* ---------- ARM64 helpers ---------- */

static uint64_t adrp_target(uint32_t w, uint64_t pc) {
    uint64_t imm = (((w >> 5) & 0x7ffff) << 2) | ((w >> 29) & 3);
    int64_t s = (imm >> 20) ? (int64_t)imm - (1 << 21) : (int64_t)imm;
    return (pc & ~0xfffULL) + ((uint64_t)s << 12);
}
static uint32_t enc_adrp(uint64_t pc, uint64_t target, unsigned rd) {
    int64_t delta = ((int64_t)(target & ~0xfffULL)) - (int64_t)(pc & ~0xfffULL);
    delta >>= 12;
    uint32_t imm21 = (uint32_t)(delta & ((1 << 21) - 1));
    return 0x90000000 | ((imm21 & 3) << 29) | (((imm21 >> 2) & 0x7ffff) << 5) | (rd & 31);
}
static uint32_t enc_add_imm(unsigned rd, unsigned rn, uint32_t imm12) {
    return 0x91000000 | ((imm12 & 0xfff) << 10) | ((rn & 31) << 5) | (rd & 31);
}
static uint32_t enc_movz32(unsigned rd, uint32_t imm16, unsigned shift) {
    return 0x52800000 | (((shift / 16) & 3) << 21) | ((imm16 & 0xffff) << 5) | (rd & 31);
}
static uint32_t enc_movk32(unsigned rd, uint32_t imm16, unsigned shift) {
    return 0x72800000 | (((shift / 16) & 3) << 21) | ((imm16 & 0xffff) << 5) | (rd & 31);
}
static bool is_adrp(uint32_t w)    { return (w & 0x9f000000) == 0x90000000; }
static bool is_add_imm(uint32_t w) { return (w & 0xff800000) == 0x91000000; }
static bool is_movz32(uint32_t w)  { return (w & 0xff800000) == 0x52800000; }
static bool is_movk32(uint32_t w)  { return (w & 0xff800000) == 0x72800000; }
static bool is_b(uint32_t w)       { return (w & 0xfc000000) == 0x14000000; }
static bool is_ret(uint32_t w)     { return (w & 0xfffffc1f) == 0xd65f0000; }
static bool is_cbz_w(uint32_t w)   { return (w & 0xff000000) == 0x34000000; }
static bool is_movz_x0imm(uint32_t w) { return (w & 0xffffffe0) == 0xd2800000; } /* movz Xn,#0 */

static uint32_t enc_b(uint64_t pc, uint64_t target) {
    return 0x14000000 | (((uint32_t)(((int64_t)target - (int64_t)pc) >> 2)) & 0x03ffffff);
}
static uint32_t enc_beq(uint64_t pc, uint64_t target) {
    return 0x54000000 | ((((uint32_t)(((int64_t)target - (int64_t)pc) >> 2)) & 0x7ffff) << 5) | 0 /*EQ*/;
}
static uint32_t enc_cmp_w_imm(unsigned rn, uint32_t imm12) {
    return 0x71000000 | ((imm12 & 0xfff) << 10) | ((rn & 31) << 5) | 31;
}
static bool is_ldr_q(uint32_t w)   { return (w & 0xffc00000) == 0x3dc00000; } /* LDR Qt,[Xn,#imm] */
static unsigned regd(uint32_t w) { return w & 31; }
static unsigned regn(uint32_t w) { return (w >> 5) & 31; }

/* If w is an unsigned-offset LDR/STR (any width incl. SIMD), return base
 * reg and the byte offset; else return -1. */
static int ldrstr_imm(uint32_t w, unsigned *base, uint32_t *byteoff) {
    if ((w & 0x3b000000) != 0x39000000) return -1;
    unsigned size = (w >> 30) & 3;
    unsigned V = (w >> 26) & 1, opc = (w >> 22) & 3;
    unsigned scale = size;
    if (V && size == 0 && (opc == 3 || opc == 1)) scale = 4; /* 128-bit */
    *base = regn(w);
    *byteoff = ((w >> 10) & 0xfff) << scale;
    return 0;
}

/* ---------- precise xref finder ----------
 *
 * For each ADRP in the executable segments, pair it with the FIRST
 * following instruction (within 4) that uses its destination register
 * via ADD #imm or LDR/STR #imm, and record the resolved target if it
 * lands in [lo, hi). (A reload of the ADRP register ends the pairing.)
 */

typedef struct { uint64_t pc; uint64_t target; bool is_add; } ref_t;

static int find_refs(kern_t *K, uint64_t lo, uint64_t hi, ref_t *out, int max) {
    int n = 0;
    const char *segs[] = { "__TEXT_EXEC", "__PLK_TEXT_EXEC" };
    for (int si = 0; si < 2; si++) {
        seg_t *S = seg_by_name(K, segs[si]);
        if (!S || !S->fs) continue;
        uint32_t *w = (uint32_t *)(K->data + S->fo);
        size_t nw = S->fs / 4;
        for (size_t i = 0; i < nw; i++) {
            if (!is_adrp(w[i])) continue;
            unsigned rd = regd(w[i]);
            uint64_t pc = S->vm + 4 * i;
            uint64_t page = adrp_target(w[i], pc);
            for (int j = 1; j < 4 && i + j < nw; j++) {
                uint32_t aw = w[i + j];
                if (is_add_imm(aw) && regn(aw) == rd) {
                    uint64_t t = page + ((aw >> 10) & 0xfff);
                    if (t >= lo && t < hi && n < max)
                        out[n++] = (ref_t){ pc + 4 * j, t, true };
                    break;
                }
                unsigned b; uint32_t bo;
                if (ldrstr_imm(aw, &b, &bo) == 0 && b == rd) {
                    uint64_t t = page + bo;
                    if (t >= lo && t < hi && n < max)
                        out[n++] = (ref_t){ pc + 4 * j, t, false };
                    break;
                }
                if (is_adrp(aw) && regd(aw) == rd) break;
            }
        }
    }
    return n;
}

/* Re-encode a single ADD/LDR/STR + its ADRP so the pair resolves to
 * new_target. The ADRP sits somewhere in the few insns before use_pc;
 * find it by matching the destination register. */
static void retarget_pair(kern_t *K, uint64_t use_pc, uint64_t new_target) {
    uint32_t uw = rd32(K, use_pc);
    unsigned rd;
    uint32_t cur_lo;           /* current low bits contributed by the use insn */
    bool add = is_add_imm(uw);
    if (add) { rd = regn(uw); cur_lo = (uw >> 10) & 0xfff; }
    else {
        unsigned b; uint32_t bo;
        if (ldrstr_imm(uw, &b, &bo) != 0) { fprintf(stderr, "retarget: not add/ldr @%#llx\n",(unsigned long long)use_pc); exit(1); }
        rd = b; cur_lo = bo;   /* keep the same offset, move the page */
    }
    /* walk backward to find the adrp xrd */
    uint64_t adrp_pc = 0;
    for (int back = 1; back <= 8; back++) {
        uint32_t w = rd32(K, use_pc - 4 * back);
        if (is_adrp(w) && regd(w) == rd) { adrp_pc = use_pc - 4 * back; break; }
    }
    if (!adrp_pc) { fprintf(stderr, "retarget: adrp not found before %#llx\n", (unsigned long long)use_pc); exit(1); }

    if (add) {
        wr32(K, adrp_pc, enc_adrp(adrp_pc, new_target, rd));
        wr32(K, use_pc, enc_add_imm(regd(uw), rd, new_target & 0xfff));
    } else {
        /* keep the scaled offset; point the page so page+off == new_target */
        uint64_t page = new_target - cur_lo;
        wr32(K, adrp_pc, enc_adrp(adrp_pc, page, rd));
        /* use insn unchanged (same offset) */
    }
}

/* ---------- zero-fill allocator ---------- */

static void build_free_list(kern_t *K, const char *segname) {
    seg_t *S = seg_by_name(K, segname);
    if (!S || !S->fs) return;
    uint8_t *p = K->data + S->fo;
    size_t sz = S->fs, i = 0;
    /* leave one entry for add_prelink_text_tail() */
    while (i < sz && K->nruns < MAX_RUNS - 1) {
        if (p[i] == 0) {
            size_t j = i;
            while (j < sz && p[j] == 0) j++;
            if (j - i >= 0x40) { K->runs[K->nruns].vm = S->vm + i; K->runs[K->nruns].len = j - i; K->nruns++; }
            i = j;
        } else i++;
    }
}

/* Offer the zero tail of __PRELINK_TEXT (read-only, where the sandbox blobs
 * already live) as a last resort. The 16.2 blobs no longer all fit in the
 * __PLK_TEXT_EXEC hole kextport leaves.
 *
 * Only the tail is safe: an interior zero run can be the end of the prelink
 * header chain, which XNU walks at boot and requires to stay zero. The start
 * is rounded up to a 16K page because the last kext payload before the tail
 * can itself end in zero bytes. */
static void add_prelink_text_tail(kern_t *K) {
    seg_t *S = seg_by_name(K, "__PRELINK_TEXT");
    if (!S || !S->fs || K->nruns >= MAX_RUNS) return;
    uint8_t *p = K->data + S->fo;
    size_t i = S->fs;
    while (i > 0 && p[i - 1] == 0) i--;
    uint64_t lo = (S->vm + i + 0x3fff) & ~0x3fffULL, hi = S->vm + S->fs;
    if (lo >= hi) return;
    K->runs[K->nruns].vm = lo; K->runs[K->nruns].len = hi - lo; K->nruns++;
}

/* Allocate `need` bytes (16-aligned) from the free list, leaving a 16-byte
 * 0xff guard after. Avoids any run overlapping [prot_lo, prot_hi). */
static uint64_t zalloc(kern_t *K, size_t need, uint64_t prot_lo, uint64_t prot_hi) {
    size_t want = (need + 16 + 15) & ~15UL;
    if (K->best_fit) {   /* try the smallest run that fits first */
        int best = -1;
        for (int i = 0; i < K->nruns; i++) {
            uint64_t vm = (K->runs[i].vm + 15) & ~15ULL;
            if (K->runs[i].len < vm - K->runs[i].vm + want) continue;
            if (prot_lo && vm < prot_hi && vm + want > prot_lo) continue;
            if (best < 0 || K->runs[i].len < K->runs[best].len) best = i;
        }
        if (best > 0) {
            uint64_t vm = K->runs[0].vm; size_t len = K->runs[0].len;
            K->runs[0] = K->runs[best];
            K->runs[best].vm = vm; K->runs[best].len = len;
        }
    }
    for (int i = 0; i < K->nruns; i++) {
        uint64_t vm = (K->runs[i].vm + 15) & ~15ULL;
        size_t slack = K->runs[i].len - (vm - K->runs[i].vm);
        if (K->runs[i].len < (vm - K->runs[i].vm) || slack < want) continue;
        if (prot_lo && vm < prot_hi && vm + want > prot_lo) continue;
        uint8_t *p = vm_ptr(K, vm, need);
        if (!p) continue;
        for (size_t k = 0; k < need; k++) if (p[k]) { p = NULL; break; }
        if (!p) continue;
        /* consume */
        uint64_t used_end = vm + want;
        K->runs[i].len -= (used_end - K->runs[i].vm);
        K->runs[i].vm = used_end;
        memset(vm_ptr(K, vm + need, 16), 0xff, 16);
        return vm;
    }
    fprintf(stderr, "zalloc: no run fits %zu bytes\n", need);
    exit(1);
}

/* Would first-fit place all of `need[]`, in this order? */
static bool first_fit_works(const kern_t *K, const size_t *need, int n,
                            uint64_t prot_lo, uint64_t prot_hi) {
    size_t used[MAX_RUNS] = {0};
    for (int k = 0; k < n; k++) {
        size_t want = (need[k] + 16 + 15) & ~15UL; int i = 0;
        for (; i < K->nruns; i++) {
            uint64_t at = K->runs[i].vm + used[i], vm = (at + 15) & ~15ULL;
            if (K->runs[i].len < used[i] + (vm - at) + want) continue;
            if (vm < prot_hi && vm + want > prot_lo) continue;
            used[i] += (vm - at) + want; break;
        }
        if (i == K->nruns) return false;
    }
    return true;
}

/* ---------- sandbox blob discovery ---------- */

typedef struct {
    uint64_t getter_use_pc;   /* the add/ldr/str that computes the ptr */
    uint64_t movz_pc, movk_pc;
    unsigned reg_s;
    uint64_t blob_vm;
    uint32_t blob_size;
    uint8_t  hdr[8];
} blob_t;

/* classify: 0=not sandbox, 1=profile, 2=collection */
static int classify(const uint8_t *h) {
    if (h[0] != 0x00) return 0;
    if (h[4] < 0xb9 || h[4] > 0xcf) return 0;  /* number of sandbox operations */
    if (h[1] == 0x00) return 1;
    if (h[1] == 0x80) return 2;
    return 0;
}

/* Find all sandbox-blob getters: ADRP+ADD into __PRELINK_TEXT, followed
 * within a few insns by MOVZ+MOVK (the size). */
static int scan_blobs(kern_t *K, blob_t *out, int max) {
    int n = 0;
    seg_t *S = seg_by_name(K, "__PLK_TEXT_EXEC");
    if (!S || !S->fs) return 0;
    uint32_t *w = (uint32_t *)(K->data + S->fo);
    size_t nw = S->fs / 4;
    uint64_t lo = K->plk_text_vm, hi = lo + K->plk_text_sz;
    for (size_t i = 0; i + 1 < nw; i++) {
        if (!is_adrp(w[i]) || !is_add_imm(w[i+1])) continue;
        if (regd(w[i]) != regd(w[i+1]) || regn(w[i+1]) != regd(w[i])) continue;
        uint64_t pc = S->vm + 4 * i;
        uint64_t tgt = adrp_target(w[i], pc) + ((w[i+1] >> 10) & 0xfff);
        if (tgt < lo || tgt >= hi) continue;
        /* movz+movk within next 4 insns */
        for (int k = 2; k <= 5 && i + k + 1 < nw; k++) {
            uint32_t mz = w[i+k], mk = w[i+k+1];
            if (!is_movz32(mz) || !is_movk32(mk)) { if (is_b(w[i+k])) break; continue; }
            if (regd(mz) != regd(mk)) continue;
            if (((mz >> 21) & 3) != 0 || ((mk >> 21) & 3) != 1) continue;
            uint32_t size = ((mz >> 5) & 0xffff) | (((mk >> 5) & 0xffff) << 16);
            uint8_t *hp = vm_ptr(K, tgt, 8);
            if (!hp) break;
            if (classify(hp) == 0) break;
            if (!vm_ptr(K, tgt, size)) break;  /* size must be readable */
            if (n < max) {
                out[n].getter_use_pc = pc + 4;           /* the ADD */
                out[n].movz_pc = pc + 4 * k;
                out[n].movk_pc = pc + 4 * (k + 1);
                out[n].reg_s = regd(mz);
                out[n].blob_vm = tgt;
                out[n].blob_size = size;
                memcpy(out[n].hdr, hp, 8);
                n++;
            }
            break;
        }
    }
    return n;
}

/* ---------- platform-profile init parameter transplant ----------
 *
 * The platform-profile initializer hardcodes the profile's structural
 * parameters (operation/regex/variable counts, table sizes) as immediates
 * and in two 16-byte literals, and the parser rejects the profile (EINVAL)
 * if they don't match. Critically, several of these counts sit AFTER the
 * first parser BL -- in particular the regex count (`mov w1,#N` feeding the
 * regex-table builder): tvOS=3, iOS=9. If that count stays at 3 while the
 * grafted blob references regex indices up to 8, the evaluator panics
 * "platform sandbox invalid (bad regex index)" the first time a high-index
 * regex rule is hit. So we must walk the WHOLE init sequence (to its RET),
 * not stop at the first BL.
 *
 * The tvOS and iOS init sequences are instruction-for-instruction identical
 * through the final RET, differing only in (a) ADRP/ADD page+offsets that
 * address per-kernel globals -- which we must NOT copy -- and (b) MOVZ/MOVK
 * structural counts and the two LDR-Q literal blocks -- which we DO copy.
 * Only same-class instructions are ever touched, so the per-kernel pointers
 * and the parser/builder BLs are left intact. (The profile pointer ADRP+ADD
 * at index 0/1 is left alone -- it's already retargeted to the grafted
 * blob.) */

static uint64_t ldrq_literal(kern_t *K, uint64_t ldr_pc, uint32_t ldrw) {
    unsigned base = regn(ldrw);
    uint32_t off = ((ldrw >> 10) & 0xfff) << 4;
    for (int b = 1; b <= 8; b++) {
        uint32_t w = rd32(K, ldr_pc - 4 * b);
        if (is_adrp(w) && regd(w) == base) return adrp_target(w, ldr_pc - 4 * b) + off;
    }
    return 0;
}

static void transplant_profile_init(kern_t *tv, uint64_t tv_start,
                                    kern_t *ios, uint64_t io_start) {
    for (int i = 0; i < 96; i++) {
        uint64_t tp = tv_start + 4 * i, ip = io_start + 4 * i;
        uint32_t tw = rd32(tv, tp), iw = rd32(ios, ip);
        if (is_ret(tw) || is_ret(iw)) break;   /* end of the init function */
        if (i < 2) continue;               /* profile-ptr ADRP+ADD: already retargeted */
        if ((is_movz32(tw) && is_movz32(iw)) || (is_movk32(tw) && is_movk32(iw))) {
            uint32_t mask = (0x3u << 21) | (0xffffu << 5); /* hw shift + imm16 */
            if ((tw & mask) != (iw & mask)) {
                wr32(tv, tp, (tw & ~mask) | (iw & mask));
                fprintf(stderr, "    init[%d] imm %#x -> %#x\n", i,
                        (tw >> 5) & 0xffff, (iw >> 5) & 0xffff);
            }
        } else if (is_ldr_q(tw) && is_ldr_q(iw)) {
            uint64_t tl = ldrq_literal(tv, tp, tw), il = ldrq_literal(ios, ip, iw);
            uint8_t *dp = tl ? vm_ptr(tv, tl, 16) : NULL;
            uint8_t *sp = il ? vm_ptr(ios, il, 16) : NULL;
            if (dp && sp) {
                memcpy(dp, sp, 16);
                fprintf(stderr, "    init[%d] q0 literal %#llx <- %#llx\n", i,
                        (unsigned long long)tl, (unsigned long long)il);
            }
        }
    }
}

/* ---------- patch: platform profile ---------- */

static int pick_profile(kern_t *K, blob_t *list, int n, blob_t *out) {
    int found = -1;
    for (int i = 0; i < n; i++)
        if (classify(list[i].hdr) == 1) {
            if (found >= 0) { fprintf(stderr, "%s: multiple profiles?!\n", K->path); }
            found = i;
        }
    if (found < 0) return -1;
    *out = list[found];
    return 0;
}

/* There are two collections: builtin profiles, looked up by name, and
 * autobox profiles, looked up by executable path. Their order by size is not
 * fixed (the iPad's 18.0 path collection is the larger one), so tell them apart
 * by a profile name: only the builtin one has "container", the app sandbox.
 * Strings in a blob are a 16-bit length, which counts the NUL, then the text. */
static bool has_named_profiles(kern_t *K, const blob_t *b) {
    static const uint8_t key[] = "\x0a\0container";  /* with its NUL */
    const uint8_t *p = vm_ptr(K, b->blob_vm, b->blob_size);
    return p && memmem(p, b->blob_size, key, sizeof(key));
}

static int pick_builtin_collection(kern_t *K, blob_t *list, int n, blob_t *out, blob_t *other) {
    int named = -1, sec = -1;
    for (int i = 0; i < n; i++) {
        if (classify(list[i].hdr) != 2) continue;
        if (has_named_profiles(K, &list[i])) {
            if (named >= 0) { fprintf(stderr, "%s: more than one builtin collection\n", K->path); return -1; }
            named = i;
        } else if (sec < 0 || list[i].blob_size > list[sec].blob_size) sec = i;
    }
    if (named < 0) return -1;
    *out = list[named];
    if (other) { if (sec >= 0) *other = list[sec]; else memset(other, 0, sizeof(*other)); }
    return 0;
}

static int patch_platform_profile(kern_t *tv, blob_t *tvp, blob_t *iop, kern_t *ios) {
    fprintf(stderr, "[platform profile] tv blob=%#llx size=%#x  ios blob=%#llx size=%#x\n",
            (unsigned long long)tvp->blob_vm, tvp->blob_size,
            (unsigned long long)iop->blob_vm, iop->blob_size);
    uint8_t *src = vm_ptr(ios, iop->blob_vm, iop->blob_size);
    if (!src) { fprintf(stderr, "  ios profile unreadable\n"); return -1; }
    uint64_t dst = zalloc(tv, iop->blob_size, 0, 0);
    memcpy(vm_ptr(tv, dst, iop->blob_size), src, iop->blob_size);
    retarget_pair(tv, tvp->getter_use_pc, dst);
    /* Transplant all structural init parameters (incl. the size MOVZ/MOVK)
     * from the iOS init site so the parser accepts the grafted profile. */
    transplant_profile_init(tv, tvp->getter_use_pc - 4, ios, iop->getter_use_pc - 4);
    fprintf(stderr, "  placed @ %#llx\n", (unsigned long long)dst);
    return 0;
}

/* ---------- patch: builtin collection (reclaim span) ---------- */

static int patch_builtin_collection(kern_t *tv, blob_t *tvc, blob_t *tvp, blob_t *tv_other,
                                     blob_t *ioc, kern_t *ios) {
    fprintf(stderr, "[builtin collection] tv blob=%#llx size=%#x  ios blob=%#llx size=%#x\n",
            (unsigned long long)tvc->blob_vm, tvc->blob_size,
            (unsigned long long)ioc->blob_vm, ioc->blob_size);

    uint8_t *src = vm_ptr(ios, ioc->blob_vm, ioc->blob_size);
    if (!src) { fprintf(stderr, "  ios collection unreadable\n"); return -1; }

    /* The reclaimable span begins at the tvOS platform-profile blob (now
     * dead: already copied to zero-fill & retargeted) and must be large
     * enough to hold the donor collection. */
    uint64_t span_lo = tvp->blob_vm;
    uint64_t span_hi = span_lo + ioc->blob_size;
    fprintf(stderr, "  reclaim span %#llx..%#llx (%u bytes)\n",
            (unsigned long long)span_lo, (unsigned long long)span_hi, ioc->blob_size);

    /* Everything currently live inside the span, other than the dead
     * platform-profile body and the dead builtin-collection body we are
     * replacing, must move out first. We handle:
     *   - the secondary collection (tv_other), if it overlaps the span
     *   - any remaining referenced bytes (the small live sub-table that
     *     sits between the profile and the collection)
     * Each is relocated and its references fixed. */

    /* 1. Secondary collection: relocate whole body, fix its single getter. */
    if (tv_other->blob_vm && tv_other->blob_vm < span_hi &&
        tv_other->blob_vm + tv_other->blob_size > span_lo) {
        uint64_t nw = zalloc(tv, tv_other->blob_size, span_lo, span_hi);
        memcpy(vm_ptr(tv, nw, tv_other->blob_size),
               vm_ptr(tv, tv_other->blob_vm, tv_other->blob_size), tv_other->blob_size);
        retarget_pair(tv, tv_other->getter_use_pc, nw);
        fprintf(stderr, "  relocated secondary collection %#llx -> %#llx (%u bytes)\n",
                (unsigned long long)tv_other->blob_vm, (unsigned long long)nw, tv_other->blob_size);
    }

    /* 2. Find remaining live references into the span that are NOT the
     * three blob getters, group them into contiguous sub-blocks, and
     * relocate each. */
    ref_t refs[512];
    int nref = find_refs(tv, span_lo, span_hi, refs, 512);
    /* targets we already handle via getter retargets */
    uint64_t handled[4] = { tvp->blob_vm, tvc->blob_vm, tv_other->blob_vm, 0 };
    /* Live data sits in the gaps around the builtin collection: tables and
     * strings between the profile and the collection, and on 17.1 also a
     * string between the two collections. Relocate each gap that is used. */
    struct { uint64_t lo, hi; } gap[2] = {
        { tvp->blob_vm + tvp->blob_size, tvc->blob_vm },
        { tvc->blob_vm + tvc->blob_size,
          tv_other->blob_vm > tvc->blob_vm ? tv_other->blob_vm : span_hi },
    };
    for (int g = 0; g < 2; g++) {
        uint64_t blk_lo = gap[g].lo, blk_hi = gap[g].hi;
        int nstray = 0;
        for (int i = 0; i < nref; i++) {
            /* a gap never contains a blob start, so the getters are not hit */
            if (refs[i].target >= blk_lo && refs[i].target < blk_hi) nstray++;
        }
        if (!nstray) continue;
        size_t blk_sz = blk_hi - blk_lo;
        fprintf(stderr, "  %d stray ref(s) -> live sub-block %#llx..%#llx (%zu bytes)\n",
                nstray, (unsigned long long)blk_lo, (unsigned long long)blk_hi, blk_sz);
        uint64_t nw = zalloc(tv, blk_sz, span_lo, span_hi);
        int64_t delta = (int64_t)nw - (int64_t)blk_lo;
        memcpy(vm_ptr(tv, nw, blk_sz), vm_ptr(tv, blk_lo, blk_sz), blk_sz);
        for (int i = 0; i < nref; i++) {
            if (refs[i].target < blk_lo || refs[i].target >= blk_hi) continue;
            retarget_pair(tv, refs[i].pc, refs[i].target + delta);
        }
        fprintf(stderr, "  relocated live sub-block -> %#llx (delta %#llx)\n",
                (unsigned long long)nw, (unsigned long long)delta);
    }

    /* 3. Verify the span is now free of any reference except the three
     * blob getters (which we retarget below). */
    nref = find_refs(tv, span_lo, span_hi, refs, 512);
    for (int i = 0; i < nref; i++) {
        bool ok = false;
        for (int h = 0; h < 4; h++) if (handled[h] && refs[i].target == handled[h]) ok = true;
        if (!ok) {
            fprintf(stderr, "  ERROR: stray ref remains: code@%#llx -> %#llx\n",
                    (unsigned long long)refs[i].pc, (unsigned long long)refs[i].target);
            return -1;
        }
    }

    /* 4. Drop the donor collection into the span and retarget the getter. */
    memcpy(vm_ptr(tv, span_lo, ioc->blob_size), src, ioc->blob_size);
    retarget_pair(tv, tvc->getter_use_pc, span_lo);
    wr32(tv, tvc->movz_pc, enc_movz32(tvc->reg_s, ioc->blob_size & 0xffff, 0));
    wr32(tv, tvc->movk_pc, enc_movk32(tvc->reg_s, (ioc->blob_size >> 16) & 0xffff, 16));
    fprintf(stderr, "  placed donor collection @ %#llx (%u bytes)\n",
            (unsigned long long)span_lo, ioc->blob_size);
    return 0;
}

/* ---------- patch: builtin-profile fallback ----------
 *
 * In hook..execve, a binary that names a builtin sandbox profile not present
 * in the collection makes the lookup return EINVAL (0x16), and the kernel
 * kills the exec ("failed to assign builtin profile"). After we swap in the
 * iOS collection, iPhone daemons whose profiles aren't present would be
 * killed. Instead, on EINVAL, branch to the "no profile" path (same as a
 * platform binary with no sandbox entitlement) so the process runs
 * unsandboxed; any other error still kills (borrowing the adjacent
 * "failed to allocate sandbox" error text).
 *
 * The site is:
 *     mov  x26, x0                      ; (preserved)
 *     ...
 *     adrp x8, "failed to assign builtin profile"   <-- SITE
 *     add  x8, x8, #lo12
 *     b    <kill-handler>
 * rewritten to:
 *     cmp  w0, #0x16
 *     b.eq <no-profile>
 *     b    <kill-setup for "failed to allocate sandbox">
 *
 * All three addresses are located structurally: SITE and the kill setup
 * from the two error-string xrefs, and the no-profile target as the nearest
 * `cbz w0` before SITE whose destination begins with `movz Xn,#0`.
 *
 * tvOS 17 inlined the lookup, so a missing profile has its own entry just
 * before SITE and nothing has to be compared:
 *     cbz  x0, MISS                     ; lookup returned no profile
 *     ...
 *   MISS:
 *     mov  wE, #0x16                    ; -> b <no-profile>
 *     mov  xP, #0
 *     adrp x8, "failed to assign builtin profile"   <-- SITE
 * and <no-profile> is the `mov xP,#0 ; b <assign>` pair whose target passes xP
 * as the new sandbox. Every other error still reaches SITE and kills.
 * 17.4 has the null assignment written out instead:
 *     add  x2, sp, #err ; mov x0, proc ; mov x1, #0 ; bl assign
 *     mov  xE, x0 ; b <done>
 * Another null assignment goes on to test w0; it is for a mach filter.
 * tvOS 18 looks a profile up in two places that share one MISS, and clears xP
 * elsewhere, so MISS is directly before SITE:
 *     bl   lookup ; cbz x0, MISS        ; twice, same lookup
 *   MISS:
 *     mov  wE, #0x16                    ; -> b <no-profile>
 *     adrp x8, "failed to assign builtin profile"   <-- SITE
 * <no-profile> is `mov x1,#0 ; b <assign>`, where <assign> is
 *     add  x2, sp, #err ; mov x0, proc ; bl assign ; mov wE, w0
 */

/* First VM address where NUL-terminated string `s` occurs (any file segment). */
static uint64_t find_cstring(kern_t *K, const char *s) {
    size_t slen = strlen(s);
    for (int si = 0; si < K->nsegs; si++) {
        seg_t *S = &K->segs[si];
        if (!S->fs) continue;
        uint8_t *p = K->data + S->fo;
        for (size_t i = 0; i + slen < S->fs; i++)
            if (p[i] == (uint8_t)s[0] && memcmp(p + i, s, slen) == 0 && p[i + slen] == 0)
                return S->vm + i;
    }
    return 0;
}

/* Resolve the single ADRP+ADD that targets cstring `s`; returns the ADRP pc. */
static int find_str_adrp(kern_t *K, const char *s, uint64_t *adrp_pc) {
    uint64_t svm = find_cstring(K, s);
    if (!svm) return -1;
    ref_t r[8];
    int n = find_refs(K, svm, svm + 1, r, 8);
    if (n != 1) return -1;
    uint64_t use = r[0].pc;                 /* the ADD */
    for (int b = 1; b <= 4; b++) {
        if (is_adrp(rd32(K, use - 4 * b))) { *adrp_pc = use - 4 * b; return 0; }
    }
    return -1;
}

static int patch_builtin_fallback(kern_t *tv) {
    fprintf(stderr, "[builtin fallback]\n");

    uint64_t site;
    if (find_str_adrp(tv, "failed to assign builtin profile", &site) < 0) {
        fprintf(stderr, "  SITE not found\n"); return -1;
    }
    if (!is_adrp(rd32(tv, site)) || !is_add_imm(rd32(tv, site + 4)) || !is_b(rd32(tv, site + 8))) {
        fprintf(stderr, "  unexpected SITE shape @%#llx\n", (unsigned long long)site); return -1;
    }

    uint64_t miss = site - 8;
    if ((rd32(tv, miss) & 0xffffffe0) == 0x528002c0 && is_movz_x0imm(rd32(tv, site - 4))) {
        unsigned rp = regd(rd32(tv, site - 4));
        uint64_t to = 0; int nto = 0, nmiss = 0;
        for (int b = 1; b <= 128; b++) {
            uint64_t pc = miss - 4 * b;
            uint32_t w = rd32(tv, pc), nx = rd32(tv, pc + 4);
            if (w == (0xb4000000 | ((uint32_t)b << 5))) nmiss++;      /* cbz x0, MISS */
            if (!is_movz_x0imm(w) || regd(w) != rp || !is_b(nx)) continue;
            int64_t d = (int64_t)(int32_t)(nx << 6) >> 6;
            uint64_t t = pc + 4 + d * 4;
            /* add x2, sp, #err ; mov x0, proc ; mov x1, xP ; bl assign */
            if ((rd32(tv, t) & 0xffc003ff) == 0x910003e2 &&
                (rd32(tv, t + 4) & 0xffe0ffff) == 0xaa0003e0 &&
                rd32(tv, t + 8) == (0xaa0003e1 | rp << 16) &&
                (rd32(tv, t + 12) & 0xfc000000) == 0x94000000) { to = pc; nto++; }
        }
        if (!nto) {
            unsigned re = regd(rd32(tv, miss));
            for (int b = 1; b <= 160; b++) {
                uint64_t pc = miss - 4 * b;
                if ((rd32(tv, pc) & 0xffc003ff) == 0x910003e2 &&
                    (rd32(tv, pc + 4) & 0xffe0ffff) == 0xaa0003e0 &&
                    is_movz_x0imm(rd32(tv, pc + 8)) && regd(rd32(tv, pc + 8)) == 1 &&
                    (rd32(tv, pc + 12) & 0xfc000000) == 0x94000000 &&
                    rd32(tv, pc + 16) == (0xaa0003e0 | re) && is_b(rd32(tv, pc + 20))) { to = pc; nto++; }
            }
        }
        if (nmiss != 1 || nto != 1) {
            fprintf(stderr, "  missing-profile path: %d lookups, %d no-profile exits (expected 1 and 1)\n", nmiss, nto);
            return -1;
        }
        fprintf(stderr, "  miss=%#llx -> no_profile=%#llx\n",
                (unsigned long long)miss, (unsigned long long)to);
        wr32(tv, miss, enc_b(miss, to));
        return 0;
    }

    miss = site - 4;
    if ((rd32(tv, miss) & 0xffffffe0) == 0x528002c0) {
        unsigned re = regd(rd32(tv, miss));
        uint64_t to = 0, lookup = 0; int nto = 0, nmiss = 0; bool same = true;
        for (int b = 1; b <= 192; b++) {
            uint64_t pc = miss - 4 * b;
            uint32_t w = rd32(tv, pc), nx = rd32(tv, pc + 4);
            if (w == (0xb4000000 | ((uint32_t)b << 5))) {             /* cbz x0, MISS */
                uint32_t call = rd32(tv, pc - 4);
                uint64_t fn = pc - 4 + (int64_t)((int32_t)(call << 6) >> 6) * 4;
                if ((call & 0xfc000000) != 0x94000000 || (nmiss && fn != lookup)) same = false;
                lookup = fn; nmiss++;
            }
            if (!is_movz_x0imm(w) || regd(w) != 1 || !is_b(nx)) continue;
            uint64_t t = pc + 4 + (int64_t)((int32_t)(nx << 6) >> 6) * 4;
            if ((rd32(tv, t) & 0xffc003ff) == 0x910003e2 &&
                (rd32(tv, t + 4) & 0xffe0ffff) == 0xaa0003e0 &&
                (rd32(tv, t + 8) & 0xfc000000) == 0x94000000 &&
                rd32(tv, t + 12) == (0xaa0003e0 | re)) { to = pc; nto++; }
        }
        if (nmiss < 1 || !same || nto != 1) {
            fprintf(stderr, "  missing-profile path: %d lookups%s, %d no-profile exits (expected one lookup function and 1 exit)\n",
                    nmiss, same ? "" : " of different kinds", nto);
            return -1;
        }
        fprintf(stderr, "  miss=%#llx (%d lookups) -> no_profile=%#llx\n",
                (unsigned long long)miss, nmiss, (unsigned long long)to);
        wr32(tv, miss, enc_b(miss, to));
        return 0;
    }

    uint64_t kill;   /* adrp of "failed to allocate sandbox" */
    if (find_str_adrp(tv, "failed to allocate sandbox", &kill) < 0) {
        fprintf(stderr, "  KILL setup not found\n"); return -1;
    }

    /* no-profile branch: nearest `cbz w0, T` before SITE whose target begins
     * with `movz Xn,#0` (the null-profile setup). */
    uint64_t no_profile = 0;
    for (int b = 1; b <= 64; b++) {
        uint64_t pc = site - 4 * b;
        uint32_t w = rd32(tv, pc);
        if (is_cbz_w(w) && regd(w) == 0) {
            int32_t imm = (int32_t)((w >> 5) & 0x7ffff);
            if (imm & 0x40000) imm |= ~0x7ffff;
            uint64_t tgt = pc + (int64_t)imm * 4;
            if (is_movz_x0imm(rd32(tv, tgt))) { no_profile = tgt; break; }
        }
    }
    if (!no_profile) { fprintf(stderr, "  no-profile branch not found\n"); return -1; }

    fprintf(stderr, "  site=%#llx no_profile=%#llx kill=%#llx\n",
            (unsigned long long)site, (unsigned long long)no_profile, (unsigned long long)kill);

    wr32(tv, site,     enc_cmp_w_imm(0, 0x16));
    wr32(tv, site + 4, enc_beq(site + 4, no_profile));
    wr32(tv, site + 8, enc_b(site + 8, kill));
    return 0;
}

/* ---------- patch: protobox disable ----------
 *
 * At exec, the sandbox evaluator decides whether a binary runs under protobox
 * by looking its code-signing identity up in the protobox index tree, whose
 * root is a global pointer at [sandbox_global + ROOT] (ROOT is 0x3f8 on 16.1
 * and 0x538 on 16.2, so it is not hardcoded):
 *
 *     adrp x8, =sandbox_global
 *     ldr  x26, [x8, #ROOT]        ; x26 = protobox index-tree root
 *     cbz  x26, <skip>             ; null tree -> no protobox
 *     ...
 *     ldrh w23, [x26, #8]          ; node name length
 *     ...walk tree by name (memcmp)...
 *     b.eq <apply-protobox>        ; NAME MATCH -> apply protobox (deny layer)
 *     ...no match -> fall through = no protobox
 *
 * We rewrite the `cbz x26, <skip>` into an unconditional `b <skip>`, so the
 * tree is never walked, no identity ever matches, and no process is assigned
 * a protobox profile. This is the exact 16.1 analogue of the 16.6 reference
 * patch ("the index is looked up in one place in the execve hook; turn the
 * cbz right after the index load into an unconditional branch to the tree-
 * miss exit"). The process's own profile and the platform profile are
 * untouched. The <skip> target is the benign "no protobox, continue eval"
 * path (sets the protobox profile register to 0).
 *
 * Located structurally, no fixed offsets: the sandbox-global page is taken
 * from the protobox collection global G (recovered from the
 * "sandbox.protobox.index" sysctl string; G and the tree root share the page
 * 0x...000). The query is the unique `ldr xM, [xN, #imm]` (xN = adrp to that
 * page, imm above G) whose very next instruction is `cbz xM, T` and which then
 * reads a node name length with `ldrh wL, [xM, #8]`. The boot-time tree INSERT
 * also loads the root, but an adrp -- not a cbz -- follows its load, so it is
 * never matched. Anything other than exactly one match is refused. */

static int patch_protobox(kern_t *tv) {
    fprintf(stderr, "[protobox disable]\n");

    /* 1. Recover the protobox collection global G -> sandbox-global page. */
    uint64_t init_adrp;
    if (find_str_adrp(tv, "sandbox.protobox.index", &init_adrp) < 0 &&
        find_str_adrp(tv, "sandbox.autobox.index", &init_adrp) < 0) {   /* renamed in tvOS 18 */
        fprintf(stderr, "  protobox sysctl init not found\n"); return -1;
    }
    uint64_t G = 0; int seen_strh = 0;
    for (int i = 0; i < 24; i++) {
        uint64_t pc = init_adrp + 4 * i;
        uint32_t w = rd32(tv, pc);
        if ((w & 0xffc00000) == 0x79000000 && regd(w) == 0) seen_strh = 1; /* strh w0,[xn,#imm] */
        if (seen_strh && is_adrp(w)) {
            uint32_t a = rd32(tv, pc + 4);
            if (is_add_imm(a) && regn(a) == regd(w)) {
                G = adrp_target(w, pc) + ((a >> 10) & 0xfff);
                break;
            }
        }
    }
    if (!G) { fprintf(stderr, "  protobox global G not found\n"); return -1; }
    uint64_t page = G & ~0xfffULL;
    fprintf(stderr, "  sandbox global page = %#llx (G=%#llx)\n",
            (unsigned long long)page, (unsigned long long)G);

    /* 2. Find the execve-time index-tree query: adrp xN,=page (within 4 insns
     *    before) ; ldr xM,[xN,#imm] ; cbz xM,T ; ... ; ldrh wL,[xM,#8]. */
    seg_t *S = seg_by_name(tv, "__PLK_TEXT_EXEC");
    if (!S || !S->fs) { fprintf(stderr, "  no __PLK_TEXT_EXEC\n"); return -1; }
    uint32_t *w = (uint32_t *)(tv->data + S->fo);
    size_t nw = S->fs / 4;
    uint64_t cbz_pc = 0, target = 0;
    uint32_t root_off = 0;
    int nmatch = 0;
    for (size_t i = 1; i + 8 < nw; i++) {
        /* ldr xM,[xN,#imm] */
        if ((w[i] & 0xffc00000) != 0xf9400000) continue;
        uint32_t off = ((w[i] >> 10) & 0xfff) * 8;
        if (off <= (G & 0xfff) || off >= 0x1000) continue;
        unsigned xN = (w[i] >> 5) & 0x1f, xM = w[i] & 0x1f;
        /* next insn must be cbz xM,T (64-bit, 0xb4......) */
        uint32_t cz = w[i+1];
        if ((cz & 0xff000000) != 0xb4000000 || (cz & 0x1f) != xM) continue;
        /* xN must come from an adrp to the sandbox-global page within 4 insns */
        int ok = 0;
        for (size_t k = i; k-- > 0 && k + 4 >= i; ) {
            if ((w[k] & 0x9f000000) == 0x90000000 && (w[k] & 0x1f) == xN) {
                ok = adrp_target(w[k], S->vm + 4 * k) == page;
                break;
            }
        }
        if (!ok) continue;
        /* the non-null path reads the node's name length: ldrh wL,[xM,#8] */
        ok = 0;
        for (size_t k = i + 2; k < i + 8; k++)
            if ((w[k] & 0xffffffe0) == (0x79401000 | (xM << 5))) { ok = 1; break; }
        if (!ok) continue;
        nmatch++;
        root_off = off;
        cbz_pc = S->vm + 4 * (i + 1);
        int32_t imm = (int32_t)((cz >> 5) & 0x7ffff);
        if (imm & 0x40000) imm |= ~0x7ffff;
        target = cbz_pc + (int64_t)imm * 4;
    }
    if (nmatch != 1) {
        fprintf(stderr, "  protobox index-tree query: expected 1 match, found %d\n", nmatch);
        return -1;
    }
    fprintf(stderr, "  index-tree root = global page + %#x\n", root_off);

    /* 3. Force the lookup to miss: cbz xM,<skip>  ->  b <skip>. */
    uint32_t old = rd32(tv, cbz_pc);
    wr32(tv, cbz_pc, enc_b(cbz_pc, target));
    fprintf(stderr, "  query cbz @ %#llx: %#010x -> b %#llx (force protobox miss)\n",
            (unsigned long long)cbz_pc, old, (unsigned long long)target);
    return 0;
}

/* ---------- patch: profiles that defer to protobox ----------
 *
 * 17.0 adds builtin profiles ("autobox", used by lockdownmoded, CGPDFService
 * and AudioConverterService) that leave some operations (mach-lookup,
 * system-mac-syscall, iokit-open-*, ...) to the protobox layer by returning a
 * result with bit 42 set. The lookup above always misses, so that layer is
 * null, and the evaluator then denies the operation:
 *
 *     blr  xE                      ; evaluate the process's own profile
 *     tbnz x0, #42, DEFER
 *     ...
 *   DEFER:
 *     ldr  x1, [xSB, #8]           ; protobox layer
 *     cbz  x1, NONE
 *     ...
 *   NONE:
 *     mov  wT, #0x80000000         ; policy type: protobox
 *     mov  xR, #0x500000000        ; deny            -> mov xR, #0 (allow)
 *     mov  w0, #1
 *
 * lockdownmoded then aborts in libSystem's container setup. With "allow" the
 * platform policy's result stands, and everything the profile decides itself is
 * still enforced. 16.x evaluates this differently and has no such profiles, so
 * nothing matches there.
 *
 * tvOS 18 calls the layer autobox. A rule defers to it with bit 44 and brings
 * its own answer for a missing layer in bit 32 (deny):
 *
 *     ldr  x1, [xSB, #8]           ; autobox layer
 *     cbz  x1, NONE
 *     ...
 *   NONE:
 *     mov  xT, #0x100000000000
 *     cmp  xB, xT                  ; defer without deny?
 *     cset w0, ne                  -> mov w0, #0
 *     mov  wD, #5                  ; deny            -> mov wD, #0 (allow)
 *     csel wR, wD, wzr, ne
 *     mov  wP, #0x80000000         ; policy type: autobox
 *
 * Both answers then take the allow form, which is what 17.x gets above. */

static int64_t sext(uint32_t v, unsigned bits) {
    return (int64_t)((uint64_t)v << (64 - bits)) >> (64 - bits);
}

static int patch_protobox_defer(kern_t *tv, bool required) {
    seg_t *S = seg_by_name(tv, "__PLK_TEXT_EXEC");
    if (!S || !S->fs) { fprintf(stderr, "  no __PLK_TEXT_EXEC\n"); return -1; }
    const uint32_t *w = (const uint32_t *)(tv->data + S->fo);
    int64_t nw = (int64_t)(S->fs / 4), site = -1;
    int nmatch = 0;
    for (int64_t i = 1; i < nw; i++) {
        /* blr xE ; tbnz x0,#42,DEFER */
        if ((w[i - 1] & 0xfffffc1f) != 0xd63f0000 || (w[i] & 0xfff8001f) != 0xb7500000) continue;
        int64_t d = i + sext((w[i] >> 5) & 0x3fff, 14);
        if (d < 0 || d + 1 >= nw) continue;
        /* ldr x1,[xSB,#8] ; cbz x1,NONE */
        if ((w[d] & 0xfffffc1f) != 0xf9400401 || (w[d + 1] & 0xff00001f) != 0xb4000001) continue;
        int64_t n = d + 1 + sext((w[d + 1] >> 5) & 0x7ffff, 19);
        if (n < 0 || n + 2 >= nw) continue;
        if ((w[n] & 0xffffffe0) != 0x52b00000 || (w[n + 1] & 0xffffffe0) != 0xd2c000a0 ||
            w[n + 2] != 0x52800020) continue;
        site = n + 1; nmatch++;
    }
    if (!nmatch) {
        int n18 = 0;
        for (int64_t d = 0; d + 1 < nw; d++) {
            if ((w[d] & 0xfffffc1f) != 0xf9400401 || (w[d + 1] & 0xff00001f) != 0xb4000001) continue;
            int64_t n = d + 1 + sext((w[d + 1] >> 5) & 0x7ffff, 19);
            if (n < 0 || n + 5 >= nw) continue;
            unsigned rt = regd(w[n]), rn = regd(w[n + 3]);
            if ((w[n] & 0xffffffe0) != 0xd2c20000 ||                  /* mov xT,#0x100000000000 */
                (w[n + 1] & 0xfffffc1f) != (0xeb00001f | rt << 16) || /* cmp xB,xT */
                w[n + 2] != 0x1a9f07e0 ||                             /* cset w0,ne */
                (w[n + 3] & 0xffffffe0) != 0x528000a0 ||              /* mov wD,#5 */
                (w[n + 4] & 0xffffffe0) != (0x1a9f1000 | rn << 5) ||  /* csel wR,wD,wzr,ne */
                (w[n + 5] & 0xffffffe0) != 0x52b00000) continue;      /* mov wP,#0x80000000 */
            site = n; n18++;
        }
        if (n18 == 1) {
            uint64_t pc = S->vm + 4 * (uint64_t)site;
            wr32(tv, pc + 8, 0x52800000);
            wr32(tv, pc + 12, 0x52800000 | regd(w[site + 3]));
            fprintf(stderr, "  missing-layer denial @ %#llx -> allow (autobox)\n", (unsigned long long)pc);
            return 0;
        }
        nmatch = n18;
    }
    if (!nmatch && !required) return 0;
    if (nmatch != 1) {
        fprintf(stderr, "  missing-layer denial: expected 1 match, found %d\n", nmatch);
        return -1;
    }
    uint64_t pc = S->vm + 4 * (uint64_t)site;
    wr32(tv, pc, 0xd2800000 | regd(w[site]));
    fprintf(stderr, "  missing-layer denial @ %#llx -> allow (autobox)\n", (unsigned long long)pc);
    return 0;
}

/* ---------- main ---------- */

int main(int argc, char **argv) {
    int do_platform = 1, do_collection = 1, do_fallback = 1, do_protobox = 1;
    const char *pos[3]; int np = 0;
    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--no-platform"))        do_platform = 0;
        else if (!strcmp(argv[i], "--no-collection")) do_collection = 0;
        else if (!strcmp(argv[i], "--no-fallback"))   do_fallback = 0;
        else if (!strcmp(argv[i], "--no-protobox"))   do_protobox = 0;
        else if (!strncmp(argv[i], "--", 2)) {
            fprintf(stderr, "unknown option: %s\n", argv[i]); return 2;
        } else if (np < 3) pos[np++] = argv[i];
        else { fprintf(stderr, "too many arguments\n"); return 2; }
    }
    if (np != 3) {
        fprintf(stderr,
            "usage: %s [options] <tv-kernel-in> <ios-kernel-donor> <tv-kernel-out>\n"
            "  --no-platform    keep tvOS platform profile (System Policy) [restore-safe]\n"
            "  --no-collection  keep tvOS builtin profile collection\n"
            "  --no-fallback    keep tvOS unresolved-profile behaviour\n"
            "  --no-protobox    keep tvOS protobox enforcement\n"
            "note: the collection swap reuses the freed platform-profile span,\n"
            "      so --no-platform implies --no-collection.\n", argv[0]);
        return 2;
    }
    /* The collection swap reclaims the (now dead) platform-profile span as
     * scratch; without the platform swap that span is still live. */
    if (!do_platform && do_collection) {
        fprintf(stderr, "note: --no-platform forces --no-collection\n");
        do_collection = 0;
    }

    kern_t tv = { .path = pos[0] }, ios = { .path = pos[1] };
    if (read_file(pos[0], &tv.data, &tv.size) < 0) return 1;
    if (read_file(pos[1], &ios.data, &ios.size) < 0) return 1;
    if (parse_macho(&tv) < 0 || parse_macho(&ios) < 0) return 1;
    if (find_prelink_text(&tv) < 0 || find_prelink_text(&ios) < 0) return 1;

    /* Zero-fill pools for relocations, in order of preference. __PRELINK_DATA
     * is not used: its zero runs include live kext BSS. */
    build_free_list(&tv, "__PLK_TEXT_EXEC");
    add_prelink_text_tail(&tv);

    blob_t tvb[256], iob[256];
    int ntv = scan_blobs(&tv, tvb, 256);
    int nio = scan_blobs(&ios, iob, 256);
    fprintf(stderr, "tv: %d sandbox blobs, ios: %d\n", ntv, nio);

    blob_t tvp, iop, tvc, ioc, tv_other;
    if (pick_profile(&tv, tvb, ntv, &tvp) < 0 || pick_profile(&ios, iob, nio, &iop) < 0) {
        fprintf(stderr, "platform profile not found\n"); return 1;
    }
    if (pick_builtin_collection(&tv, tvb, ntv, &tvc, &tv_other) < 0 ||
        pick_builtin_collection(&ios, iob, nio, &ioc, NULL) < 0) {
        fprintf(stderr, "builtin collection not found\n"); return 1;
    }

    /* Operation numbers index every profile, so a donor with a different
     * operation count would be evaluated against the wrong rules. */
    if (tvp.hdr[4] != iop.hdr[4] || tvc.hdr[4] != ioc.hdr[4] || tvp.hdr[4] != tvc.hdr[4]) {
        fprintf(stderr, "sandbox operation counts differ (tv %#x/%#x, ios %#x/%#x); use a donor of the same release\n",
                tvp.hdr[4], tvc.hdr[4], iop.hdr[4], ioc.hdr[4]);
        return 1;
    }

    /* The donor profile goes into free space first, then the tvOS secondary
     * collection if the donor collection reaches it. On 17.0 first-fit puts the
     * profile into the only gap large enough for that collection. */
    if (do_platform && do_collection && tv_other.blob_vm) {
        uint64_t lo_ = tvp.blob_vm, hi_ = lo_ + ioc.blob_size;
        size_t need[2] = { iop.blob_size, tv_other.blob_size };
        if (tv_other.blob_vm < hi_ && tv_other.blob_vm + tv_other.blob_size > lo_ &&
            !first_fit_works(&tv, need, 2, lo_, hi_)) {
            tv.best_fit = true;
            fprintf(stderr, "free space is tight: using best-fit placement\n");
        }
    }

    fprintf(stderr, "patches: platform=%s collection=%s fallback=%s protobox=%s\n",
            do_platform ? "yes" : "no", do_collection ? "yes" : "no",
            do_fallback ? "yes" : "no", do_protobox ? "yes" : "no");

    if (do_platform   && patch_platform_profile(&tv, &tvp, &iop, &ios) < 0) return 1;
    if (do_collection && patch_builtin_collection(&tv, &tvc, &tvp, &tv_other, &ioc, &ios) < 0) return 1;
    if (do_fallback   && patch_builtin_fallback(&tv) < 0) return 1;
    if (do_protobox) {
        /* the collection in use names the profiles that defer to protobox */
        const uint8_t *c = do_collection ? vm_ptr(&ios, ioc.blob_vm, ioc.blob_size)
                                         : vm_ptr(&tv, tvc.blob_vm, tvc.blob_size);
        size_t n = do_collection ? ioc.blob_size : tvc.blob_size;
        if (patch_protobox(&tv) < 0) return 1;
        if (patch_protobox_defer(&tv, c && memmem(c, n, "autobox", 8) != NULL) < 0) return 1;
    }

    if (write_file(pos[2], tv.data, tv.size) < 0) return 1;
    fprintf(stderr, "wrote %s (%zu bytes)\n", pos[2], tv.size);
    return 0;
}
