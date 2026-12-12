/* trm.c — disable TRM (USB Restricted Mode) enforcement on a tvOS kernelcache.
 *
 * Usage: trm <input_kernel.raw> <output_kernel.raw>
 *
 * This is a necessity for tvOS, not a security bypass: tvOS userlands running
 * iPadOS want USB data to work, but tvOS's kernel has no ACM/SEP interface for
 * TRM, so IOAccessoryTRM::start and _isPortFeatureDisabled(TRM) refuse to
 * expose USB data until TRM status is resolved — which never happens.
 *
 * Two signature-driven patches (adapted from the N56 Lightning-port recipe
 * documented in the shared N56 patches, but located by cross-reference rather
 * than by hardcoded VA so the same tool survives KC layout churn):
 *
 *   1. IOAccessoryTRM::start — the tbnz w<any>, #13 that tests the dock
 *      function-features word for the TRM bit (0x2000). We NOP it so the
 *      "supports TRM" branch is never taken; the function falls through to the
 *      "unsupported" path that publishes state=1 / gracePeriodReason=1 /
 *      supervised*=0 and never queries ACM.
 *
 *   2. _isPortFeatureDisabled(TRM) — the cbz-fallthrough default that returns
 *      "not disabled" when ACM TRM query fails and no trm_enabled /
 *      trm-disable-port is set. Flip movz w<X>, #0 → movz w<X>, #1 so the
 *      default is "TRM disabled" instead of "TRM enabled".
 */

#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

static uint8_t *K;      /* kernel bytes */
static size_t  KLEN;

/* ---- mach-o helpers ---- */

static uint32_t u32(const uint8_t *p) { uint32_t n; memcpy(&n,p,4); return n; }
static uint64_t u64(const uint8_t *p) { uint64_t n; memcpy(&n,p,8); return n; }

struct seg { char name[17]; uint64_t vma, vms, fo, fs; };
static struct seg SEGS[32];
static unsigned NSEGS;

static void parse_segs(void) {
    if (KLEN < 32 || u32(K) != 0xfeedfacfU) {
        fprintf(stderr,"not a 64-bit mach-o\n"); exit(1);
    }
    uint32_t ncmds = u32(K+16);
    size_t off = 32;
    for (uint32_t i=0; i<ncmds && off+8 <= KLEN; i++) {
        uint32_t cmd = u32(K+off), sz = u32(K+off+4);
        if (cmd == 0x19 /* LC_SEGMENT_64 */ && NSEGS < 32) {
            struct seg *s = &SEGS[NSEGS++];
            memcpy(s->name, K+off+8, 16); s->name[16] = 0;
            s->vma = u64(K+off+24); s->vms = u64(K+off+32);
            s->fo  = u64(K+off+40); s->fs  = u64(K+off+48);
        }
        off += sz;
    }
}

static int64_t vm_to_fo(uint64_t vma) {
    for (unsigned i=0;i<NSEGS;i++) {
        const struct seg *s = &SEGS[i];
        if (s->fs && vma >= s->vma && vma - s->vma < s->vms)
            return (int64_t)(s->fo + (vma - s->vma));
    }
    return -1;
}

/* ---- string + xref helpers ---- */

/* Find a null-terminated C string inside any segment that is likely to hold
 * cstrings (__TEXT, __PRELINK_TEXT, __TEXT.__cstring, etc.). We only accept a
 * match that sits at a string boundary (preceded by \0 or at the segment
 * start). Returns the VMA of the first byte of the string, or 0 if absent. */
static uint64_t find_cstring(const char *needle) {
    size_t nlen = strlen(needle);
    for (unsigned i=0;i<NSEGS;i++) {
        const struct seg *s = &SEGS[i];
        if (!s->fs) continue;
        if (strcmp(s->name,"__TEXT") && strcmp(s->name,"__PRELINK_TEXT") &&
            strcmp(s->name,"__PRELINK_INFO") && strcmp(s->name,"__TEXT_EXEC") &&
            strcmp(s->name,"__PLK_DATA_CONST") && strcmp(s->name,"__DATA_CONST"))
            continue;
        const uint8_t *base = K + s->fo;
        size_t fs = (size_t)s->fs;
        if (fs < nlen + 1) continue;
        for (size_t off = 0; off + nlen + 1 <= fs; off++) {
            if (base[off+nlen] != 0) continue;
            if (off && base[off-1] != 0) continue;
            if (memcmp(base+off, needle, nlen) == 0) {
                return s->vma + off;
            }
        }
    }
    return 0;
}

/* Walk all __PLK_TEXT_EXEC (and __TEXT_EXEC) instructions. For each ADRP, look
 * ahead up to 6 instructions for an ADD immediate using the same Rd whose
 * (page + imm12) equals string_vma. Record the ADRP VA. */

struct xref { uint64_t adrp_va, add_va; };
#define MAX_XREF 32

static unsigned find_xrefs(uint64_t string_vma, struct xref *out, unsigned cap) {
    unsigned n = 0;
    uint64_t target_page = string_vma & ~(uint64_t)0xfff;
    uint64_t target_lo   = string_vma & 0xfff;
    for (unsigned i=0;i<NSEGS;i++) {
        const struct seg *s = &SEGS[i];
        if (strcmp(s->name,"__PLK_TEXT_EXEC") && strcmp(s->name,"__TEXT_EXEC"))
            continue;
        for (uint64_t off = 0; off + 4 <= s->fs; off += 4) {
            uint32_t w = u32(K + s->fo + off);
            if ((w & 0x9f000000U) != 0x90000000U) continue;
            uint64_t va = s->vma + off;
            uint64_t raw = ((uint64_t)(w>>5 & 0x7ffff) << 2) | ((w>>29) & 3);
            int64_t imm = (int64_t)(raw ^ (1ULL<<20)) - (int64_t)(1ULL<<20);
            uint64_t page = (va & ~(uint64_t)0xfff) + ((uint64_t)imm << 12);
            if (page != target_page) continue;
            unsigned rd = w & 0x1f;
            for (unsigned j=1; j<=6 && off + (j+1)*4 <= s->fs; j++) {
                uint32_t nw = u32(K + s->fo + off + j*4);
                if ((nw & 0xffc00000U) == 0x91000000U) {
                    if (((nw>>5) & 0x1f) != rd) continue;
                    if (((nw>>10) & 0xfff) == target_lo) {
                        if (n < cap) {
                            out[n].adrp_va = va;
                            out[n].add_va  = va + j*4;
                            n++;
                        }
                        break;
                    }
                }
            }
        }
    }
    return n;
}

/* Walk back to function start from a given VA in __PLK_TEXT_EXEC. */
static uint64_t func_start(uint64_t va) {
    const struct seg *s = NULL;
    for (unsigned i=0;i<NSEGS;i++) {
        const struct seg *t = &SEGS[i];
        if (!strcmp(t->name,"__PLK_TEXT_EXEC") && va >= t->vma && va - t->vma < t->vms) {
            s = t; break;
        }
    }
    if (!s) return 0;
    uint64_t fo = s->fo + (va - s->vma);
    for (uint64_t k = 0; k < 0x4000; k += 4) {
        if (fo < k + s->fo) break;
        uint32_t w = u32(K + fo - k);
        uint32_t prev = (fo >= k + 4 + s->fo) ? u32(K + fo - k - 4) : 0;
        /* function boundary: previous insn is RET (or RET; <pad>). Current insn
         * is a plausible prologue — SUB SP,SP,#imm or PACIBSP. */
        bool prologue = (w == 0xd503237fU /* PACIBSP */) ||
                        ((w & 0xff8003ffU) == 0xd10003ffU /* SUB SP,SP,#imm */);
        if (k > 0 && prologue && (prev == 0xd65f03c0U || prev == 0x14000000U)) {
            return s->vma + (fo - k - s->fo);
        }
        if (prologue && k == 0) {
            /* already at prologue — walk further back to confirm boundary */
            continue;
        }
    }
    /* Fallback: nearest PACIBSP anywhere before va. */
    for (uint64_t k = 0; k < 0x4000; k += 4) {
        if (fo < k + s->fo) break;
        uint32_t w = u32(K + fo - k);
        if (w == 0xd503237fU || (w & 0xff8003ffU) == 0xd10003ffU) {
            return s->vma + (fo - k - s->fo);
        }
    }
    return 0;
}

/* Walk forward to the function's end (first RET followed by non-text or by
 * a new function prologue). */
static uint64_t func_end(uint64_t start) {
    int64_t fo = vm_to_fo(start);
    if (fo < 0) return 0;
    const struct seg *s = NULL;
    for (unsigned i=0;i<NSEGS;i++) {
        const struct seg *t = &SEGS[i];
        if (start >= t->vma && start - t->vma < t->vms) { s = t; break; }
    }
    if (!s) return 0;
    for (uint64_t k = 0; k < 0x10000; k += 4) {
        if ((uint64_t)fo + k + 8 > KLEN) break;
        uint32_t w = u32(K + fo + k);
        if (w == 0xd65f03c0U /* RET */) {
            uint32_t nxt = u32(K + fo + k + 4);
            if (nxt == 0xd503237fU || (nxt & 0xff8003ffU) == 0xd10003ffU) {
                return start + k + 4;
            }
            /* also common: ret padded with 0x00000000 or more rets */
            if (nxt == 0 || nxt == 0xd503201fU) continue;
        }
    }
    return 0;
}

/* ---- Patch 1 ---- */

/* Inside the function that references the "IOAccessoryTRM" cstring, find a
 * single `tbnz w<any>, #13, <short-forward-offset>` that reads a feature-word
 * bit. We require: branch distance is forward and <= 0x80 (tvOS: +0x20; N56:
 * +0x20). The register must have been loaded via a halfword/word load within
 * the last 8 instructions (sanity against false positives). */
static int patch_trm_start(void) {
    uint64_t str_vma = find_cstring("IOAccessoryTRM");
    if (!str_vma) { fprintf(stderr,"patch1: IOAccessoryTRM string not found\n"); return 1; }
    fprintf(stderr,"patch1: IOAccessoryTRM @ %#llx\n",(unsigned long long)str_vma);

    struct xref refs[MAX_XREF];
    unsigned nrefs = find_xrefs(str_vma, refs, MAX_XREF);
    if (!nrefs) { fprintf(stderr,"patch1: no xrefs to IOAccessoryTRM\n"); return 1; }

    /* Candidate functions: those that reference IOAccessoryTRM (constructor,
     * logging methods) AND their neighbours in __PLK_TEXT_EXEC — the TRM
     * class's start() typically sits right after its constructor without
     * directly naming the class string. */
    uint64_t fs_candidates[MAX_XREF * 4]; unsigned nfs = 0;
    for (unsigned i=0;i<nrefs;i++) {
        uint64_t fs_va = func_start(refs[i].adrp_va);
        if (!fs_va) continue;
        bool seen = false;
        for (unsigned j=0;j<nfs;j++) if (fs_candidates[j]==fs_va) { seen = true; break; }
        if (!seen && nfs < sizeof(fs_candidates)/sizeof(fs_candidates[0]))
            fs_candidates[nfs++] = fs_va;
        /* also enqueue the next two functions after this one (siblings) */
        uint64_t cur = fs_va;
        for (int k=0; k<3; k++) {
            uint64_t end = func_end(cur);
            if (!end) break;
            cur = end;
            seen = false;
            for (unsigned j=0;j<nfs;j++) if (fs_candidates[j]==cur) { seen = true; break; }
            if (!seen && nfs < sizeof(fs_candidates)/sizeof(fs_candidates[0]))
                fs_candidates[nfs++] = cur;
        }
    }
    fprintf(stderr,"patch1: %u xrefs; %u candidate functions (incl. siblings)\n", nrefs, nfs);

    uint64_t patch_va = 0;
    for (unsigned i=0;i<nfs;i++) {
        uint64_t fstart = fs_candidates[i];
        uint64_t fend   = func_end(fstart);
        if (!fend) fend = fstart + 0x4000;
        int64_t  fo    = vm_to_fo(fstart);
        if (fo < 0) continue;
        size_t   fsz   = (size_t)(fend - fstart);
        fprintf(stderr,"patch1: candidate function #%u [%#llx..%#llx) size=%zu\n",
                i,(unsigned long long)fstart,(unsigned long long)fend, fsz);
        unsigned hits  = 0;
        uint64_t hit_va = 0;
        for (uint64_t off = 0; off + 4 <= fsz; off += 4) {
            uint32_t w = u32(K + fo + off);
            if ((w & 0xfff80000U) != 0x37680000U) continue; /* TBNZ w<r>, #13 */
            int imm14 = (w >> 5) & 0x3fff;
            if (imm14 & 0x2000) imm14 -= 0x4000;
            int32_t delta = imm14 * 4;
            if (delta <= 0 || delta > 0x80) continue;
            /* Sanity: the tested register was recently defined by a load
             * (feature-word read) OR by a call (BLR/BL leaving result in w0).
             * Scan ≤ 8 instructions back; stop on any write to Rt. */
            unsigned rt = w & 0x1f;
            bool fed = false;
            for (unsigned k=1; k<=8 && off >= (uint64_t)k*4; k++) {
                uint32_t p = u32(K + fo + off - k*4);
                /* LDR/LDRH/LDRB W<rt>, [...] */
                if ((p & 0xffc00000U) == 0xb9400000U && (p & 0x1f) == rt) { fed = true; break; }
                if ((p & 0xffc00000U) == 0x79400000U && (p & 0x1f) == rt) { fed = true; break; }
                if ((p & 0xffc00000U) == 0x39400000U && (p & 0x1f) == rt) { fed = true; break; }
                /* BLR X<n> : 1101011000111111000000 Rn 00000 → 0xd63f0000 | (Rn<<5) */
                if ((p & 0xfffffc1fU) == 0xd63f0000U && rt == 0) { fed = true; break; }
                /* BL <imm26> : 100101 imm26 → (p >> 26) == 0b100101 == 0x25 */
                if (((p >> 26) & 0x3f) == 0x25U && rt == 0) { fed = true; break; }
            }
            if (!fed) continue;
            hits++;
            hit_va = fstart + off;
            fprintf(stderr,"patch1:   TBNZ w%u, #13, +%#x @ %#llx\n",
                    rt, (unsigned)delta, (unsigned long long)(fstart+off));
        }
        if (hits == 1) {
            patch_va = hit_va;
            fprintf(stderr,"patch1: function %#llx has unique TBNZ #13 at %#llx\n",
                    (unsigned long long)fstart,(unsigned long long)hit_va);
            break;
        } else if (hits > 1) {
            fprintf(stderr,"patch1: function %#llx has %u TBNZ #13 sites — ambiguous\n",
                    (unsigned long long)fstart, hits);
        }
    }
    if (!patch_va) { fprintf(stderr,"patch1: no unique TBNZ #13 found\n"); return 1; }

    int64_t fo = vm_to_fo(patch_va);
    if (fo < 0) return 1;
    uint32_t before = u32(K + fo);
    uint32_t after  = 0xd503201fU; /* NOP */
    memcpy(K + fo, &after, 4);
    fprintf(stderr,"patch1: %#llx: %08x → %08x\n",
            (unsigned long long)patch_va, before, after);
    return 0;
}

/* ---- Patch 2 ---- */

/* Find the function that references both `trm_enabled` and `trm-disable-port`.
 * Within it, locate the "cbz w<any>, <addr>" whose target <addr> contains
 * `movz w<X>, #0` where the same w<X> is also the subject of some sibling
 * `movz w<X>, #1` in the same function (the "disabled" branch). Flip the
 * target's `movz w<X>, #0` → `movz w<X>, #1`. */
static int patch_port_feature(void) {
    uint64_t s_enabled = find_cstring("trm_enabled");
    uint64_t s_port    = find_cstring("trm-disable-port");
    if (!s_enabled || !s_port) {
        fprintf(stderr,"patch2: TRM strings missing (trm_enabled=%#llx, trm-disable-port=%#llx)\n",
                (unsigned long long)s_enabled,(unsigned long long)s_port);
        return 1;
    }
    fprintf(stderr,"patch2: trm_enabled @ %#llx, trm-disable-port @ %#llx\n",
            (unsigned long long)s_enabled,(unsigned long long)s_port);

    struct xref r_en[MAX_XREF], r_po[MAX_XREF];
    unsigned nen = find_xrefs(s_enabled, r_en, MAX_XREF);
    unsigned npo = find_xrefs(s_port,    r_po, MAX_XREF);
    if (!nen || !npo) {
        fprintf(stderr,"patch2: no xrefs (enabled=%u port=%u)\n", nen, npo);
        return 1;
    }

    /* Find any pair (en, po) whose func_start() agrees. */
    uint64_t fstart = 0;
    for (unsigned i=0;i<nen && !fstart;i++) {
        uint64_t fen = func_start(r_en[i].adrp_va);
        if (!fen) continue;
        for (unsigned j=0;j<npo;j++) {
            uint64_t fpo = func_start(r_po[j].adrp_va);
            if (fpo == fen) { fstart = fen; break; }
        }
    }
    if (!fstart) {
        fprintf(stderr,"patch2: no single function references both strings\n");
        return 1;
    }
    uint64_t fend = func_end(fstart);
    if (!fend) fend = fstart + 0x1000;
    fprintf(stderr,"patch2: _isPortFeatureDisabled ≈ [%#llx..%#llx)\n",
            (unsigned long long)fstart,(unsigned long long)fend);

    int64_t fo = vm_to_fo(fstart);
    if (fo < 0) return 1;
    size_t fsz = (size_t)(fend - fstart);

    /* Collect every CBZ target in-function, and separately every "movz w<X>,
     * #1" register. Then find CBZ whose target lies inside the function and
     * contains "movz w<X>, #0" where w<X> is also hit by some "movz w<X>, #1"
     * elsewhere in the function. */
    bool wreg_seen_as_1[32] = {0};
    for (uint64_t off = 0; off + 4 <= fsz; off += 4) {
        uint32_t w = u32(K + fo + off);
        /* 32-bit MOVZ: sf=0, 10 10010 1 hw:2 imm16:16 Rd:5 */
        if ((w & 0xff800000U) == 0x52800000U) {
            unsigned hw = (w >> 21) & 3;
            unsigned imm16 = (w >> 5) & 0xffff;
            unsigned rd = w & 0x1f;
            if (hw == 0 && imm16 == 1) wreg_seen_as_1[rd] = true;
        }
    }
    unsigned ones = 0;
    for (unsigned r=0;r<32;r++) if (wreg_seen_as_1[r]) ones++;
    fprintf(stderr,"patch2: %u distinct W regs receive movz #1 in function\n", ones);

    uint64_t patch_va = 0;
    unsigned hits = 0;
    for (uint64_t off = 0; off + 4 <= fsz; off += 4) {
        uint32_t w = u32(K + fo + off);
        /* CBZ W<n>, <label> : 32-bit CBZ is 0b0011 0100 ... → (w & 0xff000000) == 0x34000000 */
        if ((w & 0xff000000U) != 0x34000000U) continue;
        int imm = (w >> 5) & 0x7ffff;
        if (imm & 0x40000) imm -= 0x80000;
        int64_t  delta = (int64_t)imm * 4;
        uint64_t tgt_va = fstart + off + (uint64_t)delta;
        if (tgt_va < fstart || tgt_va >= fend) continue;
        int64_t tfo = vm_to_fo(tgt_va);
        if (tfo < 0) continue;
        uint32_t t = u32(K + tfo);
        if ((t & 0xff800000U) != 0x52800000U) continue;
        unsigned hw = (t >> 21) & 3;
        unsigned imm16 = (t >> 5) & 0xffff;
        unsigned rd = t & 0x1f;
        if (hw || imm16 != 0) continue;
        if (!wreg_seen_as_1[rd]) continue;
        hits++;
        patch_va = tgt_va;
        fprintf(stderr,"patch2: candidate CBZ @ %#llx → movz w%u, #0 @ %#llx\n",
                (unsigned long long)(fstart+off), rd,
                (unsigned long long)tgt_va);
    }
    if (hits != 1) {
        fprintf(stderr,"patch2: %u candidate(s) — need exactly 1\n", hits);
        return 1;
    }

    int64_t pfo = vm_to_fo(patch_va);
    uint32_t before = u32(K + pfo);
    uint32_t after  = (before & ~(0xffffU << 5)) | (1U << 5); /* imm16 := 1 */
    memcpy(K + pfo, &after, 4);
    fprintf(stderr,"patch2: %#llx: %08x → %08x\n",
            (unsigned long long)patch_va, before, after);
    return 0;
}

/* ---- main ---- */

int main(int argc, char **argv) {
    if (argc != 3) {
        fprintf(stderr,"usage: %s <input_kernel.raw> <output_kernel.raw>\n", argv[0]);
        return 2;
    }
    FILE *f = fopen(argv[1],"rb");
    if (!f) { perror(argv[1]); return 1; }
    fseek(f, 0, SEEK_END);
    long n = ftell(f);
    fseek(f, 0, SEEK_SET);
    if (n <= 0) { fprintf(stderr,"empty input\n"); return 1; }
    K = malloc((size_t)n);
    if (!K) { fprintf(stderr,"oom\n"); return 1; }
    if (fread(K, 1, (size_t)n, f) != (size_t)n) { fprintf(stderr,"read failed\n"); return 1; }
    fclose(f);
    KLEN = (size_t)n;
    parse_segs();

    int rc = 0;
    rc |= patch_trm_start();
    rc |= patch_port_feature();
    if (rc) { fprintf(stderr,"one or more patches failed; not writing output\n"); return 1; }

    f = fopen(argv[2],"wb");
    if (!f) { perror(argv[2]); return 1; }
    if (fwrite(K, 1, KLEN, f) != KLEN) { fprintf(stderr,"write failed\n"); return 1; }
    fclose(f);
    fprintf(stderr,"wrote %s (%zu bytes)\n", argv[2], KLEN);
    return 0;
}
