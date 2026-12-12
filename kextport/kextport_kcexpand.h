/* kextport_kcexpand.h
 *
 * Grow the receiver kernelcache's kext-storage segments in-place so that
 * subsequent kextport planning has room. Approach (modelled on the n56 KC
 * expander, adapted to tvOS 16.1 / A8):
 *
 *   __PLK_TEXT_EXEC   vm -= E,  vs += E,  fo += P,  fs += E
 *   __PRELINK_TEXT    vm -= N,  vs += P,  fo unchanged,  fs += P
 *   __PRELINK_DATA    vm unchanged,  vs += D,  fo += N,  fs += D
 *   __PRELINK_INFO    vm += D,  vs += I,  fo += N+D,  fs += I
 * where N = E + P.
 *
 * In the file we splice:
 *   [0, te_fo) | N zero bytes | [te_fo, pi_fo) | D zero bytes |
 *   [pi_fo, EOF) | I zero bytes
 *
 * Original kext __TEXT_EXEC bytes keep their virtual addresses (segment vm
 * drops by E but the bytes land at offset E from the new segment start, so
 * byte VAs are unchanged). Original __PRELINK_TEXT contents move down by N
 * in VA; everything referencing them is patched:
 *   - KC main header segment/section commands & non-segment fileoffs
 *   - Kext Mach-O header segment/section fields (VA for __TEXT in PT; fileoff
 *     under both "relative-to-header" and "absolute-KC-fileoff" conventions)
 *   - ADRP immediates in every kext __TEXT_EXEC whose target page lies in
 *     old __PRELINK_TEXT (page offset -N/4K)
 *   - KASLR slide-slot values that point into old __PRELINK_TEXT (-N)
 *   - _PrelinkLinkKASLROffsets table entries (+N: base dropped by N, slots
 *     outside PT keep their VAs so offsets grow; slots inside PT are rejected
 *     by precondition)
 *   - kmod_info.address (+0x9c) which holds the kext header VA (-N)
 *   - __PRELINK_INFO plist <integer> values in old PT (-N), length-preserving
 *   - Last chain stub's __TEXT filesize extended to new segment end
 */
#ifndef KEXTPORT_KCEXPAND_H
#define KEXTPORT_KCEXPAND_H

#include <CommonCrypto/CommonHMAC.h>

static int kc_expand(struct kernel *k, uint64_t E, uint64_t P, uint64_t D, uint64_t I);

/* ---------- internal helpers ---------- */

static _Noreturn void kcx_fail(const char *msg) { fprintf(stderr, "kc_expand: %s\n", msg); exit(1); }

/* corecrypto authenticates its executable section at startup. Relocating its
 * ADRPs changes those bytes, so treat its digest as build metadata: validate
 * the input first, then regenerate only after the supported relocation. */
struct kcx_fips {
    uint64_t header, mac, text, text_size;
    uint8_t original_digest[32];
};

static uint64_t kcx_fips_backing(struct kernel *k, uint64_t vm, uint64_t size) {
    for (int i = 0; i < k->nseg; i++) {
        struct seg_info *s = &k->segs[i];
        if (vm < s->vmaddr || vm - s->vmaddr > s->filesize) continue;
        uint64_t delta = vm - s->vmaddr;
        if (size > s->filesize - delta) continue;
        if (s->fileoff > k->len || delta > k->len - s->fileoff ||
            size > k->len - s->fileoff - delta) break;
        return s->fileoff + delta;
    }
    kcx_fail("unbacked corecrypto integrity section");
    return 0;
}

static struct kcx_fips kcx_fips_sections(struct kernel *k, uint64_t header) {
    struct kext_info ki = {0};
    struct kcx_fips f = {.header = header};
    unsigned macs = 0, texts = 0;
    parse_kext_segs(k, header, &ki);
    for (int i = 0; i < ki.nseg; i++) {
        struct seg_info *s = &ki.segs[i];
        for (uint32_t j = 0; j < s->nsects; j++) {
            bool mac = !strcmp(s->name,"__TEXT") && !strcmp(s->sects[j].name,"__fips_hmacs");
            bool text = !strcmp(s->name,"__TEXT_EXEC") && !strcmp(s->sects[j].name,"__text");
            if (!mac && !text) continue;
            uint64_t va = s->sects[j].addr, size = s->sects[j].size;
            if (va < s->vmaddr || va - s->vmaddr > s->filesize ||
                size > s->filesize - (va - s->vmaddr))
                kcx_fail("corecrypto integrity section outside its segment");
            (void)kcx_fips_backing(k,va,size);
            if (mac) {
                if (size != sizeof(f.original_digest)) kcx_fail("unsupported corecrypto digest size");
                f.mac = va; macs++;
            } else {
                if (!size) kcx_fail("empty corecrypto executable section");
                f.text = va; f.text_size = size; texts++;
            }
        }
    }
    if (macs != 1 || texts != 1) kcx_fail("missing or duplicate corecrypto integrity sections");
    return f;
}

static void kcx_fips_digest(struct kernel *k, const struct kcx_fips *f, uint8_t digest[32]) {
    uint64_t fo = kcx_fips_backing(k,f->text,f->text_size);
    CCHmac(kCCHmacAlgSHA256,"",0,k->data+fo,(size_t)f->text_size,digest);
}

static struct kcx_fips kcx_fips_validate(struct kernel *k) {
    uint64_t pi_off, pi_size, header, size, source, kmod;
    char *plist = find_prelink_info(k,&pi_off,&pi_size);
    if (!plist || !find_kext_in_plist(plist,"com.apple.kec.corecrypto",&header,&size,&source,&kmod))
        kcx_fail("missing corecrypto metadata");
    struct kcx_fips f = kcx_fips_sections(k,header);
    uint64_t fo = kcx_fips_backing(k,f.mac,sizeof(f.original_digest));
    memcpy(f.original_digest,k->data+fo,sizeof(f.original_digest));
    uint8_t digest[32];
    kcx_fips_digest(k,&f,digest);
    if (memcmp(digest,f.original_digest,sizeof(digest)))
        kcx_fail("input corecrypto integrity mismatch; refusing expansion");
    return f;
}

static void kcx_fips_refresh(struct kernel *k, const struct kcx_fips *old, uint64_t shift) {
    if (old->header < shift || old->mac < shift) kcx_fail("corecrypto address underflow");
    struct kcx_fips f = kcx_fips_sections(k,old->header-shift);
    if (f.mac != old->mac-shift || f.text != old->text || f.text_size != old->text_size)
        kcx_fail("unexpected corecrypto section mapping after expansion");
    uint64_t fo = kcx_fips_backing(k,f.mac,sizeof(f.original_digest));
    if (memcmp(k->data+fo,old->original_digest,sizeof(old->original_digest)))
        kcx_fail("corecrypto digest storage changed before refresh");
    uint8_t digest[32];
    kcx_fips_digest(k,&f,digest);
    memcpy(k->data+fo,digest,sizeof(digest));
    printf("kc_expand: corecrypto input integrity verified; refreshed relocated-code HMAC (%llu bytes)\n",
           (unsigned long long)f.text_size);
}

/* Shift a file offset forward past inserted regions. te_fo_old is where N
 * zeros were spliced in; pi_fo_old is where D zeros were spliced in
 * (expressed in OLD file coordinates — before the N splice). */
static uint64_t kcx_newfo(uint64_t fo, uint64_t te_fo_old, uint64_t pi_fo_old, uint64_t N, uint64_t D) {
    if (fo >= pi_fo_old) return fo + N + D;
    if (fo >= te_fo_old) return fo + N;
    return fo;
}

/* Find the output file offset for a VA in the NEW layout, using only the
 * pre-recorded segment table (so callers do not need to re-parse mid-flight). */
struct kcx_ctx {
    uint64_t E, P, D, I, N;
    uint64_t pt_vm_old, pt_vs_old, pt_fo_old, pt_fs_old;
    uint64_t te_vm_old, te_fo_old;
    uint64_t pd_vm_old, pd_fo_old;
    uint64_t pi_vm_old, pi_fo_old;
    uint64_t lo, hi;                /* old PT VA range */
    /* Old seg table, captured before overwrite. Used to map (old VA) -> (old file off). */
    int nseg;
    struct seg_info segs[MAX_SEGS];
};

static int64_t kcx_old_vm_to_fo(const struct kcx_ctx *c, uint64_t vm) {
    for (int i = 0; i < c->nseg; i++) {
        const struct seg_info *s = &c->segs[i];
        if (vm >= s->vmaddr && vm < s->vmaddr + s->filesize)
            return (int64_t)(vm - s->vmaddr + s->fileoff);
    }
    return -1;
}

/* For a seg field (vm,fo) originally in the old kernel, compute the new (fo).
 * Returns UINT64_MAX if the VA has no mapping. */
static uint64_t kcx_new_abs_fo(const struct kcx_ctx *c, uint64_t vm) {
    int64_t f = kcx_old_vm_to_fo(c, vm);
    if (f < 0) return UINT64_MAX;
    /* Map old fo to new fo. __PRELINK_TEXT's bytes stay at the same file
     * offset (segment grows into inserted zeros); other segments shift by the
     * splice amount past them. */
    if (vm >= c->lo && vm < c->hi) return (uint64_t)f;   /* PT: unchanged */
    return kcx_newfo((uint64_t)f, c->te_fo_old, c->pi_fo_old, c->N, c->D);
}

/* Patch one kext mach_header_64 that now lives at head_vm_new (= head_vm_old - N).
 * The caller guarantees head_vm_new is within the new PT and the header data
 * has been copied into the new buffer. */
static void kcx_patch_kext_header(struct kernel *k, const struct kcx_ctx *c, uint64_t head_vm_new) {
    /* Resolve the header's new file offset by hand, since k->segs is stale. */
    uint64_t head_fo;
    if (head_vm_new >= c->lo - c->N && head_vm_new < c->hi - c->N + c->P) {
        head_fo = c->pt_fo_old + (head_vm_new - (c->lo - c->N));
    } else {
        kcx_fail("kext header outside new __PRELINK_TEXT");
        return;
    }
    if (head_fo + 32 > k->len) kcx_fail("kext header truncated");
    struct mach_header_64 *mh = (void *)(k->data + head_fo);
    if (!mh->magic) return;
    if (mh->magic != MH_MAGIC_64) kcx_fail("bad kext header magic");
    uint64_t head_vm_old = head_vm_new + c->N;

    uint64_t off = head_fo + 32;
    for (uint32_t i = 0; i < mh->ncmds; i++) {
        struct load_command *lc = (void *)(k->data + off);
        if (lc->cmd == LC_SEGMENT_64) {
            struct segment_command_64 *sc = (void *)lc;
            uint64_t svm = sc->vmaddr, svs = sc->vmsize, sfo = sc->fileoff, sfs = sc->filesize;
            /* Shift segment VA for anything in old PT. */
            uint64_t nvm = svm, nvs = svs;
            if (svm >= c->lo && svm < c->hi) nvm = svm - c->N;
            else if (svm >= c->pi_vm_old) nvm = svm + c->D;
            /* Rewrite fileoff. Native kexts use relative-to-this-header
             * (value == va - head); transplanted kexts write absolute KC
             * file offsets; stub __LINKEDIT uses sentinel values that resolve
             * to no segment (leave untouched). */
            uint64_t nfo = sfo;
            if (sfs) {
                if (sfo == ((svm - head_vm_old) & 0xffffffffffffffffULL)) {
                    nfo = (nvm - (head_vm_old - c->N)) & 0xffffffffffffffffULL;
                } else {
                    int64_t oldabs = kcx_old_vm_to_fo(c, svm);
                    if (oldabs >= 0 && (uint64_t)oldabs == sfo) {
                        uint64_t na = kcx_new_abs_fo(c, svm);
                        if (na != UINT64_MAX) nfo = na;
                    }
                    /* else: leave as-is (e.g. stub __LINKEDIT with sentinel fileoff). */
                }
            }
            sc->vmaddr = nvm; sc->vmsize = nvs;
            sc->fileoff = nfo; sc->filesize = sfs;
            /* Sections */
            struct section_64 *sec = (void *)(sc + 1);
            for (uint32_t j = 0; j < sc->nsects; j++) {
                uint64_t aa = sec[j].addr; uint64_t asize = sec[j].size; uint32_t aoff = sec[j].offset;
                uint64_t na = aa;
                if (aa >= c->lo && aa < c->hi) na = aa - c->N;
                else if (aa >= c->pi_vm_old) na = aa + c->D;
                sec[j].addr = na;
                if (asize && aoff) {
                    if (aoff == (uint32_t)((aa - head_vm_old) & 0xffffffff)) {
                        sec[j].offset = (uint32_t)((na - (head_vm_old - c->N)) & 0xffffffff);
                    } else {
                        int64_t oldabs = kcx_old_vm_to_fo(c, aa);
                        if (oldabs >= 0 && (uint32_t)oldabs == aoff) {
                            uint64_t na_fo = kcx_new_abs_fo(c, aa);
                            if (na_fo != UINT64_MAX && (na_fo >> 32) == 0)
                                sec[j].offset = (uint32_t)na_fo;
                        }
                    }
                }
            }
        }
        off += lc->cmdsize;
    }
}

/* Walk the new PT header chain and patch each kext header. Walker mirrors
 * walk_headers but operates on the post-splice buffer. */
static void kcx_walk_and_patch_headers(struct kernel *k, const struct kcx_ctx *c) {
    uint64_t base_vm = c->lo - c->N;
    uint64_t end_vm = c->lo - c->N + c->pt_vs_old + c->P;
    uint64_t cur = base_vm;
    /* Last valid header position, for stub tail extension. */
    uint64_t last_head_vm = 0;
    uint64_t last_head_fo = 0;
    uint64_t last_head_ncmds = 0;

    while (cur < end_vm) {
        uint64_t fo = c->pt_fo_old + (cur - base_vm);
        if (fo + 32 > k->len) kcx_fail("header walk OOB");
        struct mach_header_64 *mh = (void *)(k->data + fo);
        if (!mh->magic) break;
        if (mh->magic != MH_MAGIC_64) kcx_fail("bad header during walk");
        /* The header's segments/sections still have OLD values at this point
         * because kcx_patch_kext_header hasn't been called yet for this VA.
         * Read the step (= round up TEXT filesize to 64) from the OLD data
         * before we mutate it. */
        uint64_t off = fo + 32, text = 0;
        for (uint32_t i = 0; i < mh->ncmds; i++) {
            struct load_command *lc = (void *)(k->data + off);
            if (lc->cmd == LC_SEGMENT_64) {
                struct segment_command_64 *sc = (void *)lc;
                if (i == 0 && !strncmp(sc->segname, "__LINKEDIT", 16) && sc->vmaddr == 0) { text = 0; break; }
                if (!strncmp(sc->segname, "__TEXT", 16)) text = sc->filesize;
            }
            off += lc->cmdsize;
        }
        kcx_patch_kext_header(k, c, cur);
        last_head_vm = cur;
        last_head_fo = fo;
        last_head_ncmds = mh->ncmds;
        uint64_t step = text ? text : mh->sizeofcmds;
        if (!step) break;
        step = (step + 63) & ~63ULL;
        if (step > end_vm - cur) kcx_fail("header step OOB");
        cur += step;
    }

    /* Deliberately do NOT extend the last stub's __TEXT filesize into the new
     * tail. walk_headers steps past the stub by its original filesize, hits
     * the first all-zero slot in the expanded tail, and returns there. The
     * subsequent kextport pass then treats everything from chain_end to
     * __PRELINK_TEXT.vmsize as free header space. */
    (void)last_head_vm; (void)last_head_fo; (void)last_head_ncmds; (void)end_vm;
}

/* Rewrite ADRP immediates in a kext __TEXT_EXEC range whose target page lies
 * in old __PRELINK_TEXT. Operates on the post-splice buffer; the kext text
 * bytes have moved in file (shifted by N) but their VAs are unchanged. */
static void kcx_patch_adrp_block(struct kernel *k, const struct kcx_ctx *c,
                                 uint64_t text_vm, uint64_t text_fo_new, uint64_t text_size) {
    uint64_t lo = c->lo, hi = c->hi;
    uint64_t dN = c->N;
    if (text_fo_new + text_size > k->len) kcx_fail("ADRP patch OOB");
    uint32_t *words = (uint32_t *)(k->data + text_fo_new);
    uint64_t nwords = text_size / 4;
    for (uint64_t i = 0; i < nwords; i++) {
        uint32_t w = words[i];
        if ((w & 0x9f000000) != 0x90000000) continue;
        int64_t imm = (int64_t)((((w >> 5) & 0x7ffff) << 2) | ((w >> 29) & 3));
        if (imm & (1 << 20)) imm -= (1 << 21);
        uint64_t pc = text_vm + i * 4;
        uint64_t page = (pc & ~0xfffULL) + ((uint64_t)imm << 12);
        if (page < lo || page >= hi) continue;
        int64_t new_imm = imm - (int64_t)(dN >> 12);
        /* Re-encode (21-bit signed field), rejecting overflow. */
        if (new_imm < -(int64_t)(1 << 20) || new_imm >= (int64_t)(1 << 20)) kcx_fail("ADRP new imm out of range");
        uint32_t uimm = (uint32_t)((uint64_t)new_imm & ((1ULL << 21) - 1));
        uint32_t nw = (w & 0x9f00001f) | ((uimm & 3) << 29) | (((uimm >> 2) & 0x7ffff) << 5);
        words[i] = nw;
    }
}

/* Re-encode the _PrelinkLinkKASLROffsets base64 blob with each offset += N.
 * Length-preserving (count of offsets unchanged; base64 size unchanged). */
static int kcx_rewrite_kaslr_table(struct kernel *k, const struct kcx_ctx *c) {
    uint64_t pi_off, pi_max;
    char *plist = find_prelink_info(k, &pi_off, &pi_max);
    if (!plist) kcx_fail("no PRELINK_INFO");
    const char *key = strstr(plist, "_PrelinkLinkKASLROffsets");
    if (!key) kcx_fail("no KASLR offsets key");
    const char *data_tag = strstr(key, "<data");
    if (!data_tag) kcx_fail("no <data");
    const char *data_start = strchr(data_tag, '>');
    if (!data_start) kcx_fail("malformed <data>");
    data_start++;
    const char *data_end = strstr(data_start, "</data>");
    if (!data_end) kcx_fail("no </data>");
    size_t b64_len = data_end - data_start;
    size_t decoded_len = 0;
    uint8_t *decoded = b64_decode(data_start, b64_len, &decoded_len);
    if (decoded_len < 4) kcx_fail("KASLR blob too small");
    uint32_t count;
    memcpy(&count, decoded, 4);
    if (count > (decoded_len - 4) / 4) kcx_fail("KASLR count mismatch");
    uint32_t *offs = (uint32_t *)(decoded + 4);
    uint32_t addN = (uint32_t)c->N;
    for (uint32_t i = 0; i < count; i++) {
        if (offs[i] > 0xffffffffu - addN) kcx_fail("KASLR offset overflow");
        offs[i] += addN;
    }
    size_t out_b64_len = 0;
    char *b64 = b64_encode(decoded, decoded_len, &out_b64_len);
    free(decoded);
    if (out_b64_len != b64_len) { free(b64); kcx_fail("KASLR re-encode size mismatch"); }
    uint64_t data_fo = pi_off + (data_start - plist);
    memcpy(k->data + data_fo, b64, b64_len);
    free(b64);
    return 0;
}

/* Walk every slide slot (from a pre-captured KASLR table) and if a slot holds
 * a value pointing into old PT, subtract N. Also detect slots that fall
 * inside old PT (not supported here) and abort. */
static int kcx_patch_slide_slot_values(struct kernel *k, const struct kcx_ctx *c,
                                       const struct kaslr_table *kt) {
    for (uint32_t i = 0; i < kt->count; i++) {
        uint64_t slot_va = kt->prelink_text_base + kt->offsets[i];
        if (slot_va >= c->lo && slot_va < c->hi) {
            fprintf(stderr, "kc_expand: KASLR slot inside old PRELINK_TEXT at %llx\n", (unsigned long long)slot_va);
            exit(1);
        }
        int64_t f = kcx_old_vm_to_fo(c, slot_va);
        if (f < 0) continue;
        uint64_t new_fo = kcx_newfo((uint64_t)f, c->te_fo_old, c->pi_fo_old, c->N, c->D);
        if (new_fo + 8 > k->len) continue;
        uint64_t v;
        memcpy(&v, k->data + new_fo, 8);
        if (v >= c->lo && v < c->hi) {
            v -= c->N;
            memcpy(k->data + new_fo, &v, 8);
        }
    }
    return 0;
}

/* For every kext's kmod_info struct (which has a kmod_info.address field at
 * +0x9c holding the kext header VA), subtract N. We parse kexts using the
 * post-splice plist (not yet string-patched for integer values). */
static int kcx_patch_kmod_info(struct kernel *k, const struct kcx_ctx *c) {
    uint64_t pi_off, pi_max;
    char *plist = find_prelink_info(k, &pi_off, &pi_max);
    if (!plist) return 0;
    /* Simple scan: for each <key>_PrelinkKmodInfo</key><integer>X</integer>,
     * read X as VA, locate kmod_info in file via vm_to_fileoff on OLD segs,
     * then rewrite the +0x9c field if it lies in PT. */
    const char *p = plist;
    while ((p = strstr(p, "_PrelinkKmodInfo")) != NULL) {
        const char *gt = strchr(p, '>');
        if (!gt) break;
        const char *end = strchr(gt, '<');
        if (!end) break;
        gt = strstr(p, "<integer");
        if (!gt) break;
        gt = strchr(gt, '>');
        if (!gt) break;
        gt++;
        end = strstr(gt, "</integer>");
        if (!end) break;
        char buf[32]; size_t n = end - gt; if (n >= sizeof(buf)) { p = end; continue; }
        memcpy(buf, gt, n); buf[n] = 0;
        uint64_t kmod_va = strtoull(buf, NULL, 0);
        /* kmod_info sits in __PRELINK_DATA (or in a kext __DATA), whose VA has
         * not moved. Address field at +0x9c, 8 bytes. */
        int64_t f = kcx_old_vm_to_fo(c, kmod_va);
        if (f >= 0) {
            uint64_t field_fo_old = (uint64_t)f + 0x9c;
            uint64_t field_fo_new = kcx_newfo(field_fo_old, c->te_fo_old, c->pi_fo_old, c->N, c->D);
            if (field_fo_new + 8 <= k->len) {
                uint64_t v;
                memcpy(&v, k->data + field_fo_new, 8);
                if (v >= c->lo && v < c->hi) {
                    v -= c->N;
                    memcpy(k->data + field_fo_new, &v, 8);
                }
            }
        }
        p = end;
    }
    return 0;
}

/* Walk every kext's __TEXT_EXEC range from the OLD plist and patch ADRPs. */
static int kcx_patch_kext_adrps(struct kernel *k, const struct kcx_ctx *c) {
    uint64_t pi_off, pi_max;
    char *plist = find_prelink_info(k, &pi_off, &pi_max);
    if (!plist) return 0;
    /* For each entry with _PrelinkExecutableLoadAddr, read header VA then
     * parse its Mach-O (at new file offset) to find __TEXT_EXEC. */
    const char *p = plist;
    while ((p = strstr(p, "_PrelinkExecutableLoadAddr")) != NULL) {
        const char *it = strstr(p, "<integer");
        if (!it) break;
        const char *gt = strchr(it, '>');
        if (!gt) break;
        gt++;
        const char *ie = strstr(gt, "</integer>");
        if (!ie) break;
        char buf[32]; size_t n = ie - gt; if (n >= sizeof(buf)) { p = ie; continue; }
        memcpy(buf, gt, n); buf[n] = 0;
        uint64_t head_va_old = strtoull(buf, NULL, 0);
        p = ie;
        if (head_va_old < c->lo || head_va_old >= c->hi) continue;
        /* Header's new VA and fo: header lives in PT (VA -= N). We already
         * patched its load commands. Resolve code by VA through the outer
         * mapping: native embedded fileoffs are header-relative, whereas a
         * previously grafted image may use absolute KC fileoffs. */
        uint64_t head_fo_new = c->pt_fo_old + (head_va_old - c->lo);
        if (head_fo_new + 32 > k->len) continue;
        struct mach_header_64 *mh = (void *)(k->data + head_fo_new);
        if (mh->magic != MH_MAGIC_64) continue;
        uint64_t off = head_fo_new + 32;
        for (uint32_t i = 0; i < mh->ncmds; i++) {
            struct load_command *lc = (void *)(k->data + off);
            if (lc->cmd == LC_SEGMENT_64) {
                struct segment_command_64 *sc = (void *)lc;
                if (!strncmp(sc->segname, "__TEXT_EXEC", 16) && sc->filesize) {
                    int64_t code_fo = vm_to_fileoff(k, sc->vmaddr);
                    if (code_fo < 0) kcx_fail("unmapped retained executable");
                    kcx_patch_adrp_block(k, c, sc->vmaddr, (uint64_t)code_fo, sc->filesize);
                }
            }
            off += lc->cmdsize;
        }
    }
    return 0;
}

/* Replace every <integer>X</integer> in __PRELINK_INFO whose X ∈ [lo,hi)
 * with X-N, length-preserving. Values may be hex ("0x...") or decimal; we
 * preserve the original radix. */
static int kcx_rewrite_plist_integers(struct kernel *k, const struct kcx_ctx *c) {
    uint64_t pi_off, pi_max;
    char *plist = find_prelink_info(k, &pi_off, &pi_max);
    if (!plist) return 0;
    char *p = plist;
    while (*p) {
        char *it = strstr(p, "<integer");
        if (!it) break;
        char *gt = strchr(it, '>');
        if (!gt) break;
        gt++;
        char *ie = strstr(gt, "</integer>");
        if (!ie) break;
        size_t n = ie - gt;
        if (n == 0 || n >= 32) { p = ie; continue; }
        char buf[32]; memcpy(buf, gt, n); buf[n] = 0;
        bool is_hex = (n > 2 && buf[0] == '0' && (buf[1] == 'x' || buf[1] == 'X'));
        uint64_t v = strtoull(buf, NULL, 0);
        if (v >= c->lo && v < c->hi) {
            uint64_t nv = v - c->N;
            char rep[32];
            int w;
            if (is_hex) w = snprintf(rep, sizeof(rep), "0x%llx", (unsigned long long)nv);
            else        w = snprintf(rep, sizeof(rep), "%llu", (unsigned long long)nv);
            if (w < 0 || (size_t)w > n) kcx_fail("plist integer width grew");
            /* Pad with trailing spaces inside the tag to keep same length.
             * XML allows whitespace in integer content but Apple's parser is
             * strict; instead, pad with leading zeros for decimal, or expand
             * hex to match width. For simplicity: prepend zeros to decimals
             * and hex ("0x00...hex") until width matches. */
            if ((size_t)w < n) {
                /* Rebuild with leading zeros. */
                if (is_hex) {
                    size_t hex_digits = n - 2;
                    char tmp[32]; snprintf(tmp, sizeof(tmp), "%0*llx", (int)hex_digits, (unsigned long long)nv);
                    rep[0] = '0'; rep[1] = 'x';
                    memcpy(rep + 2, tmp, hex_digits);
                    rep[n] = 0;
                } else {
                    char tmp[32]; snprintf(tmp, sizeof(tmp), "%0*llu", (int)n, (unsigned long long)nv);
                    memcpy(rep, tmp, n);
                    rep[n] = 0;
                }
            }
            memcpy(gt, rep, n);
        }
        p = ie;
    }
    /* Changes were made in the find_prelink_info-returned buffer which is
     * actually a pointer into k->data (find_prelink_info returns a live
     * pointer into the kernel buffer); no write-back needed. */
    return 0;
}

/* ---------- top-level ---------- */

static int kc_expand(struct kernel *k, uint64_t E, uint64_t P, uint64_t D, uint64_t I) {
    const uint64_t PAGE = 0x4000;
    if ((E | P | D | I) & (PAGE - 1)) kcx_fail("increments not 16 KB-aligned");
    uint64_t N = E + P;
    if (!N && !D && !I) return 0;

    int ipt = seg_by_name(k, "__PRELINK_TEXT");
    int ite = seg_by_name(k, "__PLK_TEXT_EXEC");
    int ipd = seg_by_name(k, "__PRELINK_DATA");
    int ipi = seg_by_name(k, "__PRELINK_INFO");
    if (ipt < 0 || ite < 0 || ipd < 0 || ipi < 0) kcx_fail("missing expected kext segment");
    struct seg_info *pt = &k->segs[ipt], *te = &k->segs[ite], *pd = &k->segs[ipd], *pi = &k->segs[ipi];

    if (pt->fileoff + pt->filesize != te->fileoff) kcx_fail("PT and PLK_TEXT_EXEC not file-adjacent");
    if (pt->vmaddr + pt->vmsize != te->vmaddr) kcx_fail("PT and PLK_TEXT_EXEC not VA-adjacent");
    if (pd->fileoff + pd->filesize != pi->fileoff) kcx_fail("PD and PI not file-adjacent");
    if (pd->vmaddr + pd->vmsize != pi->vmaddr) kcx_fail("PD and PI not VA-adjacent");
    if (pi->fileoff + pi->filesize != k->len) kcx_fail("PI not at EOF");

    uint64_t min_vm = UINT64_MAX;
    for (int i = 0; i < k->nseg; i++) {
        struct seg_info *s = &k->segs[i];
        if (!s->vmsize) continue;
        if (!strcmp(s->name, "__PAGEZERO")) continue;
        if (s->vmaddr < min_vm) min_vm = s->vmaddr;
    }
    if (min_vm != pt->vmaddr) kcx_fail("__PRELINK_TEXT is not the lowest segment");

    /* Build the context. */
    struct kcx_ctx c = {0};
    c.E = E; c.P = P; c.D = D; c.I = I; c.N = N;
    c.pt_vm_old = pt->vmaddr; c.pt_vs_old = pt->vmsize;
    c.pt_fo_old = pt->fileoff; c.pt_fs_old = pt->filesize;
    c.te_vm_old = te->vmaddr; c.te_fo_old = te->fileoff;
    c.pd_vm_old = pd->vmaddr; c.pd_fo_old = pd->fileoff;
    c.pi_vm_old = pi->vmaddr; c.pi_fo_old = pi->fileoff;
    c.lo = pt->vmaddr; c.hi = pt->vmaddr + pt->vmsize;
    c.nseg = k->nseg;
    memcpy(c.segs, k->segs, sizeof(struct seg_info) * (size_t)k->nseg);

    struct kcx_fips fips = kcx_fips_validate(k);
    if (fips.mac < c.lo || fips.mac - c.lo > c.hi - c.lo ||
        sizeof(fips.original_digest) > c.hi - fips.mac)
        kcx_fail("corecrypto digest is outside PRELINK_TEXT");

    /* Snapshot the KASLR table from the original kernel (its plist is still
     * at its pre-splice location, and our segment commands still point there). */
    struct kaslr_table kt = {0};
    if (!parse_kaslr_table(k, &kt)) kcx_fail("cannot parse KASLR table (pre-splice)");

    /* Allocate new buffer and splice. */
    size_t new_len = k->len + N + D + I;
    uint8_t *out = calloc(1, new_len);
    if (!out) kcx_fail("calloc failed");
    memcpy(out, k->data, c.te_fo_old);
    memcpy(out + c.te_fo_old + N, k->data + c.te_fo_old, c.pi_fo_old - c.te_fo_old);
    memcpy(out + c.pi_fo_old + N + D, k->data + c.pi_fo_old, k->len - c.pi_fo_old);
    free(k->data);
    k->data = out;
    k->len = new_len;

    /* Step A: patch KASLR slide-slot VALUES using the pre-splice table we
     * captured above. */
    kcx_patch_slide_slot_values(k, &c, &kt);
    free(kt.offsets);

    /* Step B: rewrite main KC header load commands. */
    struct mach_header_64 *mh = (void *)k->data;
    uint64_t off = 32;
    for (uint32_t i = 0; i < mh->ncmds; i++) {
        struct load_command *lc = (void *)(k->data + off);
        if (lc->cmd == LC_SEGMENT_64) {
            struct segment_command_64 *sc = (void *)lc;
            uint64_t svm = sc->vmaddr, svs = sc->vmsize, sfo = sc->fileoff, sfs = sc->filesize;
            uint64_t nvm = svm, nvs = svs, nfo = sfo, nfs = sfs;

            if (!strncmp(sc->segname, "__PRELINK_TEXT", 16)) {
                nvm = svm - N; nvs = svs + P; nfs = sfs + P; nfo = sfo;
            } else if (!strncmp(sc->segname, "__PLK_TEXT_EXEC", 16)) {
                nvm = svm - E; nvs = svs + E; nfs = sfs + E; nfo = sfo + P;
            } else if (!strncmp(sc->segname, "__PRELINK_DATA", 16)) {
                nvs = svs + D; nfs = sfs + D; nfo = sfo + N;
            } else if (!strncmp(sc->segname, "__PRELINK_INFO", 16)) {
                nvm = svm + D; nvs = svs + I; nfs = sfs + I; nfo = sfo + N + D;
            } else if (!strncmp(sc->segname, "__PLK_LLVM_COV", 16) ||
                       !strncmp(sc->segname, "__PLK_LINKEDIT", 16)) {
                nvm = svm + D;
                if (sfo) nfo = kcx_newfo(sfo, c.te_fo_old, c.pi_fo_old, N, D);
            } else {
                if (sfs || sfo) nfo = kcx_newfo(sfo, c.te_fo_old, c.pi_fo_old, N, D);
            }
            sc->vmaddr = nvm; sc->vmsize = nvs;
            sc->fileoff = nfo; sc->filesize = nfs;

            /* Sections */
            struct section_64 *sec = (void *)(sc + 1);
            for (uint32_t j = 0; j < sc->nsects; j++) {
                uint64_t aa = sec[j].addr;
                uint64_t asize = sec[j].size;
                uint32_t aoff = sec[j].offset;
                bool whole_pt = !strncmp(sc->segname, "__PRELINK_TEXT", 16);
                bool whole_pte = !strncmp(sc->segname, "__PLK_TEXT_EXEC", 16);
                bool whole_pd = !strncmp(sc->segname, "__PRELINK_DATA", 16);
                bool whole_pi = !strncmp(sc->segname, "__PRELINK_INFO", 16);
                bool whole_pllvm = !strncmp(sc->segname, "__PLK_LLVM_COV", 16) ||
                                   !strncmp(sc->segname, "__PLK_LINKEDIT", 16);

                if (whole_pt) {
                    /* Extend section to cover whole new segment (absorbs any old tail gap and the new P growth). */
                    sec[j].addr = nvm;
                    sec[j].size = nvs;
                    if (aoff) sec[j].offset = (uint32_t)nfo;
                } else if (whole_pte) {
                    if (asize && aa != svm) kcx_fail("PLK_TEXT_EXEC section not whole");
                    sec[j].addr = nvm;
                    sec[j].size = nvs;
                    if (aoff) sec[j].offset = (uint32_t)nfo;
                } else if (whole_pd) {
                    if (asize && aa != svm) kcx_fail("PRELINK_DATA section not whole");
                    sec[j].addr = nvm;
                    sec[j].size = nvs;
                    if (aoff) sec[j].offset = (uint32_t)nfo;
                } else if (whole_pi) {
                    if (asize && aa != svm) kcx_fail("PRELINK_INFO section not whole");
                    sec[j].addr = nvm;
                    sec[j].size = nvs;
                    if (aoff) sec[j].offset = (uint32_t)nfo;
                } else if (whole_pllvm) {
                    sec[j].addr = (aa ? aa + D : aa);
                    if (aoff) sec[j].offset = (uint32_t)kcx_newfo(aoff, c.te_fo_old, c.pi_fo_old, N, D);
                } else {
                    /* VA unchanged for sections in kernel segs. Shift offset if needed. */
                    if (aoff && aoff >= c.te_fo_old)
                        sec[j].offset = (uint32_t)kcx_newfo(aoff, c.te_fo_old, c.pi_fo_old, N, D);
                }
            }
        } else if (lc->cmd == LC_SYMTAB) {
            struct symtab_command *st = (void *)lc;
            if (st->symoff && st->symoff >= c.te_fo_old) st->symoff = (uint32_t)kcx_newfo(st->symoff, c.te_fo_old, c.pi_fo_old, N, D);
            if (st->stroff && st->stroff >= c.te_fo_old) st->stroff = (uint32_t)kcx_newfo(st->stroff, c.te_fo_old, c.pi_fo_old, N, D);
        } else {
            /* LC_DYSYMTAB and LC_FUNCTION_STARTS etc. carry file offsets at
             * well-known positions. In this kernelcache they live entirely in
             * __LINKEDIT (fo < te_fo_old) so no adjustment is needed; we
             * verify that invariant by scanning up to six u32 slots. */
            if (lc->cmd == 0x0b /* LC_DYSYMTAB */ ||
                lc->cmd == 0x26 /* LC_FUNCTION_STARTS */ ||
                lc->cmd == 0x29 /* LC_DATA_IN_CODE */) {
                uint32_t *u = (uint32_t *)(k->data + off + 8);
                uint32_t slots = (lc->cmdsize - 8) / 4;
                if (slots > 18) slots = 18;
                for (uint32_t s = 0; s < slots; s += 2) {
                    uint32_t v = u[s];
                    if (v && v >= c.te_fo_old && v < k->len - N - D - I /* was within old file */)
                        u[s] = (uint32_t)kcx_newfo(v, c.te_fo_old, c.pi_fo_old, N, D);
                }
            }
        }
        off += lc->cmdsize;
    }

    /* The main header load commands now describe the new layout. Refresh
     * k->segs so subsequent helpers (find_prelink_info, etc.) read correctly;
     * c.segs retains the OLD mapping that kcx_old_vm_to_fo needs. */
    parse_kernel(k);

    /* Step D: patch each kext header in __PRELINK_TEXT. This must precede
     * ADRP fixups so the kext __TEXT_EXEC fileoff we read from each kext
     * header is already the new value. */
    kcx_walk_and_patch_headers(k, &c);

    /* Step E: patch kmod_info.address (header VA, -N). Uses the plist which
     * is now addressable via refreshed main-header segments. */
    kcx_patch_kmod_info(k, &c);

    /* Step F: ADRP fixups. */
    kcx_patch_kext_adrps(k, &c);

    /* Step G: __PRELINK_INFO plist edits — integer values and the KASLR
     * offsets table. */
    kcx_rewrite_plist_integers(k, &c);
    kcx_rewrite_kaslr_table(k, &c);
    kcx_fips_refresh(k,&fips,N);
    return 0;
}

#endif /* KEXTPORT_KCEXPAND_H */

/* Grow only the final metadata segment. Unlike kc_expand(), this moves no
 * existing bytes or VAs, so live slide slots in PRELINK_TEXT remain valid. */
#define KEXTPORT_PRELINK_TAIL_MIN 0x10000
static size_t kc_reserve_prelink_tail(struct kernel *k,size_t minimum) {
    int index=seg_by_name(k,"__PRELINK_INFO");
    if(index<0)kcx_fail("missing PRELINK_INFO for tail reserve");
    struct seg_info *segment=&k->segs[index];
    uint64_t offset=segment->fileoff,size=segment->filesize;
    if(offset>k->len || size!=k->len-offset || size!=segment->vmsize)
        kcx_fail("metadata tail reserve requires whole final file/VM segment");
    uint8_t *terminator=memchr(k->data+offset,0,(size_t)size);
    if(!terminator)kcx_fail("unterminated metadata for tail reserve");
    size_t used=(size_t)(terminator-(k->data+offset)),free_bytes=(size_t)size-used;
    for(size_t i=used;i<(size_t)size;i++)if(k->data[offset+i])
        kcx_fail("nonzero bytes after metadata terminator");
    if(free_bytes>=minimum)return 0;
    if(minimum>SIZE_MAX-used || used+minimum>SIZE_MAX-0x3fff)
        kcx_fail("metadata tail reserve overflow");
    size_t new_size=(used+minimum+0x3fff)&~(size_t)0x3fff;
    size_t growth=new_size-(size_t)size;
    if(growth>SIZE_MAX-k->len || segment->vmaddr>UINT64_MAX-new_size)
        kcx_fail("metadata tail reserve range overflow");
    for(int i=0;i<k->nseg;i++)if(i!=index && k->segs[i].vmsize) {
        struct seg_info *other=&k->segs[i];
        if(other->vmaddr>UINT64_MAX-other->vmsize ||
           (other->vmaddr<segment->vmaddr+new_size && segment->vmaddr<other->vmaddr+other->vmsize))
            kcx_fail("metadata tail reserve overlaps another VM segment");
    }
    struct segment_command_64 *command=NULL;
    struct mach_header_64 *header=(void *)k->data;
    uint64_t cursor=32;
    for(uint32_t i=0;i<header->ncmds;i++) {
        if(cursor>k->len || k->len-cursor<8)kcx_fail("truncated metadata load command");
        struct load_command *load=(void *)(k->data+cursor);
        if(load->cmdsize<8 || load->cmdsize>k->len-cursor)kcx_fail("invalid metadata load command");
        if(load->cmd==LC_SEGMENT_64 && load->cmdsize>=sizeof(struct segment_command_64)) {
            struct segment_command_64 *candidate=(void *)load;
            if(!strncmp(candidate->segname,"__PRELINK_INFO",16)) {
                if(command)kcx_fail("duplicate metadata segment");
                command=candidate;
            }
        }
        cursor+=load->cmdsize;
    }
    if(!command || command->nsects!=1 ||
       command->cmdsize<sizeof(*command)+sizeof(struct section_64) ||
       command->vmaddr!=segment->vmaddr || command->fileoff!=offset ||
       command->filesize!=size || command->vmsize!=size)
        kcx_fail("unsupported metadata segment command");
    struct section_64 *section=(void *)(command+1);
    if(section->addr!=command->vmaddr || section->size!=size || section->offset!=offset)
        kcx_fail("metadata section does not cover final segment");
    size_t command_offset=(size_t)((uint8_t *)command-k->data);
    size_t old_length=k->len;
    uint8_t *expanded=realloc(k->data,old_length+growth);
    if(!expanded)kcx_fail("metadata tail allocation failed");
    k->data=expanded;k->len=old_length+growth;
    memset(k->data+old_length,0,growth);
    command=(void *)(k->data+command_offset);section=(void *)(command+1);
    command->filesize=new_size;command->vmsize=new_size;section->size=new_size;
    segment->filesize=new_size;segment->vmsize=new_size;segment->sects[0].size=new_size;
    printf("prelink reserve: +0x%zx bytes; used=0x%zx free=0x%zx (minimum 0x%zx)\n",
           growth,used,new_size-used,minimum);
    return growth;
}
