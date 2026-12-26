/*
 * locationdpatcher.c -- stop iPadOS 16.2+ locationd crash-looping on M8
 * ("Oscar") iPads such as the iPad mini 4.
 *
 * usage: locationdpatcher <locationd-in> <locationd-out>
 *
 * The bug:
 *   CLPlatformInfo's motion capabilities use bit 0 for an Oscar coprocessor
 *   and bit 1 for the newer SPU/AOP one. CLMotionCoprocessorInterface::create()
 *   only builds an object for bit 1; with only bit 0 it logs "supported but not
 *   created" and getInstance() stays NULL.
 *
 *     16.1:  if (getInstance())   alarms = new CLActivityAlarmConcentrator;
 *     16.2:  if (caps & 3)        alarms = new CLActivityAlarmConcentrator;
 *     17.0:  same as 16.2
 *
 *   The 16.2 constructor then queues a block that dereferences getInstance(),
 *   so an Oscar device faults at address 0x28 on every launch.
 *
 * The fix, at the gate rather than at the faulting load, so that no half
 * working alarm object is left behind (its users already handle NULL):
 *
 *     bl   isSupported      ->   bl   motionCapabilities
 *     cbz  w0, <skip>       ->   tbz  w0, #1, <skip>
 *
 *   This is the same condition create() uses. Devices with an SPU behave
 *   exactly as before.
 *
 * Everything is located from strings and code shape; there are no fixed
 * offsets. Anything ambiguous is refused and no output is written. A binary
 * without the bad gate (e.g. 16.1) is copied unchanged.
 *
 * The output must be re-signed with its original entitlements.
 */

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static uint8_t *img;
static size_t img_len;

static uint64_t text_vm, text_fo, text_fs;     /* __TEXT segment */
static uint64_t code_vm, code_fo, code_n;      /* __TEXT,__text, in words */

static uint32_t rd32(uint64_t off) { uint32_t v; memcpy(&v, img + off, 4); return v; }
static uint64_t rd64(uint64_t off) { uint64_t v; memcpy(&v, img + off, 8); return v; }
static uint32_t insn(uint64_t i) { return rd32(code_fo + 4 * i); }
static uint64_t pc_of(uint64_t i) { return code_vm + 4 * i; }

/* ---------- Mach-O ---------- */

static int parse(void) {
    if (img_len < 32 || rd32(0) != 0xfeedfacf || rd32(4) != 0x0100000c) {
        fprintf(stderr, "not a thin arm64 Mach-O\n");
        return -1;
    }
    uint64_t off = 32;
    for (uint32_t i = 0, n = rd32(16); i < n; i++) {
        if (off + 8 > img_len) goto bad;
        uint32_t cmd = rd32(off), size = rd32(off + 4);
        if (size < 8 || size > img_len - off) goto bad;
        if (cmd == 0x19 && size >= 72 && !strncmp((char *)img + off + 8, "__TEXT", 16)) {
            text_vm = rd64(off + 24); text_fo = rd64(off + 40); text_fs = rd64(off + 48);
            if (text_fo > img_len || text_fs > img_len - text_fo) goto bad;
            uint32_t ns = rd32(off + 64);
            if ((uint64_t)ns * 80 + 72 > size) goto bad;
            for (uint32_t s = 0; s < ns; s++) {
                uint64_t so = off + 72 + 80 * (uint64_t)s;
                if (strncmp((char *)img + so, "__text", 16)) continue;
                code_vm = rd64(so + 32); code_n = rd64(so + 40) / 4; code_fo = rd32(so + 48);
                if (code_fo > img_len || code_n > (img_len - code_fo) / 4) goto bad;
            }
        }
        off += size;
    }
    if (code_n) return 0;
bad:
    fprintf(stderr, "malformed Mach-O or no __TEXT,__text\n");
    return -1;
}

/* ---------- arm64 ---------- */

static int64_t sext(uint64_t v, unsigned bits) {
    uint64_t m = 1ULL << (bits - 1);
    return (int64_t)((v ^ m) - m);
}
static bool is_bl(uint32_t w) { return (w & 0xfc000000) == 0x94000000; }

/* target of the BL at word i, as a word index; code_n if outside __text */
static uint64_t bl_index(uint64_t i) {
    int64_t t = (int64_t)i + sext(insn(i) & 0x3ffffff, 26);
    return t >= 0 && (uint64_t)t < code_n ? (uint64_t)t : code_n;
}

/* address formed at word i by ADR, or ADRP plus a nearby ADD; 0 if none */
static uint64_t formed_address(uint64_t i) {
    uint32_t w = insn(i), rd = w & 31;
    if ((w & 0x1f000000) != 0x10000000) return 0;
    int64_t imm = sext(((w >> 5 & 0x7ffff) << 2) | (w >> 29 & 3), 21);
    if (!(w >> 31)) return pc_of(i) + (uint64_t)imm;
    uint64_t page = (pc_of(i) & ~0xfffULL) + (uint64_t)(imm * 4096);
    for (uint64_t j = i + 1; j < i + 8 && j < code_n; j++) {
        uint32_t a = insn(j);
        if ((a & 0xffc00000) == 0x91000000 && (a >> 5 & 31) == rd)
            return page + (a >> 10 & 0xfff);
    }
    return 0;
}

/* ---------- locating ---------- */

/* vm address of the one complete C string `s` in __TEXT; 0 unless unique */
static uint64_t find_string(const char *s) {
    size_t n = strlen(s) + 1;
    uint64_t hit = 0;
    for (uint64_t o = 1; o + n <= text_fs; o++) {
        const uint8_t *p = img + text_fo + o;
        if (p[0] != (uint8_t)s[0] || p[-1] || memcmp(p, s, n)) continue;
        if (hit) { fprintf(stderr, "string \"%s\" is not unique\n", s); return 0; }
        hit = text_vm + o;
    }
    if (!hit) fprintf(stderr, "string \"%s\" not found\n", s);
    return hit;
}

/* word index of the one code reference to `s`; code_n unless unique */
static uint64_t find_string_ref(const char *s) {
    uint64_t vm = find_string(s), hit = code_n;
    if (!vm) return code_n;
    for (uint64_t i = 0; i < code_n; i++) {
        if (formed_address(i) != vm) continue;
        if (hit != code_n) { fprintf(stderr, "\"%s\": multiple references\n", s); return code_n; }
        hit = i;
    }
    if (hit == code_n) fprintf(stderr, "\"%s\": no code reference\n", s);
    return hit;
}

/* The motion-capabilities getter, taken from create(): the nearest
 * `bl caps; tbnz w0, #1, ...` before its "supported but not created" log.
 * 17.0 inlines that log twice, so there may be several references; all of
 * them must lead back to the same test. */
static uint64_t find_caps(void) {
    const char *s = "CLMotionCoprocessorInterface supported but not created.";
    uint64_t vm = find_string(s), test = code_n;
    if (!vm) return code_n;
    bool any = false;
    for (uint64_t ref = 0; ref < code_n; ref++) {
        if (formed_address(ref) != vm) continue;
        any = true;
        uint64_t hit = code_n;
        for (uint64_t i = ref; i > 0 && ref - i < 64; i--)
            if ((insn(i) & 0xfff8001f) == 0x37080000 && is_bl(insn(i - 1))) { hit = i; break; }
        if (hit == code_n) {
            fprintf(stderr, "create() does not test capability bit 1 as expected\n");
            return code_n;
        }
        if (test != code_n && test != hit) {
            fprintf(stderr, "\"%s\": references from different places\n", s);
            return code_n;
        }
        test = hit;
    }
    if (!any) { fprintf(stderr, "\"%s\": no code reference\n", s); return code_n; }
    return bl_index(test - 1);
}

/* isSupported(): bl caps; tst x0, #3; cset w0, ne; ... ret */
static bool is_supported_fn(uint64_t f, uint64_t caps) {
    if (f >= code_n) return false;
    for (uint64_t i = f; i < f + 4 && i + 2 < code_n; i++)
        if (is_bl(insn(i)))
            return bl_index(i) == caps && insn(i + 1) == 0xf240041f && insn(i + 2) == 0x1a9f07e0;
    return false;
}

/* ---------- patch ---------- */

/* 1 patched, 0 nothing to do, -1 refused */
static int patch_alarm_gate(void) {
    uint64_t caps = find_caps();
    if (caps == code_n) return -1;
    printf("motion capabilities getter: 0x%llx\n", (unsigned long long)pc_of(caps));

    /* The constructor names itself within its first few instructions. Its
     * single caller is the BL that lands just before that reference. */
    uint64_t name = find_string_ref("CLActivityAlarmConcentrator");
    if (name == code_n) return -1;
    uint64_t call = code_n;
    for (uint64_t i = 0; i < code_n; i++) {
        if (!is_bl(insn(i))) continue;
        uint64_t t = bl_index(i);
        if (t > name || name - t > 16) continue;
        if (call != code_n) { fprintf(stderr, "constructor has several callers\n"); return -1; }
        call = i;
    }
    if (call == code_n) { fprintf(stderr, "constructor caller not found\n"); return -1; }
    printf("CLActivityAlarmConcentrator constructed at: 0x%llx\n", (unsigned long long)pc_of(call));

    /* Nearest `bl X; (cbz|tbz) 0, <past the constructor call>` before it. */
    for (uint64_t i = call; i > 0 && call - i < 16; i--) {
        uint32_t w = insn(i);
        bool cbz = (w & 0x7f00001f) == 0x34000000;        /* cbz w0/x0 */
        bool tbz = (w & 0xfff8001f) == 0x36080000;        /* tbz w0, #1 */
        if ((!cbz && !tbz) || !is_bl(insn(i - 1))) continue;
        int64_t skip = tbz ? sext(w >> 5 & 0x3fff, 14) : sext(w >> 5 & 0x7ffff, 19);
        if ((int64_t)i + skip <= (int64_t)call) continue;

        uint64_t gate = bl_index(i - 1);
        if (tbz && gate == caps) { printf("already patched\n"); return 0; }
        if (cbz && w >> 31) {                             /* cbz x0: tests the instance */
            printf("constructor is already gated on the instance pointer; no patch needed\n");
            return 0;
        }
        if (!cbz || !is_supported_fn(gate, caps)) break;
        if (skip >= 1 << 13) { fprintf(stderr, "skip target out of tbz range\n"); return -1; }

        uint32_t bl = 0x94000000 | ((uint32_t)((int64_t)caps - (int64_t)(i - 1)) & 0x3ffffff);
        uint32_t tb = 0x36080000 | ((uint32_t)skip & 0x3fff) << 5;
        printf("0x%llx: %08x -> %08x  bl motionCapabilities\n",
               (unsigned long long)pc_of(i - 1), insn(i - 1), bl);
        printf("0x%llx: %08x -> %08x  tbz w0, #1, 0x%llx\n", (unsigned long long)pc_of(i), w, tb,
               (unsigned long long)pc_of(i + (uint64_t)skip));
        memcpy(img + code_fo + 4 * (i - 1), &bl, 4);
        memcpy(img + code_fo + 4 * i, &tb, 4);
        return 1;
    }
    fprintf(stderr, "constructor gate has an unexpected shape; refusing\n");
    return -1;
}

int main(int argc, char **argv) {
    if (argc != 3) {
        fprintf(stderr, "usage: %s <locationd-in> <locationd-out>\n", argv[0]);
        return 2;
    }
    FILE *f = fopen(argv[1], "rb");
    if (!f) { perror(argv[1]); return 1; }
    long len = -1;
    if (!fseek(f, 0, SEEK_END)) len = ftell(f);
    if (len <= 0 || fseek(f, 0, SEEK_SET) || !(img = malloc((size_t)len)) ||
        fread(img, 1, (size_t)len, f) != (size_t)len) {
        fprintf(stderr, "cannot read %s\n", argv[1]);
        fclose(f);
        return 1;
    }
    fclose(f);
    img_len = (size_t)len;

    if (parse() < 0) return 1;
    int r = patch_alarm_gate();
    if (r < 0) return 1;

    f = fopen(argv[2], "wb");
    if (!f) { perror(argv[2]); return 1; }
    bool ok = fwrite(img, 1, img_len, f) == img_len;
    if (fclose(f) || !ok) { perror(argv[2]); return 1; }
    printf("wrote %s%s\n", argv[2], r ? " (re-sign it with its original entitlements)" : " (unchanged)");
    free(img);
    return 0;
}
