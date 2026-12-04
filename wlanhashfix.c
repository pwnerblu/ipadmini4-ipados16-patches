/*
 * wlanhashfix.c
 *
 * Replace the Broadcom WLAN firmware hash table in a tvOS 16.x A8 prelinked
 * kernelcache with the one from the iPad mini 4 (J96) iOS 15.x kernelcache.
 *
 * com.apple.driver.AppleBCMWLANFirmware.Hashstore is an allow-list of
 * SHA-256 digests.  IOImageLoader checks every firmware file that
 * wifiFirmwareLoader pushes to the in-kernel AppleBCMWLANCore against it
 * ("DIGEST[...] - NOT FOUND" when missing), so firmware whose hash is absent
 * is refused.  tvOS 16.1 swapped 256 of the 976 entries for newer tvOS
 * firmware, which dropped the iOS 15.8.x C-4350__s-C5 zinfandela/zinfandelb
 * .trx/.clmb/.txcb blobs.  Both kexts have the same layout (976 records of
 * [u32 len=0x20][32-byte digest] at the same __TEXT offset, same datastore
 * version), so the donor table is copied over as-is.  Only hashes for
 * firmware the iPad does not use (newer Apple TV blobs) are lost.
 *
 * Usage:
 *   cc -O2 -Wall -Wextra -o wlanhashfix wlanhashfix.c
 *   ./wlanhashfix [-n] [-v] [-c fwdir] tvos.raw donor-15.x.raw [out.raw]
 *   ./wlanhashfix [-v] -c fwdir kernel.raw      (check only, writes nothing)
 *
 *   -n        dry run
 *   -v        verbose (list records added/dropped)
 *   -c fwdir  hash every file under fwdir (e.g. a copy of
 *             /usr/share/firmware/wifi) and report which ones the resulting
 *             table accepts
 *
 *   out.raw defaults to tvos.raw.hash.  Safe to re-run on its own output and
 *   on kernels already patched by the other tools in this repo.
 */

#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <dirent.h>
#include <sys/stat.h>

#define MH_MAGIC_64   0xfeedfacfu
#define LC_SEGMENT_64 0x19u

#define REC_LEN       36u     /* u32 length + 32-byte digest */
#define MIN_RECORDS   16u

static const char HS_ID[] = ">com.apple.driver.AppleBCMWLANFirmware.Hashstore<";
static const char DS_VER[] = "IOImageLoaderDatastore version: ";

static int verbose;

static void die(const char *s)
{
    fprintf(stderr, "error: %s\n", s);
    exit(1);
}

/* ── SHA-256 (FIPS 180-4), for -c ─────────────────────────────────────── */

typedef struct { uint32_t h[8]; uint64_t len; uint8_t buf[64]; size_t n; } sha256_t;

static const uint32_t K256[64] = {
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
};

#define ROR(x,n) (((x) >> (n)) | ((x) << (32 - (n))))

static void sha256_block(sha256_t *s, const uint8_t *p)
{
    uint32_t w[64], a, b, c, d, e, f, g, h;
    for (int i = 0; i < 16; i++)
        w[i] = (uint32_t)p[4*i] << 24 | (uint32_t)p[4*i+1] << 16 |
               (uint32_t)p[4*i+2] << 8 | p[4*i+3];
    for (int i = 16; i < 64; i++) {
        uint32_t s0 = ROR(w[i-15], 7) ^ ROR(w[i-15], 18) ^ (w[i-15] >> 3);
        uint32_t s1 = ROR(w[i-2], 17) ^ ROR(w[i-2], 19) ^ (w[i-2] >> 10);
        w[i] = w[i-16] + s0 + w[i-7] + s1;
    }
    a = s->h[0]; b = s->h[1]; c = s->h[2]; d = s->h[3];
    e = s->h[4]; f = s->h[5]; g = s->h[6]; h = s->h[7];
    for (int i = 0; i < 64; i++) {
        uint32_t t1 = h + (ROR(e, 6) ^ ROR(e, 11) ^ ROR(e, 25)) +
                      ((e & f) ^ (~e & g)) + K256[i] + w[i];
        uint32_t t2 = (ROR(a, 2) ^ ROR(a, 13) ^ ROR(a, 22)) +
                      ((a & b) ^ (a & c) ^ (b & c));
        h = g; g = f; f = e; e = d + t1; d = c; c = b; b = a; a = t1 + t2;
    }
    s->h[0] += a; s->h[1] += b; s->h[2] += c; s->h[3] += d;
    s->h[4] += e; s->h[5] += f; s->h[6] += g; s->h[7] += h;
}

static void sha256(const uint8_t *data, size_t len, uint8_t out[32])
{
    static const uint32_t H0[8] = {
        0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,
        0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19
    };
    sha256_t s; memcpy(s.h, H0, sizeof(H0)); s.len = len; s.n = 0;
    while (len >= 64) { sha256_block(&s, data); data += 64; len -= 64; }
    memcpy(s.buf, data, len); s.n = len;
    s.buf[s.n++] = 0x80;
    if (s.n > 56) { memset(s.buf + s.n, 0, 64 - s.n); sha256_block(&s, s.buf); s.n = 0; }
    memset(s.buf + s.n, 0, 56 - s.n);
    for (int i = 0; i < 8; i++) s.buf[56 + i] = (uint8_t)((s.len * 8) >> (56 - 8*i));
    sha256_block(&s, s.buf);
    for (int i = 0; i < 8; i++) {
        out[4*i] = (uint8_t)(s.h[i] >> 24); out[4*i+1] = (uint8_t)(s.h[i] >> 16);
        out[4*i+2] = (uint8_t)(s.h[i] >> 8); out[4*i+3] = (uint8_t)s.h[i];
    }
}

/* ── file / Mach-O helpers ────────────────────────────────────────────── */

typedef struct {
    const char *path;
    uint8_t    *buf;
    size_t      size;
    /* hashstore kext */
    uint64_t    text_va, text_sz, text_foff;
    size_t      tab_foff;      /* file offset of first record */
    uint32_t    tab_count;
    char        ds_ver[32];
} kc_t;

static uint8_t *read_file(const char *path, size_t *size)
{
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    if (fseek(f, 0, SEEK_END)) { fclose(f); return NULL; }
    long sz = ftell(f);
    if (sz < 0 || fseek(f, 0, SEEK_SET)) { fclose(f); return NULL; }
    uint8_t *b = malloc(sz ? (size_t)sz : 1);
    if (!b) die("out of memory");
    if (fread(b, 1, (size_t)sz, f) != (size_t)sz) { fclose(f); free(b); return NULL; }
    fclose(f);
    *size = (size_t)sz;
    return b;
}

static uint32_t rd32(const uint8_t *p) { uint32_t v; memcpy(&v, p, 4); return v; }
static uint64_t rd64(const uint8_t *p) { uint64_t v; memcpy(&v, p, 8); return v; }

static const char *find_mem(const char *h, size_t hl, const char *n, size_t nl)
{
    if (!nl || hl < nl) return NULL;
    for (size_t i = 0; i + nl <= hl; i++)
        if (h[i] == n[0] && !memcmp(h + i, n, nl)) return h + i;
    return NULL;
}

/* Outer kernelcache: VA -> file offset. */
static uint64_t kva_to_foff(const kc_t *k, uint64_t va)
{
    uint32_t ncmds = rd32(k->buf + 16);
    size_t off = 32;
    for (uint32_t i = 0; i < ncmds && off + 8 <= k->size; i++) {
        uint32_t cmd = rd32(k->buf + off), csz = rd32(k->buf + off + 4);
        if (csz < 8 || off + csz > k->size) break;
        if (cmd == LC_SEGMENT_64) {
            uint64_t vm = rd64(k->buf + off + 24), vs = rd64(k->buf + off + 32);
            uint64_t fo = rd64(k->buf + off + 40);
            if (va >= vm && va < vm + vs) return fo + (va - vm);
        }
        off += csz;
    }
    return UINT64_MAX;
}

static int prelink_info(const kc_t *k, const char **info, size_t *len)
{
    uint32_t ncmds = rd32(k->buf + 16);
    size_t off = 32;
    for (uint32_t i = 0; i < ncmds && off + 8 <= k->size; i++) {
        uint32_t cmd = rd32(k->buf + off), csz = rd32(k->buf + off + 4);
        if (csz < 8 || off + csz > k->size) break;
        if (cmd == LC_SEGMENT_64 && !strncmp((const char *)k->buf + off + 8, "__PRELINK_INFO", 16)) {
            uint64_t fo = rd64(k->buf + off + 40), fs = rd64(k->buf + off + 48);
            if (!fs || fo + fs > k->size) return 0;
            *info = (const char *)k->buf + fo;
            *len = (size_t)fs;
            while (*len && (*info)[*len - 1] == '\0') (*len)--;
            return 1;
        }
        off += csz;
    }
    return 0;
}

/* Bounds of the top-level kext <dict> (depth 2) that contains `needle`. */
static int find_kext_entry(const char *b, size_t len, const char *needle,
                           size_t *es, size_t *ee)
{
    int depth = 0; size_t start = 0, nl = strlen(needle);
    for (size_t i = 0; i < len;) {
        if (b[i] != '<') { i++; continue; }
        size_t j = i; while (j < len && b[j] != '>') j++;
        if (j >= len) break;
        int closing = (i + 1 < len && b[i+1] == '/');
        const char *name = b + i + 1 + closing;
        if (!strncmp(name, "dict", 4) && (name[4] == '>' || name[4] == ' ' || name[4] == '/')) {
            int selfclose = (b[j-1] == '/');
            if (closing) {
                if (depth > 0) depth--;
                if (depth == 1 && find_mem(b + start, j + 1 - start, needle, nl)) {
                    *es = start; *ee = j + 1; return 1;
                }
            } else if (!selfclose) {
                depth++;
                if (depth == 2) start = i;
            }
        }
        i = j + 1;
    }
    return 0;
}

/*
 * Find the Hashstore kext, its __TEXT, and the single run of
 * [u32 0x20][digest] records inside it.
 */
static void load_hashstore(kc_t *k)
{
    if (k->size < 32 || rd32(k->buf) != MH_MAGIC_64)
        { fprintf(stderr, "error: %s: not a 64-bit Mach-O kernelcache\n", k->path); exit(1); }

    const char *info; size_t ilen, es, ee;
    if (!prelink_info(k, &info, &ilen))
        { fprintf(stderr, "error: %s: __PRELINK_INFO not found\n", k->path); exit(1); }
    if (!find_kext_entry(info, ilen, HS_ID, &es, &ee))
        { fprintf(stderr, "error: %s: AppleBCMWLANFirmware.Hashstore not in prelink info\n", k->path); exit(1); }

    static const char LA[] = "<key>_PrelinkExecutableLoadAddr</key>";
    const char *p = find_mem(info + es, ee - es, LA, sizeof(LA) - 1);
    if (!p) { fprintf(stderr, "error: %s: Hashstore has no load address\n", k->path); exit(1); }
    p += sizeof(LA) - 1;
    const char *gt = memchr(p, '>', (size_t)(info + ee - p));
    char *endp;
    uint64_t la = gt ? strtoull(gt + 1, &endp, 0) : 0;
    if (!gt || endp == gt + 1) { fprintf(stderr, "error: %s: bad Hashstore load address\n", k->path); exit(1); }

    uint64_t ko = kva_to_foff(k, la);
    if (ko == UINT64_MAX || ko + 32 > k->size || rd32(k->buf + ko) != MH_MAGIC_64)
        { fprintf(stderr, "error: %s: Hashstore Mach-O not found at 0x%llx\n", k->path, (unsigned long long)la); exit(1); }

    uint32_t ncmds = rd32(k->buf + ko + 16);
    size_t off = 32;
    k->text_sz = 0;
    for (uint32_t i = 0; i < ncmds; i++) {
        if (ko + off + 8 > k->size) break;
        uint32_t cmd = rd32(k->buf + ko + off), csz = rd32(k->buf + ko + off + 4);
        if (csz < 8 || ko + off + csz > k->size) break;
        if (cmd == LC_SEGMENT_64 && !strncmp((const char *)k->buf + ko + off + 8, "__TEXT", 16)) {
            k->text_va = rd64(k->buf + ko + off + 24);
            k->text_sz = rd64(k->buf + ko + off + 32);
            break;
        }
        off += csz;
    }
    if (!k->text_sz) { fprintf(stderr, "error: %s: Hashstore __TEXT not found\n", k->path); exit(1); }
    k->text_foff = kva_to_foff(k, k->text_va);
    if (k->text_foff == UINT64_MAX || k->text_foff + k->text_sz > k->size)
        { fprintf(stderr, "error: %s: Hashstore __TEXT outside file\n", k->path); exit(1); }

    const uint8_t *t = k->buf + k->text_foff;
    size_t tsz = (size_t)k->text_sz, runs = 0;
    for (size_t i = 0; i + REC_LEN <= tsz;) {
        if (rd32(t + i) != 0x20u) { i += 4; continue; }
        size_t j = i; uint32_t c = 0;
        while (j + REC_LEN <= tsz && rd32(t + j) == 0x20u) { j += REC_LEN; c++; }
        if (c >= MIN_RECORDS) {
            if (runs++ == 0) { k->tab_foff = (size_t)k->text_foff + i; k->tab_count = c; }
            i = j;
        } else {
            i += 4;
        }
    }
    if (runs != 1)
        { fprintf(stderr, "error: %s: expected one hash table in Hashstore, found %zu\n", k->path, runs); exit(1); }

    k->ds_ver[0] = '\0';
    const char *v = find_mem((const char *)t, tsz, DS_VER, sizeof(DS_VER) - 1);
    if (v) {
        v += sizeof(DS_VER) - 1;
        size_t n = 0;
        while (n + 1 < sizeof(k->ds_ver) && v + n < (const char *)t + tsz && v[n] >= '0' && v[n] <= '9')
            { k->ds_ver[n] = v[n]; n++; }
        k->ds_ver[n] = '\0';
    }

    printf("%s: Hashstore __TEXT VA=0x%llx size=0x%llx, %u records at __TEXT+0x%llx, datastore version %s\n",
           k->path, (unsigned long long)k->text_va, (unsigned long long)k->text_sz,
           k->tab_count, (unsigned long long)(k->tab_foff - k->text_foff),
           k->ds_ver[0] ? k->ds_ver : "?");
}

static int table_has(const uint8_t *tab, uint32_t count, const uint8_t d[32])
{
    for (uint32_t i = 0; i < count; i++)
        if (!memcmp(tab + (size_t)i * REC_LEN + 4, d, 32)) return 1;
    return 0;
}

static void hexd(const uint8_t *d, char out[65])
{
    for (int i = 0; i < 32; i++) sprintf(out + 2*i, "%02x", d[i]);
}

/* ── -c: hash a firmware tree against a table ─────────────────────────── */

static size_t n_ok, n_bad;

static void check_dir(const char *dir, const uint8_t *tab, uint32_t count)
{
    DIR *d = opendir(dir);
    if (!d) { fprintf(stderr, "warning: cannot open %s\n", dir); return; }
    struct dirent *e;
    while ((e = readdir(d))) {
        if (e->d_name[0] == '.') continue;
        char path[4096];
        snprintf(path, sizeof(path), "%s/%s", dir, e->d_name);
        struct stat st;
        if (stat(path, &st)) continue;
        if (S_ISDIR(st.st_mode)) { check_dir(path, tab, count); continue; }
        if (!S_ISREG(st.st_mode)) continue;
        size_t sz; uint8_t *b = read_file(path, &sz);
        if (!b) { fprintf(stderr, "warning: cannot read %s\n", path); continue; }
        uint8_t dg[32]; sha256(b, sz, dg); free(b);
        int ok = table_has(tab, count, dg);
        if (ok) n_ok++; else n_bad++;
        if (!ok || verbose) printf("  %-9s %s\n", ok ? "accepted" : "REJECTED", path);
    }
    closedir(d);
}

/* ── main ─────────────────────────────────────────────────────────────── */

int main(int argc, char **argv)
{
    int dry = 0, ai = 1;
    const char *fwdir = NULL;

    while (ai < argc && argv[ai][0] == '-' && argv[ai][1]) {
        if      (!strcmp(argv[ai], "-n")) dry = 1;
        else if (!strcmp(argv[ai], "-v")) verbose = 1;
        else if (!strcmp(argv[ai], "-c") && ai + 1 < argc) fwdir = argv[++ai];
        else { fprintf(stderr, "unknown option %s\n", argv[ai]); return 2; }
        ai++;
    }
    int npos = argc - ai;
    if (npos < 1 || npos > 3 || (npos == 1 && !fwdir)) {
        fprintf(stderr,
            "usage: %s [-n] [-v] [-c fwdir] tvos.raw donor-15.x.raw [out.raw]\n"
            "       %s [-v] -c fwdir kernel.raw\n", argv[0], argv[0]);
        return 2;
    }

    kc_t tgt = { .path = argv[ai] };
    if (!(tgt.buf = read_file(tgt.path, &tgt.size))) die("cannot read input kernel");
    load_hashstore(&tgt);

    if (npos == 1) {
        printf("Checking %s against %s:\n", fwdir, tgt.path);
        check_dir(fwdir, tgt.buf + tgt.tab_foff, tgt.tab_count);
        printf("%zu accepted, %zu rejected\n", n_ok, n_bad);
        return n_bad ? 1 : 0;
    }

    kc_t don = { .path = argv[ai + 1] };
    if (!(don.buf = read_file(don.path, &don.size))) die("cannot read donor kernel");
    load_hashstore(&don);

    char outbuf[4096]; const char *outpath;
    if (npos == 3) outpath = argv[ai + 2];
    else { snprintf(outbuf, sizeof(outbuf), "%s.hash", tgt.path); outpath = outbuf; }

    /* Layout must match exactly: same record count, offset and version. */
    if (tgt.tab_count != don.tab_count)
        die("record count differs between kernels; refusing");
    if (tgt.tab_foff - tgt.text_foff != don.tab_foff - don.text_foff)
        die("hash table offset inside __TEXT differs; refusing");
    if (tgt.text_sz != don.text_sz)
        die("Hashstore __TEXT size differs; refusing");
    if (strcmp(tgt.ds_ver, don.ds_ver))
        die("IOImageLoaderDatastore version differs; refusing");

    uint8_t *tt = tgt.buf + tgt.tab_foff;
    const uint8_t *dt = don.buf + don.tab_foff;
    size_t tlen = (size_t)tgt.tab_count * REC_LEN;

    uint32_t added = 0, dropped = 0;
    char hx[65];
    for (uint32_t i = 0; i < don.tab_count; i++) {
        const uint8_t *d = dt + (size_t)i * REC_LEN + 4;
        if (!table_has(tt, tgt.tab_count, d)) {
            added++;
            if (verbose) { hexd(d, hx); printf("  + %s\n", hx); }
        }
    }
    for (uint32_t i = 0; i < tgt.tab_count; i++) {
        const uint8_t *d = tt + (size_t)i * REC_LEN + 4;
        if (!table_has(dt, don.tab_count, d)) {
            dropped++;
            if (verbose) { hexd(d, hx); printf("  - %s\n", hx); }
        }
    }

    int already = !memcmp(tt, dt, tlen);
    if (already) {
        printf("Hash table already matches the donor. Nothing to do.\n");
    } else {
        printf("Donor table: %u digests added, %u tvOS-only digests dropped, %u kept\n",
               added, dropped, tgt.tab_count - dropped);
        memcpy(tt, dt, tlen);
        if (memcmp(tt, dt, tlen)) die("post-patch verification failed");
        printf("Hash table @file+0x%zx replaced (%zu bytes)\n", tgt.tab_foff, tlen);
    }

    if (fwdir) {
        printf("Checking %s against the %s table:\n", fwdir, already ? "existing" : "new");
        check_dir(fwdir, tt, tgt.tab_count);
        printf("%zu accepted, %zu rejected\n", n_ok, n_bad);
    }

    if (already || dry) {
        if (dry && !already) printf("Dry run; nothing written.\n");
        return 0;
    }

    FILE *f = fopen(outpath, "wb");
    if (!f) die("cannot open output");
    if (fwrite(tgt.buf, 1, tgt.size, f) != tgt.size) { fclose(f); die("write failed"); }
    fclose(f);
    printf("Wrote %s\n", outpath);
    return 0;
}
