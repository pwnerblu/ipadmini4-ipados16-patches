/*
 * metallibpatcher.c
 *
 * Fix the GPU restarts ("BIF0 page fault") of the (unofficial) iPadOS 17.x iPad mini 4 port, which come
 * from Core Animation's glyph shaders in QuartzCore.framework/default.metallib.
 *
 * buffer_image_blit_frag_* draws text from a buffer of glyph bitmaps. The byte it reads is
 *
 *      min(x, x_max) + offset + min(y, y_max) * bytesPerRow
 *
 * iPadOS 15.8 converts the interpolated position to an integer, so -0.5 becomes 0. iPadOS 17 uses floor(),
 * so -0.5 becomes -1 and the shader reads one row before the glyph. For the first glyph, at offset 0, that
 * is before the buffer, on an unmapped page.
 *
 * Both calls in a shader go to one declared function, air.fast_floor.f32. This renames it to
 * air.fast_trunc.f32, which rounds towards zero like 15.8. Positions from 0 up give the same result. The
 * name has the same length, so nothing moves; the SHA-256 kept for each shader is updated.
 *
 * No offsets are hardcoded: shaders are looked up by name in the metallib's function list.
 *
 * Usage:
 *   cc -O2 -Wall -Wextra -o metallibpatcher metallibpatcher.c
 *   ./metallibpatcher <default.metallib> <out>
 *
 * Takes a plain metallib or a universal file; only MTLB slices are touched. No output is written if
 * anything does not match.
 */

#include <errno.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define SHADER_PREFIX "buffer_image_blit_frag_"
#define OLD_CALL      "air.fast_floor.f32"
#define NEW_CALL      "air.fast_trunc.f32"
#define CALL_LEN      (sizeof(OLD_CALL) - 1)
_Static_assert(sizeof(OLD_CALL) == sizeof(NEW_CALL), "names must have the same length");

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

static uint16_t rd16(const uint8_t *p) { return (uint16_t)(p[0] | p[1] << 8); }
static uint32_t rd32(const uint8_t *p) { return rd16(p) | (uint32_t)rd16(p + 2) << 16; }
static uint64_t rd64(const uint8_t *p) { return rd32(p) | (uint64_t)rd32(p + 4) << 32; }
static uint32_t rd32be(const uint8_t *p) { return (uint32_t)p[0] << 24 | p[1] << 16 | p[2] << 8 | p[3]; }

/* ---------------------------------------------------------------- SHA-256 */

static const uint32_t K[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
};

static uint32_t ror(uint32_t v, int n) { return v >> n | v << (32 - n); }

static void sha_block(uint32_t h[8], const uint8_t *p)
{
    uint32_t w[64], s[8];
    for (int i = 0; i < 16; i++)
        w[i] = rd32be(p + 4 * i);
    for (int i = 16; i < 64; i++)
        w[i] = w[i - 16] + w[i - 7] + (ror(w[i - 15], 7) ^ ror(w[i - 15], 18) ^ w[i - 15] >> 3) +
               (ror(w[i - 2], 17) ^ ror(w[i - 2], 19) ^ w[i - 2] >> 10);
    memcpy(s, h, sizeof(s));
    for (int i = 0; i < 64; i++) {
        uint32_t t1 = s[7] + (ror(s[4], 6) ^ ror(s[4], 11) ^ ror(s[4], 25)) +
                      ((s[4] & s[5]) ^ (~s[4] & s[6])) + K[i] + w[i];
        uint32_t t2 = (ror(s[0], 2) ^ ror(s[0], 13) ^ ror(s[0], 22)) +
                      ((s[0] & s[1]) ^ (s[0] & s[2]) ^ (s[1] & s[2]));
        memmove(s + 1, s, 7 * sizeof(*s));
        s[4] += t1;
        s[0] = t1 + t2;
    }
    for (int i = 0; i < 8; i++)
        h[i] += s[i];
}

static void sha256(const uint8_t *p, uint64_t n, uint8_t out[32])
{
    uint32_t h[8] = { 0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19 };
    uint8_t tail[128] = { 0 };
    uint64_t full = n & ~63ull, rest = n - full, len = rest < 56 ? 64 : 128;
    for (uint64_t i = 0; i < full; i += 64)
        sha_block(h, p + i);
    memcpy(tail, p + full, rest);
    tail[rest] = 0x80;
    for (int i = 0; i < 8; i++)
        tail[len - 1 - i] = (uint8_t)(n * 8 >> 8 * i);
    for (uint64_t i = 0; i < len; i += 64)
        sha_block(h, tail + i);
    for (int i = 0; i < 32; i++)
        out[i] = (uint8_t)(h[i / 4] >> (24 - 8 * (i % 4)));
}

/* ---------------------------------------------------------------- metallib */

typedef struct {
    const char *name;
    uint8_t *hash;          /* 32 bytes in the function list */
    uint64_t off, size;     /* bitcode in the slice */
} func_t;

static int patched, already;

static int count(const uint8_t *p, uint64_t n, const char *s, uint8_t **at)
{
    int c = 0;
    for (uint64_t i = 0; i + CALL_LEN <= n; i++)
        if (!memcmp(p + i, s, CALL_LEN)) {
            *at = (uint8_t *)p + i;
            c++;
        }
    return c;
}

/* one entry of the function list: tag[4], size16, data, ... , ENDT */
static func_t read_func(uint8_t *p, const uint8_t *end, uint64_t bc, uint64_t bcsize)
{
    func_t f = { 0 };
    uint64_t rel = 0;
    int have_off = 0, have_size = 0;
    for (;;) {
        if (end - p < 4)
            die("function entry without an end tag");
        if (!memcmp(p, "ENDT", 4))
            break;
        if (end - p < 6 || end - p - 6 < rd16(p + 4))
            die("function entry runs past its end");
        uint16_t n = rd16(p + 4);
        uint8_t *d = p + 6;
        if (!memcmp(p, "NAME", 4)) {
            if (!n || d[n - 1])
                die("unterminated function name");
            f.name = (const char *)d;
        } else if (!memcmp(p, "HASH", 4) && n == 32) {
            f.hash = d;
        } else if (!memcmp(p, "OFFT", 4) && n == 24) {
            rel = rd64(d + 16);
            have_off = 1;
        } else if (!memcmp(p, "MDSZ", 4) && n == 8) {
            f.size = rd64(d);
            have_size = 1;
        }
        p = d + n;
    }
    if (!f.name || !f.hash || !have_off || !have_size)
        die("function entry %s lacks its name, hash, offset or size", f.name ? f.name : "?");
    if (rel > bcsize || f.size > bcsize - rel)
        die("%s: bitcode is outside its section", f.name);
    f.off = bc + rel;
    return f;
}

static void patch_metallib(uint8_t *b, uint64_t size)
{
    if (size < 88)
        die("metallib is too small");
    uint64_t list = rd64(b + 24), bc = rd64(b + 72), bcsize = rd64(b + 80);
    if (rd64(b + 16) != size)
        die("metallib size field does not match (0x%llx, have 0x%llx)", (unsigned long long)rd64(b + 16),
            (unsigned long long)size);
    if (list > size || size - list < 4 || bc > size || bcsize > size - bc)
        die("metallib sections are outside the file");

    uint32_t n = rd32(b + list);
    if (!n || n > (size - list) / 4)
        die("bad function count %u", n);
    func_t *f = calloc(n, sizeof(*f));
    if (!f)
        die("out of memory");
    uint64_t o = list + 4;
    for (uint32_t i = 0; i < n; i++) {
        uint32_t len = size - o >= 4 ? rd32(b + o) : 0;
        if (len < 8 || len > size - o)
            die("bad size of function entry %u", i);
        f[i] = read_func(b + o + 4, b + o + len, bc, bcsize);
        o += len;
    }

    int found = 0;
    for (uint32_t i = 0; i < n; i++) {
        if (strncmp(f[i].name, SHADER_PREFIX, sizeof(SHADER_PREFIX) - 1))
            continue;
        found++;
        uint8_t *code = b + f[i].off, *at = NULL, *dummy, sum[32];
        for (uint32_t k = 0; k < n; k++)
            if (k != i && f[k].off < f[i].off + f[i].size && f[i].off < f[k].off + f[k].size)
                die("%s shares its bitcode with %s", f[i].name, f[k].name);
        sha256(code, f[i].size, sum);
        if (memcmp(sum, f[i].hash, 32))
            die("%s: stored hash is not the SHA-256 of its bitcode", f[i].name);
        int olds = count(code, f[i].size, OLD_CALL, &at), news = count(code, f[i].size, NEW_CALL, &dummy);
        if (!olds && news == 1) {
            printf("%s: already patched\n", f[i].name);
            already++;
            continue;
        }
        if (olds != 1 || news)
            die("%s: expected one " OLD_CALL " and no " NEW_CALL ", found %d and %d", f[i].name, olds, news);
        memcpy(at, NEW_CALL, CALL_LEN);
        sha256(code, f[i].size, f[i].hash);
        printf("%s: floor -> trunc at 0x%llx, hash updated\n", f[i].name, (unsigned long long)(at - b));
        patched++;
    }
    if (!found)
        die("no " SHADER_PREFIX "* shader in this metallib");
    free(f);
}

int main(int argc, char **argv)
{
    if (argc != 3) {
        fprintf(stderr, "usage: %s <default.metallib> <out>\n", argv[0]);
        return 1;
    }
    FILE *fp = fopen(argv[1], "rb");
    if (!fp)
        die("%s: %s", argv[1], strerror(errno));
    long len = 0;
    if (fseek(fp, 0, SEEK_END) || (len = ftell(fp)) < 8 || fseek(fp, 0, SEEK_SET))
        die("%s: could not read it, or too small", argv[1]);
    uint64_t size = (uint64_t)len;
    uint8_t *d = malloc(size);
    if (!d || fread(d, 1, size, fp) != size)
        die("%s: read failed", argv[1]);
    fclose(fp);

    if (!memcmp(d, "MTLB", 4)) {
        patch_metallib(d, size);
    } else if (rd32be(d) == 0xcafebabe) {
        uint32_t n = rd32be(d + 4);
        int libs = 0;
        if (n > (size - 8) / 20)
            die("bad universal header");
        for (uint32_t i = 0; i < n; i++) {
            uint64_t off = rd32be(d + 8 + 20 * i + 8), sz = rd32be(d + 8 + 20 * i + 12);
            if (off > size || sz > size - off)
                die("slice %u is outside the file", i);
            if (sz >= 4 && !memcmp(d + off, "MTLB", 4)) {
                patch_metallib(d + off, sz);
                libs++;
            }
        }
        if (!libs)
            die("no metallib slice in %s", argv[1]);
    } else {
        die("%s is not a metallib", argv[1]);
    }

    if (!(fp = fopen(argv[2], "wb")))
        die("%s: %s", argv[2], strerror(errno));
    if (fwrite(d, 1, size, fp) != size || fclose(fp))
        die("%s: write failed", argv[2]);
    printf("%d shader(s) patched, %d already patched, wrote %s\n", patched, already, argv[2]);
    free(d);
    return 0;
}
