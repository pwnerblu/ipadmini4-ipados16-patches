// passcodepatcher: make "Turn Passcode Off" work on iPadOS 18.x with a 15.x SEP.
//
// 18.x always removes the passcode through LAPasscodeRemovalService, which first
// starts the Stolen Device Protection security delay. The 15.x SEP does not know
// those commands (ACM 51, 40 and 3 return -3), so Settings gives up before it even
// asks for the passcode. There is no feature flag for this one.
//
// Settings still has the older passcode sheet, which asks for the current passcode
// and checks it before removing it. This makes
//   -[PSUIPasscodeLockController shouldUseLocalAuthenticationBasedPasscodeFlowForRemovePasscodeRequests]
// return NO instead of YES, so Settings uses that sheet.
//
// The function is found by name in the cache's own symbol file. The page hash in the
// ad-hoc code signature of the patched cache file is updated to match.
//
// Build: cc -O2 -o passcodepatcher passcodepatcher.c
// Usage: passcodepatcher <path to com.apple.dyld folder>     (patches in place)
//        passcodepatcher -n <path to com.apple.dyld folder>  (checks only, writes nothing)

#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <dirent.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <CommonCrypto/CommonDigest.h>

#define SYMBOL "-[PSUIPasscodeLockController shouldUseLocalAuthenticationBasedPasscodeFlowForRemovePasscodeRequests]"
#define CACHE "dyld_shared_cache_arm64"

#define MOV_W0_1 0x52800020u
#define MOV_W0_0 0x52800000u
#define RET      0xd65f03c0u

typedef struct { uint8_t *p; size_t size; char path[1024]; } file_t;

static int fail(const char *msg) {
    fprintf(stderr, "passcodepatcher: %s, nothing was changed\n", msg);
    return 1;
}

static uint32_t rd32(const uint8_t *p) { uint32_t v; memcpy(&v, p, 4); return v; }
static uint64_t rd64(const uint8_t *p) { uint64_t v; memcpy(&v, p, 8); return v; }
static uint32_t be32(const uint8_t *p) { return (uint32_t)p[0] << 24 | p[1] << 16 | p[2] << 8 | p[3]; }

static int in(size_t off, size_t len, size_t size) { return off <= size && len <= size - off; }

static int map_file(const char *path, file_t *f) {
    struct stat st;
    int fd = open(path, O_RDONLY);
    if (fd < 0) return -1;
    if (fstat(fd, &st) || st.st_size < 0x200) { close(fd); return -1; }
    f->size = st.st_size;
    f->p = mmap(NULL, f->size, PROT_READ, MAP_PRIVATE, fd, 0);
    close(fd);
    if (f->p == MAP_FAILED) return -1;
    if (memcmp(f->p, "dyld_v1", 7)) { munmap(f->p, f->size); return -1; }
    snprintf(f->path, sizeof(f->path), "%s", path);
    return 0;
}

// Address of SYMBOL from the .symbols file. Returns the number of distinct addresses
// found, and how many other names share the address.
static int find_symbol(const file_t *s, uint64_t *addr, int *shared) {
    uint64_t lo = rd64(s->p + 0x48), ls = rd64(s->p + 0x50);
    if (!lo || ls < 24 || !in(lo, ls, s->size)) return 0;
    const uint8_t *l = s->p + lo;
    uint64_t no = rd32(l), nc = rd32(l + 4), so = rd32(l + 8), ss = rd32(l + 12);
    if (!in(no, nc * 16, ls) || !in(so, ss, ls)) return 0;
    const uint8_t *nl = l + no;
    const char *str = (const char *)l + so;
    size_t want = sizeof(SYMBOL);
    int found = 0;
    *shared = 0;
    for (uint64_t i = 0; i < nc; i++) {
        uint32_t x = rd32(nl + 16 * i);
        uint64_t v = rd64(nl + 16 * i + 8);
        if (!v || !in(x, want, ss) || memcmp(str + x, SYMBOL, want)) continue;
        if (!found || v != *addr) found++;
        *addr = v;
    }
    if (found == 1)
        for (uint64_t i = 0; i < nc; i++) {
            uint32_t x = rd32(nl + 16 * i);
            if (rd64(nl + 16 * i + 8) == *addr && in(x, want, ss) && str[x] && memcmp(str + x, SYMBOL, want)) (*shared)++;
        }
    return found;
}

// File offset of an address in one cache file. 0 if it is not in an executable mapping.
static uint64_t file_offset(const file_t *f, uint64_t addr) {
    uint32_t mo = rd32(f->p + 16), mc = rd32(f->p + 20);
    if (!in(mo, (size_t)mc * 32, f->size)) return 0;
    for (uint32_t i = 0; i < mc; i++) {
        const uint8_t *m = f->p + mo + 32 * i;
        uint64_t va = rd64(m), sz = rd64(m + 8), fo = rd64(m + 16);
        if (addr < va || sz < 8 || addr - va > sz - 8) continue;
        if (!(rd32(m + 28) & 4)) return 0; // initProt: must be executable
        return in(fo + addr - va, 8, f->size) ? fo + addr - va : 0;
    }
    return 0;
}

// Finds the signature slot for the page that holds `off`. Only accepts the layout Apple
// ships: one SHA-256 code directory and no real CMS signature.
static const char *find_slot(const file_t *f, uint64_t off, uint64_t *slot, uint64_t *page, uint64_t *plen) {
    uint64_t so = rd64(f->p + 0x28), sz = rd64(f->p + 0x30);
    if (!so || sz < 12 || !in(so, sz, f->size)) return "no code signature in the cache file";
    const uint8_t *s = f->p + so;
    if (be32(s) != 0xfade0cc0) return "unknown code signature format";
    uint32_t n = be32(s + 8);
    if (!in(12, (size_t)n * 8, sz)) return "damaged code signature";
    int dirs = 0;
    for (uint32_t i = 0; i < n; i++) {
        uint32_t b = be32(s + 12 + 8 * i + 4);
        if (!in(b, 8, sz)) return "damaged code signature";
        uint32_t magic = be32(s + b), len = be32(s + b + 4);
        if (!in(b, len, sz)) return "damaged code signature";
        if (magic == 0xfade0b01 && len > 8) return "the cache file has a real CMS signature";
        if (magic != 0xfade0c02) continue;
        if (len < 44) return "damaged code directory";
        const uint8_t *cd = s + b;
        uint32_t ho = be32(cd + 16), slots = be32(cd + 28), limit = be32(cd + 32);
        uint8_t hs = cd[36], ht = cd[37], ps = cd[39];
        if (hs != CC_SHA256_DIGEST_LENGTH || ht != 2 || ps < 12 || ps > 16) return "unexpected hash type in the code directory";
        uint64_t k = off >> ps;
        if (off + 8 > limit || k >= slots || !in(ho + k * hs, hs, len)) return "the function is outside the signed pages";
        *page = k << ps;
        *plen = limit - *page < (1ull << ps) ? limit - *page : 1ull << ps;
        *slot = so + b + ho + k * hs;
        dirs++;
    }
    return dirs == 1 ? NULL : "expected exactly one code directory";
}

int main(int argc, char **argv) {
    int dry = argc == 3 && !strcmp(argv[1], "-n");
    if (argc != 2 && !dry) {
        fprintf(stderr, "Usage: %s [-n] <path to com.apple.dyld folder>\n", argv[0]);
        return 1;
    }
    const char *dir = argv[argc - 1];
    char path[1024];

    file_t sym;
    snprintf(path, sizeof(path), "%s/" CACHE ".symbols", dir);
    if (map_file(path, &sym)) return fail("could not open " CACHE ".symbols in that folder");
    uint64_t addr = 0;
    int shared = 0, n = find_symbol(&sym, &addr, &shared);
    munmap(sym.p, sym.size);
    if (n != 1) return fail(n ? "the function was found more than once" : "the function was not found (not 18.x?)");
    if (shared) return fail("other functions share the same code");

    // Which cache file holds it?
    file_t hit = {0};
    uint64_t off = 0;
    int hits = 0;
    DIR *d = opendir(dir);
    if (!d) return fail("could not read the folder");
    for (struct dirent *e; (e = readdir(d));) {
        size_t l = strlen(CACHE);
        if (strncmp(e->d_name, CACHE, l) || (e->d_name[l] && e->d_name[l] != '.') || strstr(e->d_name, ".symbols")) continue;
        file_t f;
        snprintf(path, sizeof(path), "%s/%s", dir, e->d_name);
        if (map_file(path, &f)) continue;
        uint64_t o = file_offset(&f, addr);
        if (o) { hit = f; off = o; hits++; }
        else munmap(f.p, f.size);
    }
    closedir(d);
    if (hits != 1) return fail("could not tell which cache file holds the function");

    uint32_t i0 = rd32(hit.p + off), i1 = rd32(hit.p + off + 4);
    printf("function at 0x%llx, file offset 0x%llx in %s\n", addr, off, strrchr(hit.path, '/') + 1);
    if (i1 != RET || (i0 != MOV_W0_1 && i0 != MOV_W0_0)) return fail("the function is not the expected 'return YES'");

    uint64_t slot, page, plen;
    const char *err = find_slot(&hit, off, &slot, &page, &plen);
    if (err) return fail(err);
    uint8_t h[CC_SHA256_DIGEST_LENGTH];
    CC_SHA256(hit.p + page, (CC_LONG)plen, h);
    int hash_ok = !memcmp(h, hit.p + slot, sizeof(h));

    if (i0 == MOV_W0_0) {
        if (!hash_ok) return fail("already patched, but the page hash is wrong; start from a clean cache");
        printf("already patched\n");
        return 0;
    }
    if (!hash_ok) return fail("the page hash does not match before patching");

    uint8_t *buf = malloc(plen);
    if (!buf) return fail("out of memory");
    memcpy(buf, hit.p + page, plen);
    uint32_t ins = MOV_W0_0;
    memcpy(buf + (off - page), &ins, 4);
    CC_SHA256(buf, (CC_LONG)plen, h);
    if (dry) { printf("check passed, nothing written\n"); return 0; }

    int fd = open(hit.path, O_RDWR);
    if (fd < 0) return fail("could not open the cache file for writing (sudo?)");
    int ok = pwrite(fd, &ins, 4, off) == 4 && pwrite(fd, h, sizeof(h), slot) == sizeof(h) && !fsync(fd);

    // Read back what is on disk now.
    uint8_t h2[CC_SHA256_DIGEST_LENGTH], h3[CC_SHA256_DIGEST_LENGTH];
    ok = ok && pread(fd, buf, plen, page) == (ssize_t)plen && pread(fd, h3, sizeof(h3), slot) == sizeof(h3);
    if (ok) {
        CC_SHA256(buf, (CC_LONG)plen, h2);
        ok = !memcmp(h2, h3, sizeof(h2)) && !memcmp(h2, h, sizeof(h2)) && rd32(buf + (off - page)) == MOV_W0_0;
    }
    close(fd);
    if (!ok) {
        fprintf(stderr, "passcodepatcher: writing failed, do not use this cache file\n");
        return 2;
    }
    printf("patched: Turn Passcode Off now uses the older passcode sheet\n");
    return 0;
}
