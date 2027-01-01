/* Room for sandboxpatcher's relocations.
 *
 * sandboxpatcher runs after the graft and has to place, in zero space, the
 * donor platform profile, the tvOS secondary profile collection and the live
 * data around the builtin collection. Through 17.0 the space the graft leaves
 * is enough; on 17.1 the secondary collection is ~3 KB larger than any run.
 * The kernel can only be expanded before the last passes, so test the finished
 * graft here and report how much more __PRELINK_TEXT the audio pass needs.
 * The run list and the profile test mirror sandboxpatcher.c. */
#ifndef KEXTPORT_SANDBOXROOM_H
#define KEXTPORT_SANDBOXROOM_H

#define SANDBOX_ROOM_ENV "KEXTPORT_SANDBOX_ROOM"

struct sbr_blob { uint64_t vm; uint32_t size; };
struct sbr_set { struct sbr_blob profile, builtin, other; };

static const uint8_t *sbr_bytes(struct kernel *k, uint64_t vm, uint64_t size) {
    for (int i = 0; i < k->nseg; i++) {
        struct seg_info *s = &k->segs[i];
        if (vm < s->vmaddr || vm - s->vmaddr >= s->filesize) continue;
        uint64_t delta = vm - s->vmaddr;
        if (size > s->filesize - delta || s->fileoff + delta + size > k->len) return NULL;
        return k->data + s->fileoff + delta;
    }
    return NULL;
}

/* adrp+add of a blob in __PRELINK_TEXT, then movz+movk of its size. */
static bool sbr_find(struct kernel *k, struct sbr_set *out) {
    memset(out, 0, sizeof(*out));
    int it = seg_by_name(k, "__PLK_TEXT_EXEC"), ip = seg_by_name(k, "__PRELINK_TEXT");
    if (it < 0 || ip < 0) return false;
    struct seg_info *t = &k->segs[it], *p = &k->segs[ip];
    const uint32_t *w = (const void *)(k->data + t->fileoff);
    size_t n = t->filesize / 4;
    for (size_t i = 0; i + 1 < n; i++) {
        if ((w[i] & 0x9f000000) != 0x90000000 || (w[i+1] & 0xff800000) != 0x91000000) continue;
        if ((w[i] & 31) != (w[i+1] & 31) || ((w[i+1] >> 5) & 31) != (w[i] & 31)) continue;
        int64_t pages = (int64_t)(((w[i] >> 29) & 3) | (((w[i] >> 5) & 0x7ffff) << 2));
        if (pages & 0x100000) pages -= 0x200000;
        uint64_t vm = ((t->vmaddr + 4 * i) & ~0xfffULL) + (uint64_t)(pages * 4096) + ((w[i+1] >> 10) & 0xfff);
        if (vm < p->vmaddr || vm - p->vmaddr >= p->filesize) continue;
        for (size_t j = i + 2; j <= i + 5 && j + 1 < n; j++) {
            uint32_t z = w[j], m = w[j+1];
            if ((z & 0xffe00000) != 0x52800000 || (m & 0xffe00000) != 0x72a00000) {
                if ((z & 0xfc000000) == 0x14000000) break;
                continue;
            }
            if ((z & 31) != (m & 31)) continue;
            struct sbr_blob b = { vm, ((z >> 5) & 0xffff) | (((m >> 5) & 0xffff) << 16) };
            const uint8_t *h = b.size >= 8 ? sbr_bytes(k, vm, b.size) : NULL;
            if (!h || h[0] || h[4] < 0xb9 || h[4] > 0xcf) break;
            if (h[1] == 0) out->profile = b;
            else if (h[1] == 0x80) {
                /* builtin profiles are looked up by name, the others by path */
                static const uint8_t key[] = "\x0a\0container";
                if (memmem(h, b.size, key, sizeof(key))) out->builtin = b;
                else if (b.size > out->other.size) out->other = b;
            }
            break;
        }
    }
    return out->profile.size && out->builtin.size;
}

struct sbr_run { uint64_t vm, len; };

static bool sbr_place(const struct sbr_run *runs, int nruns, const uint64_t *need, int count, bool best) {
    static struct sbr_run r[MAX_GAPS];
    memcpy(r, runs, sizeof(*r) * (size_t)nruns);
    for (int k = 0; k < count; k++) {
        if (!need[k]) continue;
        uint64_t want = (need[k] + 31) & ~15ULL;  /* 16-byte guard */
        int pick = -1;
        for (int i = 0; i < nruns; i++) {
            uint64_t pad = (0 - r[i].vm) & 15;
            if (r[i].len < pad + want) continue;
            if (pick < 0 || (best && r[i].len < r[pick].len)) pick = i;
            if (!best) break;
        }
        if (pick < 0) return false;
        uint64_t used = ((0 - r[pick].vm) & 15) + want;
        r[pick].vm += used; r[pick].len -= used;
    }
    return true;
}

/* Bytes to add to __PRELINK_TEXT: 0 if everything fits already. */
static uint64_t sandbox_room_needed(struct kernel *out, struct kernel *donor) {
    struct sbr_set tv, ios;
    if (!sbr_find(out, &tv) || !sbr_find(donor, &ios)) return 0; /* sandboxpatcher reports it */
    uint64_t lo = tv.profile.vm, hi = lo + ios.builtin.size;
    bool moved = tv.other.size && tv.other.vm < hi && tv.other.vm + tv.other.size > lo;
    uint64_t before = tv.profile.vm + tv.profile.size, after = tv.builtin.vm + tv.builtin.size;
    uint64_t need[4] = {
        ios.profile.size,
        moved ? tv.other.size : 0,
        tv.builtin.vm > before ? tv.builtin.vm - before : 0,
        moved && tv.other.vm > after ? tv.other.vm - after : 0,
    };

    static struct sbr_run runs[MAX_GAPS]; int n = 0;
    struct seg_info *t = &out->segs[seg_by_name(out, "__PLK_TEXT_EXEC")];
    struct seg_info *p = &out->segs[seg_by_name(out, "__PRELINK_TEXT")];
    const uint8_t *b = out->data + t->fileoff;
    for (uint64_t i = 0; i < t->filesize && n < MAX_GAPS - 1;) {
        if (b[i]) { i++; continue; }
        uint64_t j = i; while (j < t->filesize && !b[j]) j++;
        if (j - i >= 0x40) runs[n++] = (struct sbr_run){ t->vmaddr + i, j - i };
        i = j;
    }
    b = out->data + p->fileoff;
    uint64_t end = p->filesize; while (end && !b[end - 1]) end--;
    uint64_t tail = (p->vmaddr + end + 0x3fff) & ~0x3fffULL, top = p->vmaddr + p->filesize;
    runs[n++] = (struct sbr_run){ tail, tail < top ? top - tail : 0 };

    for (uint64_t grow = 0; grow <= 0x100000; grow += 0x4000) {
        struct sbr_run old = runs[n - 1]; runs[n - 1].len += grow;
        /* sandboxpatcher picks its mode from the first two blocks */
        bool ok = sbr_place(runs, n, need, 4, !sbr_place(runs, n, need, 2, false));
        runs[n - 1] = old;
        if (ok) return grow;
    }
    return 0;
}

static void sbr_load(const char *path, struct kernel *k) {
    FILE *f = fopen(path, "rb");
    if (!f) { perror(path); exit(1); }
    fseek(f, 0, SEEK_END); k->len = (size_t)ftell(f); fseek(f, 0, SEEK_SET);
    k->data = malloc(k->len);
    if (!k->data || k->len < 32 || fread(k->data, 1, k->len, f) != k->len) {
        fprintf(stderr, "Cannot read %s\n", path); exit(1);
    }
    fclose(f);
}

static uint64_t sandbox_room_check(const char *output, const char *donor) {
    static struct kernel o, d;
    sbr_load(output, &o); sbr_load(donor, &d);
    select_source_slice(&d); parse_kernel(&o); parse_kernel(&d);
    uint64_t grow = sandbox_room_needed(&o, &d);
    free(o.data); free(d.data);
    return grow;
}
#endif
