/* kextport_reclaim.h — byte-exact C port of kextport_reclaim.py.
 *
 * Reclaims the six authorized tvOS bundles from a kernel image. The resulting
 * PRELINK_INFO XML and retired-segment zeroing match kextport_reclaim.prepare()
 * byte-for-byte (same SHA-256 on the full file). No Python dependency.
 *
 * Uses the in-tree ARM64 decoder (kextport_arm64_decode.h); no capstone. */

#ifndef KEXTPORT_RECLAIM_H
#define KEXTPORT_RECLAIM_H

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <stdbool.h>
#include <ctype.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>
#include "kextport_arm64_decode.h"

/* ---- The authorized removal set. Keep aligned with kextport_reclaim.REMOVABLE. */
static const char *RECLAIM_BUNDLES[] = {
    "com.apple.driver.AppleSTDP2700",
    "com.apple.driver.AppleTVIR",
    "com.apple.driver.AppleBluetoothRemote",
    "com.apple.driver.AppleHSICEthernet",
    "com.apple.driver.AppleExternalPowerMonitor",
    "com.apple.driver.TiSerialFlasherIOCtrl",
};
#define RECLAIM_BUNDLE_COUNT 6

/* ---- Replacement set: like reclaim, but dependents are left intact because
 * a donor-side replacement for the same bundle id will be grafted later in
 * the same run. The space (and plist entry) is freed exactly as if retired. */
static const char *REPLACE_BUNDLES[32];
static size_t REPLACE_BUNDLE_COUNT = 0;
static void reclaim_set_replacement(const char *bundle_id) {
    REPLACE_BUNDLES[REPLACE_BUNDLE_COUNT++] = bundle_id;
}

/* ---- Growable byte buffer. ---- */
struct rc_buf { uint8_t *data; size_t len, cap; };
static void rc_reserve(struct rc_buf *b, size_t extra) {
    if (b->len + extra <= b->cap) return;
    size_t cap = b->cap ? b->cap * 2 : 128;
    while (cap < b->len + extra) cap *= 2;
    b->data = realloc(b->data, cap);
    if (!b->data) { perror("realloc"); exit(1); }
    b->cap = cap;
}
static void rc_append(struct rc_buf *b, const void *p, size_t n) {
    rc_reserve(b, n); memcpy(b->data + b->len, p, n); b->len += n;
}
static void rc_putc(struct rc_buf *b, char c) { rc_reserve(b, 1); b->data[b->len++] = (uint8_t)c; }
static void rc_puts(struct rc_buf *b, const char *s) { rc_append(b, s, strlen(s)); }

/* ---- Base64 (RFC 4648, padded, no line breaks). Matches base64.b64encode. ---- */
static void rc_b64_encode(struct rc_buf *b, const uint8_t *data, size_t n) {
    static const char A[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    for (size_t i = 0; i < n; i += 3) {
        uint32_t v = (uint32_t)data[i] << 16;
        if (i + 1 < n) v |= (uint32_t)data[i+1] << 8;
        if (i + 2 < n) v |= (uint32_t)data[i+2];
        rc_putc(b, A[(v >> 18) & 63]);
        rc_putc(b, A[(v >> 12) & 63]);
        rc_putc(b, i + 1 < n ? A[(v >> 6) & 63] : '=');
        rc_putc(b, i + 2 < n ? A[v & 63] : '=');
    }
}
static int rc_b64_decode(const char *s, size_t slen, struct rc_buf *out) {
    static int8_t rev[256]; static int inited = 0;
    if (!inited) {
        for (int i = 0; i < 256; i++) rev[i] = -1;
        static const char A[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        for (int i = 0; i < 64; i++) rev[(unsigned char)A[i]] = (int8_t)i;
        rev[(unsigned char)'='] = -2;
        inited = 1;
    }
    uint32_t buf = 0; int bits = 0;
    for (size_t i = 0; i < slen; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c == '\n' || c == '\r' || c == ' ' || c == '\t') continue;
        int v = rev[c];
        if (v == -1) return -1;
        if (v == -2) break;
        buf = (buf << 6) | (uint32_t)v;
        bits += 6;
        if (bits >= 8) { bits -= 8; rc_putc(out, (char)(buf >> bits)); }
    }
    return 0;
}

/* ---- Typed plist value tree. ---- */
typedef struct rc_value rc_value;
typedef enum { RC_DICT, RC_ARRAY, RC_STRING, RC_INTEGER, RC_BOOL, RC_DATA } rc_type;
struct rc_value {
    rc_type type;
    union {
        struct { char **keys; rc_value **vals; size_t *key_lens; size_t n, cap; } dict;
        struct { rc_value **items; size_t n, cap; } array;
        struct { char *s; size_t n; } str;
        struct { uint8_t *bytes; size_t n; } data;
        uint64_t integer;
        bool boolean;
    };
};
static rc_value *rc_new(rc_type t) { rc_value *v = calloc(1, sizeof(*v)); if (!v) exit(1); v->type = t; return v; }
static void rc_free(rc_value *v) {
    if (!v) return;
    switch (v->type) {
    case RC_DICT:
        for (size_t i = 0; i < v->dict.n; i++) { free(v->dict.keys[i]); rc_free(v->dict.vals[i]); }
        free(v->dict.keys); free(v->dict.vals); free(v->dict.key_lens); break;
    case RC_ARRAY:
        for (size_t i = 0; i < v->array.n; i++) rc_free(v->array.items[i]);
        free(v->array.items); break;
    case RC_STRING: free(v->str.s); break;
    case RC_DATA: free(v->data.bytes); break;
    default: break;
    }
    free(v);
}
static void rc_dict_append(rc_value *d, char *key, size_t klen, rc_value *val) {
    if (d->dict.n == d->dict.cap) {
        size_t c = d->dict.cap ? d->dict.cap * 2 : 8;
        d->dict.keys = realloc(d->dict.keys, c * sizeof(char *));
        d->dict.vals = realloc(d->dict.vals, c * sizeof(rc_value *));
        d->dict.key_lens = realloc(d->dict.key_lens, c * sizeof(size_t));
        d->dict.cap = c;
    }
    d->dict.keys[d->dict.n] = key;
    d->dict.key_lens[d->dict.n] = klen;
    d->dict.vals[d->dict.n] = val;
    d->dict.n++;
}
static void rc_array_append(rc_value *a, rc_value *item) {
    if (a->array.n == a->array.cap) {
        size_t c = a->array.cap ? a->array.cap * 2 : 8;
        a->array.items = realloc(a->array.items, c * sizeof(rc_value *));
        a->array.cap = c;
    }
    a->array.items[a->array.n++] = item;
}
static rc_value *rc_dict_get(rc_value *d, const char *key) {
    if (!d || d->type != RC_DICT) return NULL;
    size_t kn = strlen(key);
    for (size_t i = 0; i < d->dict.n; i++)
        if (d->dict.key_lens[i] == kn && !memcmp(d->dict.keys[i], key, kn)) return d->dict.vals[i];
    return NULL;
}
static void rc_dict_set_take(rc_value *d, const char *key, rc_value *val) {
    size_t kn = strlen(key);
    for (size_t i = 0; i < d->dict.n; i++) {
        if (d->dict.key_lens[i] == kn && !memcmp(d->dict.keys[i], key, kn)) {
            rc_free(d->dict.vals[i]);
            d->dict.vals[i] = val;
            return;
        }
    }
    char *k = malloc(kn + 1); memcpy(k, key, kn); k[kn] = 0;
    rc_dict_append(d, k, kn, val);
}

/* ---- XML parser: builds an untyped element tree; a second pass resolves
 * ID/IDREF and produces an rc_value tree. Mirrors Python ElementTree + the
 * decode() closure in kextport_preflight.Kernel.__init__. ---- */
typedef struct rc_xml rc_xml;
struct rc_xml {
    char *tag; size_t tag_len;
    char *id_attr;
    char *idref_attr;
    char *text;
    rc_xml **children; size_t nchildren, cap;
};
static rc_xml *rc_xml_new(void) { rc_xml *x = calloc(1, sizeof(*x)); if (!x) exit(1); return x; }
static void rc_xml_free(rc_xml *x) {
    if (!x) return;
    free(x->tag); free(x->id_attr); free(x->idref_attr); free(x->text);
    for (size_t i = 0; i < x->nchildren; i++) rc_xml_free(x->children[i]);
    free(x->children); free(x);
}
static void rc_xml_add_child(rc_xml *p, rc_xml *c) {
    if (p->nchildren == p->cap) {
        size_t cap = p->cap ? p->cap * 2 : 4;
        p->children = realloc(p->children, cap * sizeof(rc_xml *));
        p->cap = cap;
    }
    p->children[p->nchildren++] = c;
}
static char *rc_entity_decode(const char *s, size_t n) {
    char *out = malloc(n + 1); if (!out) exit(1);
    char *d = out;
    for (size_t i = 0; i < n;) {
        if (s[i] != '&') { *d++ = s[i++]; continue; }
        if (i + 4 <= n && !memcmp(s + i, "&lt;", 4)) { *d++ = '<'; i += 4; }
        else if (i + 4 <= n && !memcmp(s + i, "&gt;", 4)) { *d++ = '>'; i += 4; }
        else if (i + 5 <= n && !memcmp(s + i, "&amp;", 5)) { *d++ = '&'; i += 5; }
        else if (i + 6 <= n && !memcmp(s + i, "&quot;", 6)) { *d++ = '"'; i += 6; }
        else if (i + 6 <= n && !memcmp(s + i, "&apos;", 6)) { *d++ = '\''; i += 6; }
        else { *d++ = s[i++]; }
    }
    *d = 0; return out;
}
struct rc_parse { const char *cur, *end; };
static rc_xml *rc_parse_element(struct rc_parse *p);
static bool rc_skip_comment(struct rc_parse *p) {
    /* Precondition: *p->cur == '<' and p->cur[1] == '!'. Drops XML comments
     * (default ElementTree behaviour). Returns true if a comment was consumed. */
    if (p->cur + 3 >= p->end || p->cur[1] != '!' || p->cur[2] != '-' || p->cur[3] != '-') return false;
    p->cur += 4;
    while (p->cur + 2 < p->end && !(p->cur[0] == '-' && p->cur[1] == '-' && p->cur[2] == '>')) p->cur++;
    if (p->cur + 2 >= p->end) return false;
    p->cur += 3;
    return true;
}
static int rc_parse_children(struct rc_parse *p, rc_xml *parent) {
    for (;;) {
        const char *text_start = p->cur;
        while (p->cur < p->end && *p->cur != '<') p->cur++;
        if (p->cur > text_start && parent->text == NULL)
            parent->text = rc_entity_decode(text_start, (size_t)(p->cur - text_start));
        if (p->cur >= p->end) return -1;
        if (p->cur + 1 < p->end && p->cur[1] == '!') {
            if (!rc_skip_comment(p)) return -1;
            continue;
        }
        if (p->cur + 1 < p->end && p->cur[1] == '/') {
            p->cur += 2;
            if ((size_t)(p->end - p->cur) < parent->tag_len) return -1;
            if (memcmp(p->cur, parent->tag, parent->tag_len)) return -1;
            p->cur += parent->tag_len;
            if (p->cur >= p->end || *p->cur != '>') return -1;
            p->cur++;
            return 0;
        }
        rc_xml *c = rc_parse_element(p);
        if (!c) return -1;
        rc_xml_add_child(parent, c);
    }
}
static rc_xml *rc_parse_element(struct rc_parse *p) {
    while (p->cur < p->end && *p->cur == '<' && p->cur + 1 < p->end && p->cur[1] == '!') {
        if (!rc_skip_comment(p)) return NULL;
        while (p->cur < p->end && (*p->cur == ' ' || *p->cur == '\n' || *p->cur == '\r' || *p->cur == '\t')) p->cur++;
    }
    if (p->cur >= p->end || *p->cur != '<') return NULL;
    p->cur++;
    if (p->cur < p->end && *p->cur == '?') {
        const char *q = p->cur;
        while (q + 1 < p->end && !(q[0] == '?' && q[1] == '>')) q++;
        if (q + 1 >= p->end) return NULL;
        p->cur = q + 2;
        while (p->cur < p->end && (*p->cur == ' ' || *p->cur == '\n' || *p->cur == '\r' || *p->cur == '\t')) p->cur++;
        return rc_parse_element(p);
    }
    const char *tag_start = p->cur;
    while (p->cur < p->end && *p->cur != ' ' && *p->cur != '>' && *p->cur != '/') p->cur++;
    size_t tlen = (size_t)(p->cur - tag_start);
    if (!tlen) return NULL;
    rc_xml *x = rc_xml_new();
    x->tag = malloc(tlen + 1); memcpy(x->tag, tag_start, tlen); x->tag[tlen] = 0;
    x->tag_len = tlen;
    while (p->cur < p->end && *p->cur != '>' && *p->cur != '/') {
        while (p->cur < p->end && (*p->cur == ' ' || *p->cur == '\n' || *p->cur == '\r' || *p->cur == '\t')) p->cur++;
        if (p->cur >= p->end || *p->cur == '>' || *p->cur == '/') break;
        const char *name = p->cur;
        while (p->cur < p->end && *p->cur != '=' && *p->cur != '>' && *p->cur != '/' && *p->cur != ' ') p->cur++;
        if (p->cur >= p->end || *p->cur != '=') { rc_xml_free(x); return NULL; }
        size_t nlen = (size_t)(p->cur - name);
        p->cur++;
        if (p->cur >= p->end || *p->cur != '"') { rc_xml_free(x); return NULL; }
        p->cur++;
        const char *val = p->cur;
        while (p->cur < p->end && *p->cur != '"') p->cur++;
        if (p->cur >= p->end) { rc_xml_free(x); return NULL; }
        size_t vlen = (size_t)(p->cur - val);
        p->cur++;
        if (nlen == 2 && !memcmp(name, "ID", 2)) {
            x->id_attr = malloc(vlen + 1); memcpy(x->id_attr, val, vlen); x->id_attr[vlen] = 0;
        } else if (nlen == 5 && !memcmp(name, "IDREF", 5)) {
            x->idref_attr = malloc(vlen + 1); memcpy(x->idref_attr, val, vlen); x->idref_attr[vlen] = 0;
        }
    }
    if (p->cur >= p->end) { rc_xml_free(x); return NULL; }
    if (*p->cur == '/') {
        p->cur++;
        if (p->cur >= p->end || *p->cur != '>') { rc_xml_free(x); return NULL; }
        p->cur++;
        return x;
    }
    p->cur++;
    if (rc_parse_children(p, x) != 0) { rc_xml_free(x); return NULL; }
    return x;
}

/* ---- ID map (ID attr → element). Duplicates are rejected. ---- */
struct rc_idmap { struct { char *id; rc_xml *el; } *rows; size_t n, cap; };
static int rc_idmap_collect(rc_xml *x, struct rc_idmap *m) {
    if (x->id_attr) {
        for (size_t i = 0; i < m->n; i++) if (!strcmp(m->rows[i].id, x->id_attr)) return -1;
        if (m->n == m->cap) {
            size_t c = m->cap ? m->cap * 2 : 128;
            m->rows = realloc(m->rows, c * sizeof(*m->rows));
            m->cap = c;
        }
        m->rows[m->n].id = x->id_attr;
        m->rows[m->n].el = x;
        m->n++;
    }
    for (size_t i = 0; i < x->nchildren; i++)
        if (rc_idmap_collect(x->children[i], m) != 0) return -1;
    return 0;
}
static rc_xml *rc_idmap_find(struct rc_idmap *m, const char *id) {
    for (size_t i = 0; i < m->n; i++) if (!strcmp(m->rows[i].id, id)) return m->rows[i].el;
    return NULL;
}

/* ---- Decode rc_xml → rc_value, resolving IDREF with cycle check. ---- */
struct rc_active { const char **ids; size_t n, cap; };
static bool rc_active_has(struct rc_active *a, const char *id) {
    for (size_t i = 0; i < a->n; i++) if (!strcmp(a->ids[i], id)) return true;
    return false;
}
static void rc_active_push(struct rc_active *a, const char *id) {
    if (a->n == a->cap) { size_t c = a->cap ? a->cap * 2 : 16; a->ids = realloc(a->ids, c * sizeof(char *)); a->cap = c; }
    a->ids[a->n++] = id;
}
static void rc_active_pop(struct rc_active *a) { a->n--; }

static rc_value *rc_decode(rc_xml *e, struct rc_idmap *ids, struct rc_active *active, const char **err) {
    if (e->idref_attr) {
        rc_xml *target = rc_idmap_find(ids, e->idref_attr);
        if (!target || rc_active_has(active, e->idref_attr)) { *err = "Invalid/cyclic IDREF"; return NULL; }
        rc_active_push(active, e->idref_attr);
        rc_value *v = rc_decode(target, ids, active, err);
        rc_active_pop(active);
        return v;
    }
    if (!strcmp(e->tag, "dict")) {
        if (e->nchildren % 2 != 0) { *err = "Odd dict"; return NULL; }
        rc_value *v = rc_new(RC_DICT);
        for (size_t i = 0; i < e->nchildren; i += 2) {
            if (strcmp(e->children[i]->tag, "key")) { *err = "Non-key in dict"; rc_free(v); return NULL; }
            const char *kt = e->children[i]->text ? e->children[i]->text : "";
            size_t klen = strlen(kt);
            for (size_t j = 0; j < v->dict.n; j++)
                if (v->dict.key_lens[j] == klen && !memcmp(v->dict.keys[j], kt, klen)) {
                    *err = "Duplicate dict key"; rc_free(v); return NULL;
                }
            char *k = malloc(klen + 1); memcpy(k, kt, klen); k[klen] = 0;
            rc_value *val = rc_decode(e->children[i+1], ids, active, err);
            if (!val) { free(k); rc_free(v); return NULL; }
            rc_dict_append(v, k, klen, val);
        }
        return v;
    }
    if (!strcmp(e->tag, "array")) {
        rc_value *v = rc_new(RC_ARRAY);
        for (size_t i = 0; i < e->nchildren; i++) {
            rc_value *item = rc_decode(e->children[i], ids, active, err);
            if (!item) { rc_free(v); return NULL; }
            rc_array_append(v, item);
        }
        return v;
    }
    if (!strcmp(e->tag, "integer")) {
        rc_value *v = rc_new(RC_INTEGER);
        v->integer = (uint64_t)strtoull(e->text ? e->text : "0", NULL, 0);
        return v;
    }
    if (!strcmp(e->tag, "true"))  { rc_value *v = rc_new(RC_BOOL); v->boolean = true;  return v; }
    if (!strcmp(e->tag, "false")) { rc_value *v = rc_new(RC_BOOL); v->boolean = false; return v; }
    if (!strcmp(e->tag, "data")) {
        rc_value *v = rc_new(RC_DATA);
        struct rc_buf b = {0};
        if (e->text) rc_b64_decode(e->text, strlen(e->text), &b);
        v->data.bytes = b.data; v->data.n = b.len;
        return v;
    }
    if (!strcmp(e->tag, "string") || !strcmp(e->tag, "key")) {
        rc_value *v = rc_new(RC_STRING);
        const char *t = e->text ? e->text : "";
        size_t n = strlen(t);
        v->str.s = malloc(n + 1); memcpy(v->str.s, t, n); v->str.s[n] = 0;
        v->str.n = n;
        return v;
    }
    *err = "Unsupported tag";
    return NULL;
}

/* ---- Encoder: matches encode_plist() byte-for-byte. ---- */
struct rc_strtab {
    const char **texts;
    size_t *lens;
    size_t *counts;    /* in count pass */
    uint32_t *ids;     /* in encode pass: assigned IDREF id if seen */
    uint8_t *seen;
    size_t n, cap;
};
static size_t rc_strtab_slot(struct rc_strtab *t, const char *s, size_t n) {
    for (size_t i = 0; i < t->n; i++) {
        if (t->lens[i] == n && (n == 0 || !memcmp(t->texts[i], s, n))) return i;
    }
    if (t->n == t->cap) {
        size_t c = t->cap ? t->cap * 2 : 256;
        t->texts = realloc(t->texts, c * sizeof(char *));
        t->lens = realloc(t->lens, c * sizeof(size_t));
        t->counts = realloc(t->counts, c * sizeof(size_t));
        t->ids = realloc(t->ids, c * sizeof(uint32_t));
        t->seen = realloc(t->seen, c * sizeof(uint8_t));
        t->cap = c;
    }
    size_t i = t->n++;
    t->texts[i] = s; t->lens[i] = n; t->counts[i] = 0; t->ids[i] = 0; t->seen[i] = 0;
    return i;
}
static void rc_count_strings(struct rc_strtab *t, rc_value *v) {
    if (v->type == RC_DICT) {
        for (size_t i = 0; i < v->dict.n; i++) rc_count_strings(t, v->dict.vals[i]);
    } else if (v->type == RC_ARRAY) {
        for (size_t i = 0; i < v->array.n; i++) rc_count_strings(t, v->array.items[i]);
    } else if (v->type == RC_STRING) {
        size_t slot = rc_strtab_slot(t, v->str.s, v->str.n);
        t->counts[slot]++;
    }
}
struct rc_bundles { const char **ids; size_t *lens; size_t n; };
static bool rc_is_bundle(const struct rc_bundles *b, const char *s, size_t n) {
    for (size_t i = 0; i < b->n; i++) if (b->lens[i] == n && !memcmp(b->ids[i], s, n)) return true;
    return false;
}
static void rc_write_escaped(struct rc_buf *b, const char *s, size_t n) {
    for (size_t i = 0; i < n; i++) {
        if (s[i] == '&')      rc_puts(b, "&amp;");
        else if (s[i] == '<') rc_puts(b, "&lt;");
        else if (s[i] == '>') rc_puts(b, "&gt;");
        else                  rc_putc(b, s[i]);
    }
}
static uint32_t rc_next_id = 0;
static void rc_encode_string(struct rc_buf *out, struct rc_strtab *t, const struct rc_bundles *b,
                             const char *s, size_t n) {
    size_t i = rc_strtab_slot(t, s, n);
    bool intern = n >= 30 && t->counts[i] > 1 && !rc_is_bundle(b, s, n);
    if (!intern) { rc_puts(out, "<string>"); rc_write_escaped(out, s, n); rc_puts(out, "</string>"); return; }
    if (t->seen[i]) {
        char tmp[64];
        int w = snprintf(tmp, sizeof(tmp), "<string IDREF=\"%u\"/>", t->ids[i]);
        rc_append(out, tmp, (size_t)w);
        return;
    }
    t->ids[i] = rc_next_id++;
    t->seen[i] = 1;
    char tmp[64];
    int w = snprintf(tmp, sizeof(tmp), "<string ID=\"%u\">", t->ids[i]);
    rc_append(out, tmp, (size_t)w);
    rc_write_escaped(out, s, n);
    rc_puts(out, "</string>");
}
static void rc_encode(struct rc_buf *out, struct rc_strtab *t, const struct rc_bundles *b, rc_value *v) {
    switch (v->type) {
    case RC_DICT:
        rc_puts(out, "<dict>");
        for (size_t i = 0; i < v->dict.n; i++) {
            rc_puts(out, "<key>");
            rc_write_escaped(out, v->dict.keys[i], v->dict.key_lens[i]);
            rc_puts(out, "</key>");
            rc_encode(out, t, b, v->dict.vals[i]);
        }
        rc_puts(out, "</dict>");
        break;
    case RC_ARRAY:
        rc_puts(out, "<array>");
        for (size_t i = 0; i < v->array.n; i++) rc_encode(out, t, b, v->array.items[i]);
        rc_puts(out, "</array>");
        break;
    case RC_STRING:
        rc_encode_string(out, t, b, v->str.s, v->str.n);
        break;
    case RC_INTEGER: {
        char tmp[64];
        int w = snprintf(tmp, sizeof(tmp), "<integer size=\"64\">0x%llx</integer>", (unsigned long long)v->integer);
        rc_append(out, tmp, (size_t)w);
        break;
    }
    case RC_BOOL:
        rc_puts(out, v->boolean ? "<true/>" : "<false/>");
        break;
    case RC_DATA:
        rc_puts(out, "<data>");
        rc_b64_encode(out, v->data.bytes, v->data.n);
        rc_puts(out, "</data>");
        break;
    }
}

/* ---- Mach-O helpers (shared between outer + inner). ---- */
struct rc_seg {
    char name[17];
    uint64_t vmaddr, vmsize, fileoff, filesize;
    uint32_t maxprot, initprot, nsects;
};
struct rc_cmd { uint32_t cmd; size_t offset, size; };
struct rc_macho {
    struct rc_seg *segs; size_t nseg, seg_cap;
    struct rc_cmd *cmds; size_t ncmd, cmd_cap;
};
static void rc_macho_free(struct rc_macho *m) { free(m->segs); free(m->cmds); }
static int rc_parse_macho(const uint8_t *data, size_t len, size_t offset, struct rc_macho *m, const char **err) {
    if (offset + 32 > len) { *err = "Truncated Mach-O header"; return -1; }
    uint32_t magic, cpu, subtype, ncmds, sz;
    memcpy(&magic, data + offset + 0, 4);
    memcpy(&cpu, data + offset + 4, 4);
    memcpy(&subtype, data + offset + 8, 4);
    memcpy(&ncmds, data + offset + 16, 4);
    memcpy(&sz, data + offset + 20, 4);
    if (magic != 0xfeedfacfu || cpu != 0x100000cu || (subtype & 0xffffffu) != 0) {
        *err = "Expected plain arm64 Mach-O"; return -1;
    }
    if (offset + 32 + sz > len) { *err = "Truncated LC area"; return -1; }
    size_t cursor = offset + 32, end = cursor + sz;
    for (uint32_t i = 0; i < ncmds; i++) {
        if (cursor + 8 > end) { *err = "Truncated LC"; return -1; }
        uint32_t cmd, n;
        memcpy(&cmd, data + cursor + 0, 4);
        memcpy(&n, data + cursor + 4, 4);
        if (n < 8 || cursor + n > end) { *err = "Invalid LC size"; return -1; }
        if (m->ncmd == m->cmd_cap) {
            size_t c = m->cmd_cap ? m->cmd_cap * 2 : 32;
            m->cmds = realloc(m->cmds, c * sizeof(struct rc_cmd));
            m->cmd_cap = c;
        }
        m->cmds[m->ncmd++] = (struct rc_cmd){ cmd, cursor, n };
        if (cmd == 25) {
            if (n < 72) { *err = "Truncated segment"; return -1; }
            struct rc_seg s = {0};
            memcpy(s.name, data + cursor + 8, 16);
            s.name[16] = 0;
            memcpy(&s.vmaddr, data + cursor + 24, 8);
            memcpy(&s.vmsize, data + cursor + 32, 8);
            memcpy(&s.fileoff, data + cursor + 40, 8);
            memcpy(&s.filesize, data + cursor + 48, 8);
            memcpy(&s.maxprot, data + cursor + 56, 4);
            memcpy(&s.initprot, data + cursor + 60, 4);
            memcpy(&s.nsects, data + cursor + 64, 4);
            if ((uint64_t)s.nsects * 80 > n - 72 || s.filesize > s.vmsize) {
                *err = "Invalid segment sections/size"; return -1;
            }
            if (m->nseg == m->seg_cap) {
                size_t c = m->seg_cap ? m->seg_cap * 2 : 16;
                m->segs = realloc(m->segs, c * sizeof(struct rc_seg));
                m->seg_cap = c;
            }
            m->segs[m->nseg++] = s;
            /* KCGEN KPI pseudoextensions: inner Mach-O whose first command is
             * __LINKEDIT with vmaddr=0 has no storage. Stop parsing further
             * commands exactly like Kernel.macho(). */
            if (offset != 0 && m->ncmd == 1 && !strcmp(s.name, "__LINKEDIT") && s.vmaddr == 0) return 0;
        }
        cursor += n;
    }
    if (cursor != end) { *err = "LC size mismatch"; return -1; }
    return 0;
}
static int rc_fileoff(struct rc_macho *outer, uint64_t addr, uint64_t size, uint64_t *out) {
    int matches = 0;
    uint64_t pick = 0;
    for (size_t i = 0; i < outer->nseg; i++) {
        struct rc_seg *s = &outer->segs[i];
        if (s->vmaddr <= addr && addr - s->vmaddr + size <= s->filesize) {
            matches++;
            pick = s->fileoff + addr - s->vmaddr;
        }
    }
    if (matches != 1) return -1;
    *out = pick;
    return 0;
}

/* ---- Per-bundle image (parsed inner Mach-O). The bundle_id is OWNED here
 * so later surgery that frees retired plist entries does not leave dangling
 * pointers in the encoder's bundle-identifier set. ---- */
struct rc_image {
    char *bundle_id;
    size_t bundle_id_len;
    uint64_t load_addr;
    struct rc_macho macho;
    bool retired;
};
struct rc_images { struct rc_image *items; size_t n, cap; };
static void rc_images_free(struct rc_images *im) {
    for (size_t i = 0; i < im->n; i++) { free(im->items[i].bundle_id); rc_macho_free(&im->items[i].macho); }
    free(im->items);
}
static struct rc_image *rc_images_find(struct rc_images *im, const char *id, size_t n) {
    for (size_t i = 0; i < im->n; i++)
        if (im->items[i].bundle_id_len == n && !memcmp(im->items[i].bundle_id, id, n)) return &im->items[i];
    return NULL;
}

/* ---- Retired-range check. ---- */
struct rc_range { uint64_t lo, hi; };
struct rc_ranges { struct rc_range *items; size_t n, cap; };
static void rc_ranges_add(struct rc_ranges *r, uint64_t lo, uint64_t hi) {
    if (r->n == r->cap) { size_t c = r->cap ? r->cap * 2 : 32; r->items = realloc(r->items, c * sizeof(struct rc_range)); r->cap = c; }
    r->items[r->n++] = (struct rc_range){lo, hi};
}
static bool rc_retired(const struct rc_ranges *r, uint64_t addr, uint64_t size) {
    for (size_t i = 0; i < r->n; i++)
        if (r->items[i].lo <= addr && addr + size <= r->items[i].hi) return true;
    return false;
}

/* ---- Public API. Returns 0 on success; prints on failure. ---- */
static int reclaim_kernel_c(const char *source_path, const char *output_path);

static int reclaim_kernel_c(const char *source_path, const char *output_path) {
    int rc = -1;
    uint8_t *input = NULL;
    size_t input_len = 0;
    struct rc_macho outer = {0};
    rc_xml *xml_root = NULL;
    struct rc_idmap idmap = {0};
    rc_value *plist = NULL;
    struct rc_images images = {0};
    struct rc_ranges retired = {0};
    char **retired_ids = NULL; size_t n_retired = 0;
    uint64_t *kept_slots = NULL; size_t n_kept = 0;
    uint64_t *all_slots = NULL;
    uint8_t *output = NULL;
    (void)0; /* no capstone handle needed */
    struct rc_buf new_xml = {0};

    /* 1. Read input file. */
    FILE *f = fopen(source_path, "rb");
    if (!f) { perror(source_path); goto done; }
    if (fseek(f, 0, SEEK_END) != 0) { perror("fseek"); fclose(f); goto done; }
    long sz = ftell(f);
    if (sz < 32) { fprintf(stderr, "Reclaim: input too small\n"); fclose(f); goto done; }
    rewind(f);
    input_len = (size_t)sz;
    input = malloc(input_len);
    if (!input) { fclose(f); goto done; }
    if (fread(input, 1, input_len, f) != input_len) { fprintf(stderr, "Reclaim: short read\n"); fclose(f); goto done; }
    fclose(f);

    /* 2. Parse outer Mach-O. */
    const char *merr = NULL;
    if (rc_parse_macho(input, input_len, 0, &outer, &merr) != 0) {
        fprintf(stderr, "Reclaim: %s\n", merr); goto done;
    }
    struct rc_seg *pi_seg = NULL, *pt_seg = NULL;
    for (size_t i = 0; i < outer.nseg; i++) {
        if (!strcmp(outer.segs[i].name, "__PRELINK_INFO")) pi_seg = &outer.segs[i];
        else if (!strcmp(outer.segs[i].name, "__PRELINK_TEXT")) pt_seg = &outer.segs[i];
    }
    if (!pi_seg || !pt_seg) { fprintf(stderr, "Reclaim: missing PRELINK segments\n"); goto done; }
    for (size_t i = 0; i < outer.nseg; i++) {
        struct rc_seg *s = &outer.segs[i];
        if (s->fileoff > input_len || s->filesize > input_len - s->fileoff) {
            fprintf(stderr, "Reclaim: segment range out of bounds\n"); goto done;
        }
    }

    /* 3. Parse the prelink plist XML. */
    const uint8_t *xml_bytes = input + pi_seg->fileoff;
    void *nul = memchr(xml_bytes, 0, pi_seg->filesize);
    if (!nul) { fprintf(stderr, "Reclaim: unterminated prelink XML\n"); goto done; }
    size_t xml_len = (size_t)((const uint8_t *)nul - xml_bytes);
    struct rc_parse pstate = { .cur = (const char *)xml_bytes, .end = (const char *)xml_bytes + xml_len };
    while (pstate.cur < pstate.end && (*pstate.cur == ' ' || *pstate.cur == '\n' || *pstate.cur == '\r' || *pstate.cur == '\t')) pstate.cur++;
    xml_root = rc_parse_element(&pstate);
    if (!xml_root) {
        size_t off = (size_t)(pstate.cur - (const char *)xml_bytes);
        size_t ctx_lo = off > 40 ? off - 40 : 0;
        size_t ctx_hi = off + 40 < xml_len ? off + 40 : xml_len;
        fprintf(stderr, "Reclaim: XML parse failed at byte %zu/%zu\n", off, xml_len);
        fprintf(stderr, "Context: %.*s\n", (int)(ctx_hi - ctx_lo), (const char *)(xml_bytes + ctx_lo));
        goto done;
    }
    if (rc_idmap_collect(xml_root, &idmap) != 0) { fprintf(stderr, "Reclaim: duplicate XML ID\n"); goto done; }
    struct rc_active active = {0};
    const char *derr = NULL;
    plist = rc_decode(xml_root, &idmap, &active, &derr);
    free(active.ids);
    if (!plist) { fprintf(stderr, "Reclaim: decode: %s\n", derr ? derr : "?"); goto done; }
    if (plist->type != RC_DICT) { fprintf(stderr, "Reclaim: root not dict\n"); goto done; }

    rc_value *info = rc_dict_get(plist, "_PrelinkInfoDictionary");
    rc_value *slide = rc_dict_get(plist, "_PrelinkLinkKASLROffsets");
    if (!info || info->type != RC_ARRAY) { fprintf(stderr, "Reclaim: no _PrelinkInfoDictionary\n"); goto done; }
    if (!slide || slide->type != RC_DATA || slide->data.n < 4) {
        fprintf(stderr, "Reclaim: missing/short slide table\n"); goto done;
    }

    /* 4. Build per-bundle images. */
    for (size_t i = 0; i < info->array.n; i++) {
        rc_value *entry = info->array.items[i];
        if (entry->type != RC_DICT) { fprintf(stderr, "Reclaim: entry not dict\n"); goto done; }
        rc_value *bid = rc_dict_get(entry, "CFBundleIdentifier");
        if (!bid || bid->type != RC_STRING) { fprintf(stderr, "Reclaim: entry missing CFBundleIdentifier\n"); goto done; }
        for (size_t j = 0; j < images.n; j++)
            if (images.items[j].bundle_id_len == bid->str.n && !memcmp(images.items[j].bundle_id, bid->str.s, bid->str.n)) {
                fprintf(stderr, "Reclaim: duplicate bundle ID\n"); goto done;
            }
        if (images.n == images.cap) {
            size_t c = images.cap ? images.cap * 2 : 32;
            images.items = realloc(images.items, c * sizeof(struct rc_image));
            images.cap = c;
        }
        struct rc_image *im = &images.items[images.n++];
        memset(im, 0, sizeof(*im));
        im->bundle_id = malloc(bid->str.n + 1);
        memcpy(im->bundle_id, bid->str.s, bid->str.n);
        im->bundle_id[bid->str.n] = 0;
        im->bundle_id_len = bid->str.n;
        rc_value *la = rc_dict_get(entry, "_PrelinkExecutableLoadAddr");
        im->load_addr = (la && la->type == RC_INTEGER) ? la->integer : 0;
        if (im->load_addr) {
            uint64_t fo;
            if (rc_fileoff(&outer, im->load_addr, 1, &fo) != 0) {
                fprintf(stderr, "Reclaim: bundle %s load addr unbacked\n", im->bundle_id); goto done;
            }
            const char *ierr = NULL;
            if (rc_parse_macho(input, input_len, fo, &im->macho, &ierr) != 0) {
                fprintf(stderr, "Reclaim: inner Mach-O for %s: %s\n", im->bundle_id, ierr); goto done;
            }
        }
    }

    /* 5. Validate removals and mark retired. Missing bundles are tolerated so
     * the reclaim pass is idempotent: an intermediate kernel from a prior
     * reclaim (e.g. the combined-donor flow) simply has nothing to do for the
     * already-gone bundles. */
    retired_ids = calloc(RECLAIM_BUNDLE_COUNT + REPLACE_BUNDLE_COUNT, sizeof(char *));
    for (size_t k = 0; k < RECLAIM_BUNDLE_COUNT; k++) {
        struct rc_image *im = rc_images_find(&images, RECLAIM_BUNDLES[k], strlen(RECLAIM_BUNDLES[k]));
        if (!im) continue;
        im->retired = true;
        retired_ids[n_retired++] = im->bundle_id;
    }
    /* Replacement bundles: free the same space, keep PRELINK_INFO out so the
     * graft step inserts a fresh entry, but skip the live-dependent check
     * since a new image with the same bundle id will take its place. */
    for (size_t k = 0; k < REPLACE_BUNDLE_COUNT; k++) {
        struct rc_image *im = rc_images_find(&images, REPLACE_BUNDLES[k], strlen(REPLACE_BUNDLES[k]));
        if (!im) { fprintf(stderr, "Reclaim: missing replacement bundle %s\n", REPLACE_BUNDLES[k]); goto done; }
        im->retired = true;
        retired_ids[n_retired++] = im->bundle_id;
    }
    for (size_t i = 0; i < info->array.n; i++) {
        rc_value *entry = info->array.items[i];
        rc_value *bid = rc_dict_get(entry, "CFBundleIdentifier");
        bool is_retired = false;
        for (size_t k = 0; k < RECLAIM_BUNDLE_COUNT; k++) {
            size_t rl = strlen(RECLAIM_BUNDLES[k]);
            if (rl == bid->str.n && !memcmp(RECLAIM_BUNDLES[k], bid->str.s, rl)) { is_retired = true; break; }
        }
        for (size_t k = 0; !is_retired && k < REPLACE_BUNDLE_COUNT; k++) {
            size_t rl = strlen(REPLACE_BUNDLES[k]);
            if (rl == bid->str.n && !memcmp(REPLACE_BUNDLES[k], bid->str.s, rl)) { is_retired = true; break; }
        }
        if (is_retired) continue;
        rc_value *libs = rc_dict_get(entry, "OSBundleLibraries");
        if (!libs || libs->type != RC_DICT) continue;
        for (size_t j = 0; j < libs->dict.n; j++) {
            for (size_t k = 0; k < RECLAIM_BUNDLE_COUNT; k++) {
                size_t rl = strlen(RECLAIM_BUNDLES[k]);
                if (rl == libs->dict.key_lens[j] && !memcmp(libs->dict.keys[j], RECLAIM_BUNDLES[k], rl)) {
                    fprintf(stderr, "Reclaim: live bundle %s depends on retired %s\n",
                            bid->str.s, RECLAIM_BUNDLES[k]);
                    goto done;
                }
            }
        }
    }

    /* 6. Build retired range list. */
    for (size_t i = 0; i < images.n; i++) {
        if (!images.items[i].retired) continue;
        for (size_t j = 0; j < images.items[i].macho.nseg; j++) {
            struct rc_seg *s = &images.items[i].macho.segs[j];
            if (s->vmsize) rc_ranges_add(&retired, s->vmaddr, s->vmaddr + s->vmsize);
        }
    }
    for (size_t i = 0; i < images.n; i++) {
        if (images.items[i].retired) continue;
        for (size_t j = 0; j < images.items[i].macho.nseg; j++) {
            struct rc_seg *s = &images.items[i].macho.segs[j];
            if (!s->vmsize) continue;
            for (size_t r = 0; r < retired.n; r++) {
                uint64_t lo = s->vmaddr > retired.items[r].lo ? s->vmaddr : retired.items[r].lo;
                uint64_t hi_s = s->vmaddr + s->vmsize, hi_r = retired.items[r].hi;
                uint64_t hi = hi_s < hi_r ? hi_s : hi_r;
                if (lo < hi) {
                    fprintf(stderr, "Reclaim: retired region overlaps live bundle %s\n", images.items[i].bundle_id);
                    goto done;
                }
            }
        }
    }

    /* 7. Parse slide table and filter. Load = little-endian u32 count + count*u32 rvas. */
    uint32_t slot_count;
    memcpy(&slot_count, slide->data.bytes, 4);
    if (slide->data.n != 4 + (size_t)slot_count * 4) {
        fprintf(stderr, "Reclaim: invalid slide table size\n"); goto done;
    }
    all_slots = malloc(slot_count * sizeof(uint64_t));
    for (uint32_t i = 0; i < slot_count; i++) {
        uint32_t rva;
        memcpy(&rva, slide->data.bytes + 4 + i * 4, 4);
        all_slots[i] = pt_seg->vmaddr + rva;
        uint64_t fo;
        if (rc_fileoff(&outer, all_slots[i], 8, &fo) != 0) {
            fprintf(stderr, "Reclaim: slide slot %#llx unbacked\n", (unsigned long long)all_slots[i]);
            goto done;
        }
    }
    kept_slots = malloc(slot_count * sizeof(uint64_t));
    for (uint32_t i = 0; i < slot_count; i++) {
        uint64_t slot = all_slots[i];
        if (rc_retired(&retired, slot, 8)) continue;
        uint64_t fo; rc_fileoff(&outer, slot, 8, &fo);
        uint64_t target;
        memcpy(&target, input + fo, 8);
        if (rc_retired(&retired, target, 1)) {
            fprintf(stderr, "Reclaim: inbound tracked pointer at %#llx -> %#llx\n",
                    (unsigned long long)slot, (unsigned long long)target);
            goto done;
        }
        kept_slots[n_kept++] = slot;
    }

    /* 8. Code-reference scan on retained __TEXT_EXEC with sanity window. */
    for (size_t i = 0; i < images.n; i++) {
        if (images.items[i].retired) continue;
        for (size_t j = 0; j < images.items[i].macho.nseg; j++) {
            struct rc_seg *s = &images.items[i].macho.segs[j];
            if (strcmp(s->name, "__TEXT_EXEC")) continue;
            if (!s->filesize) continue;
            uint64_t sfo;
            if (rc_fileoff(&outer, s->vmaddr, s->filesize, &sfo) != 0) {
                fprintf(stderr, "Reclaim: __TEXT_EXEC unbacked for %s\n", images.items[i].bundle_id);
                goto done;
            }
            size_t count = s->filesize / 4;
            for (size_t k = 0; k < count; k++) {
                uint32_t w;
                memcpy(&w, input + sfo + k * 4, 4);
                uint64_t pc = s->vmaddr + k * 4;
                int bits = 0, shift = 0;
                if ((w & 0x7c000000u) == 0x14000000u) { bits = 26; shift = 0; }
                if ((w & 0xff000010u) == 0x54000000u ||
                    (w & 0x7e000000u) == 0x34000000u ||
                    (w & 0x3b000000u) == 0x18000000u) { bits = 19; shift = 5; }
                else if ((w & 0x7e000000u) == 0x36000000u) { bits = 14; shift = 5; }
                if (!bits) continue;
                int64_t imm = (int64_t)((w >> shift) & ((1u << bits) - 1u));
                int64_t sign = 1LL << (bits - 1);
                imm = (imm ^ sign) - sign;
                uint64_t target = pc + (int64_t)imm * 4;
                if (!rc_retired(&retired, target, 1)) continue;
                if (k < 2) continue;
                if (a64_window_decodable(input + sfo + k * 4 - 8, 20)) {
                    fprintf(stderr, "Reclaim: live code reference at %#llx\n", (unsigned long long)pc);
                    goto done;
                }
            }
        }
    }

    /* 9. Copy input -> output and apply bulk zeroing + section-descriptor retirement. */
    output = malloc(input_len);
    if (!output) goto done;
    memcpy(output, input, input_len);
    for (size_t i = 0; i < images.n; i++) {
        if (!images.items[i].retired) continue;
        struct rc_image *im = &images.items[i];
        /* Decide whether this bundle is a pure retire or a replacement.
         * For replacement we shrink the __TEXT segment to just the mach-o
         * header so the rest of the kext's VM range is returned to the
         * free-gap pool in find_gaps. */
        bool is_replacement = false;
        for (size_t k = 0; k < REPLACE_BUNDLE_COUNT; k++) {
            if (!strcmp(im->bundle_id, REPLACE_BUNDLES[k])) { is_replacement = true; break; }
        }
        uint64_t header_fo; rc_fileoff(&outer, im->load_addr, 1, &header_fo);
        uint32_t cmdsize; memcpy(&cmdsize, input + header_fo + 20, 4);
        size_t header_size = 32 + cmdsize;
        /* Zero per-segment bytes. */
        for (size_t j = 0; j < im->macho.nseg; j++) {
            struct rc_seg *s = &im->macho.segs[j];
            if (!strcmp(s->name, "__TEXT")) {
                uint64_t start; if (rc_fileoff(&outer, s->vmaddr, s->filesize, &start) != 0) {
                    fprintf(stderr, "Reclaim: __TEXT unbacked\n"); goto done; }
                if (start != header_fo || header_size > s->filesize) {
                    fprintf(stderr, "Reclaim: unexpected header placement\n"); goto done; }
                memset(output + start + header_size, 0, s->filesize - header_size);
            } else if (s->filesize) {
                uint64_t start; if (rc_fileoff(&outer, s->vmaddr, s->filesize, &start) != 0) {
                    fprintf(stderr, "Reclaim: segment unbacked\n"); goto done; }
                memset(output + start, 0, s->filesize);
            }
        }
        /* Retire section descriptors for every LC_SEGMENT_64 in the retired bundle. */
        for (size_t c = 0; c < im->macho.ncmd; c++) {
            if (im->macho.cmds[c].cmd != 25) continue;
            size_t off = im->macho.cmds[c].offset, sz2 = im->macho.cmds[c].size;
            char name[17]; memcpy(name, output + off + 8, 16); name[16] = 0;
            /* right-trim */ for (int t = 15; t >= 0 && name[t] == 0; t--) name[t] = 0;
            if (strcmp(name, "__TEXT") != 0) memset(output + off + 24, 0, 32);
            (void)is_replacement;
            uint32_t zero = 0;
            memcpy(output + off + 64, &zero, 4);
            if (sz2 > 72) memset(output + off + 72, 0, sz2 - 72);
        }
    }

    /* 9b. Zero mach-o headers of retired kexts that sit in the trailing
     * contiguous retired cluster of __PRELINK_TEXT. walk_headers scans the
     * chain from the start and terminates on the first zero magic, requiring
     * all remaining bytes to be zero. By zeroing trailing-cluster headers we
     * shrink the effective chain end backward, enlarging the pt_gap that
     * contains the new chain_end so slim donor headers fit after the chain. */
    {
        /* Build a sorted list of __TEXT vmaddrs for every image in __PRELINK_TEXT. */
        struct { uint64_t vmaddr; size_t img_idx; bool retired; } *rows = NULL;
        size_t nrows = 0, cap = 0;
        for (size_t i = 0; i < images.n; i++) {
            struct rc_image *im = &images.items[i];
            for (size_t j = 0; j < im->macho.nseg; j++) {
                struct rc_seg *s = &im->macho.segs[j];
                if (strcmp(s->name, "__TEXT")) continue;
                if (s->vmaddr < pt_seg->vmaddr || s->vmaddr >= pt_seg->vmaddr + pt_seg->vmsize) continue;
                if (nrows == cap) { cap = cap ? cap * 2 : 64; rows = realloc(rows, cap * sizeof(*rows)); }
                rows[nrows].vmaddr = s->vmaddr; rows[nrows].img_idx = i; rows[nrows].retired = im->retired;
                nrows++;
                break;
            }
        }
        /* Insertion-sort by vmaddr (lists are short). */
        for (size_t a = 1; a < nrows; a++)
            for (size_t b = a; b > 0 && rows[b-1].vmaddr > rows[b].vmaddr; b--) {
                __typeof__(rows[0]) t = rows[b-1]; rows[b-1] = rows[b]; rows[b] = t;
            }
        /* Trailing retired cluster: from the end, zero every retired header
         * until the first non-retired kext. */
        for (ssize_t r = (ssize_t)nrows - 1; r >= 0; r--) {
            if (!rows[r].retired) break;
            struct rc_image *im = &images.items[rows[r].img_idx];
            uint64_t header_fo; if (rc_fileoff(&outer, im->load_addr, 1, &header_fo) != 0) continue;
            uint32_t cmdsize; memcpy(&cmdsize, output + header_fo + 20, 4);
            size_t header_size = 32 + cmdsize;
            memset(output + header_fo, 0, header_size);
        }
        free(rows);
    }

    /* 10. Mutate plist: filter _PrelinkInfoDictionary and replace _PrelinkLinkKASLROffsets. */
    rc_value *new_info = rc_new(RC_ARRAY);
    for (size_t i = 0; i < info->array.n; i++) {
        rc_value *entry = info->array.items[i];
        rc_value *bid = rc_dict_get(entry, "CFBundleIdentifier");
        bool is_retired = false;
        for (size_t k = 0; k < RECLAIM_BUNDLE_COUNT; k++) {
            size_t rl = strlen(RECLAIM_BUNDLES[k]);
            if (rl == bid->str.n && !memcmp(RECLAIM_BUNDLES[k], bid->str.s, rl)) { is_retired = true; break; }
        }
        for (size_t k = 0; !is_retired && k < REPLACE_BUNDLE_COUNT; k++) {
            size_t rl = strlen(REPLACE_BUNDLES[k]);
            if (rl == bid->str.n && !memcmp(REPLACE_BUNDLES[k], bid->str.s, rl)) { is_retired = true; break; }
        }
        if (is_retired) { rc_free(entry); info->array.items[i] = NULL; continue; }
        rc_array_append(new_info, entry);
        info->array.items[i] = NULL;
    }
    free(info->array.items);
    info->array.items = new_info->array.items;
    info->array.n = new_info->array.n;
    info->array.cap = new_info->array.cap;
    free(new_info);

    rc_value *new_slide = rc_new(RC_DATA);
    new_slide->data.n = 4 + n_kept * 4;
    new_slide->data.bytes = malloc(new_slide->data.n);
    uint32_t nk32 = (uint32_t)n_kept;
    memcpy(new_slide->data.bytes, &nk32, 4);
    for (size_t i = 0; i < n_kept; i++) {
        uint32_t rva = (uint32_t)(kept_slots[i] - pt_seg->vmaddr);
        memcpy(new_slide->data.bytes + 4 + i * 4, &rva, 4);
    }
    rc_dict_set_take(plist, "_PrelinkLinkKASLROffsets", new_slide);

    /* 11. Encode plist. Bundle set = original CFBundleIdentifiers of ALL entries
     * (including retired) — matches Python `set(k.entries)` at encode time. */
    struct rc_bundles bundles = {0};
    bundles.ids = calloc(images.n, sizeof(const char *));
    bundles.lens = calloc(images.n, sizeof(size_t));
    for (size_t i = 0; i < images.n; i++) {
        bundles.ids[bundles.n] = images.items[i].bundle_id;
        bundles.lens[bundles.n] = images.items[i].bundle_id_len;
        bundles.n++;
    }
    struct rc_strtab strtab = {0};
    rc_count_strings(&strtab, plist);
    rc_next_id = 0;
    rc_encode(&new_xml, &strtab, &bundles, plist);
    free(strtab.texts); free(strtab.lens); free(strtab.counts); free(strtab.ids); free(strtab.seen);
    free((void *)bundles.ids); free(bundles.lens);

    if (new_xml.len >= pi_seg->filesize) {
        fprintf(stderr, "Reclaim: rewritten metadata exceeds PRELINK_INFO capacity (%zu >= %llu)\n",
                new_xml.len, (unsigned long long)pi_seg->filesize);
        goto done;
    }
    memcpy(output + pi_seg->fileoff, new_xml.data, new_xml.len);
    memset(output + pi_seg->fileoff + new_xml.len, 0, pi_seg->filesize - new_xml.len);

    /* 12. Round-trip verification matching Python's final asserts. */
    {
        struct rc_macho vouter = {0};
        const char *verr = NULL;
        if (rc_parse_macho(output, input_len, 0, &vouter, &verr) != 0) {
            fprintf(stderr, "Reclaim: verify outer: %s\n", verr); rc_macho_free(&vouter); goto done;
        }
        /* Pull the new PRELINK_INFO back */
        struct rc_seg *vpi = NULL, *vpt = NULL;
        for (size_t i = 0; i < vouter.nseg; i++) {
            if (!strcmp(vouter.segs[i].name, "__PRELINK_INFO")) vpi = &vouter.segs[i];
            else if (!strcmp(vouter.segs[i].name, "__PRELINK_TEXT")) vpt = &vouter.segs[i];
        }
        if (!vpi || !vpt) { fprintf(stderr, "Reclaim: verify missing PRELINK\n"); rc_macho_free(&vouter); goto done; }
        const uint8_t *vxml = output + vpi->fileoff;
        void *vnul = memchr(vxml, 0, vpi->filesize);
        if (!vnul) { fprintf(stderr, "Reclaim: verify unterminated XML\n"); rc_macho_free(&vouter); goto done; }
        size_t vxml_len = (size_t)((const uint8_t *)vnul - vxml);
        struct rc_parse vp = { .cur = (const char *)vxml, .end = (const char *)vxml + vxml_len };
        while (vp.cur < vp.end && (*vp.cur == ' ' || *vp.cur == '\n' || *vp.cur == '\r' || *vp.cur == '\t')) vp.cur++;
        rc_xml *vroot = rc_parse_element(&vp);
        if (!vroot) { fprintf(stderr, "Reclaim: verify XML parse\n"); rc_macho_free(&vouter); goto done; }
        struct rc_idmap vmap = {0};
        if (rc_idmap_collect(vroot, &vmap) != 0) { fprintf(stderr, "Reclaim: verify dup ID\n"); rc_xml_free(vroot); free(vmap.rows); rc_macho_free(&vouter); goto done; }
        struct rc_active vactive = {0};
        const char *vderr = NULL;
        rc_value *vplist = rc_decode(vroot, &vmap, &vactive, &vderr);
        free(vactive.ids); rc_xml_free(vroot); free(vmap.rows);
        if (!vplist) { fprintf(stderr, "Reclaim: verify decode: %s\n", vderr ? vderr : "?"); rc_macho_free(&vouter); goto done; }
        rc_value *vinfo = rc_dict_get(vplist, "_PrelinkInfoDictionary");
        rc_value *vslide = rc_dict_get(vplist, "_PrelinkLinkKASLROffsets");
        if (!vinfo || vinfo->type != RC_ARRAY || !vslide || vslide->type != RC_DATA) {
            fprintf(stderr, "Reclaim: verify missing fields\n"); rc_free(vplist); rc_macho_free(&vouter); goto done;
        }
        /* Verify no retired bundles present */
        for (size_t i = 0; i < vinfo->array.n; i++) {
            rc_value *entry = vinfo->array.items[i];
            rc_value *bid = rc_dict_get(entry, "CFBundleIdentifier");
            for (size_t k = 0; k < RECLAIM_BUNDLE_COUNT; k++) {
                size_t rl = strlen(RECLAIM_BUNDLES[k]);
                if (rl == bid->str.n && !memcmp(RECLAIM_BUNDLES[k], bid->str.s, rl)) {
                    fprintf(stderr, "Reclaim: verify kept retired bundle\n");
                    rc_free(vplist); rc_macho_free(&vouter); goto done;
                }
            }
            for (size_t k = 0; k < REPLACE_BUNDLE_COUNT; k++) {
                size_t rl = strlen(REPLACE_BUNDLES[k]);
                if (rl == bid->str.n && !memcmp(REPLACE_BUNDLES[k], bid->str.s, rl)) {
                    fprintf(stderr, "Reclaim: verify kept replaced bundle\n");
                    rc_free(vplist); rc_macho_free(&vouter); goto done;
                }
            }
        }
        /* Slide table byte-equality */
        if (vslide->data.n != 4 + n_kept * 4 ||
            memcmp(vslide->data.bytes, new_slide ? new_slide->data.bytes : NULL, vslide->data.n)) {
            /* new_slide pointer was moved into plist via rc_dict_set_take; use plist lookup instead. */
            rc_value *orig = rc_dict_get(plist, "_PrelinkLinkKASLROffsets");
            if (!orig || orig->type != RC_DATA || vslide->data.n != orig->data.n ||
                memcmp(vslide->data.bytes, orig->data.bytes, orig->data.n)) {
                fprintf(stderr, "Reclaim: verify slide table mismatch\n");
                rc_free(vplist); rc_macho_free(&vouter); goto done;
            }
        }
        /* Retained image byte-equality: for each retained bundle's segments
         * (vmaddr+filesize), input and output ranges match. */
        for (size_t i = 0; i < images.n; i++) {
            if (images.items[i].retired) continue;
            for (size_t j = 0; j < images.items[i].macho.nseg; j++) {
                struct rc_seg *s = &images.items[i].macho.segs[j];
                if (!s->filesize || !s->vmaddr) continue;
                uint64_t ofo;
                if (rc_fileoff(&outer, s->vmaddr, s->filesize, &ofo) != 0) {
                    fprintf(stderr, "Reclaim: verify retained image unbacked\n");
                    rc_free(vplist); rc_macho_free(&vouter); goto done;
                }
                if (memcmp(input + ofo, output + ofo, s->filesize)) {
                    fprintf(stderr, "Reclaim: verify retained image changed: %s\n", images.items[i].bundle_id);
                    rc_free(vplist); rc_macho_free(&vouter); goto done;
                }
            }
        }
        /* Pointer-at-slot preservation: every kept slot points to the same value. */
        for (size_t i = 0; i < n_kept; i++) {
            uint64_t fo; rc_fileoff(&outer, kept_slots[i], 8, &fo);
            uint64_t a, b;
            memcpy(&a, input + fo, 8);
            memcpy(&b, output + fo, 8);
            if (a != b) {
                fprintf(stderr, "Reclaim: verify slide pointer changed at %#llx\n", (unsigned long long)kept_slots[i]);
                rc_free(vplist); rc_macho_free(&vouter); goto done;
            }
        }
        rc_free(vplist);
        rc_macho_free(&vouter);
    }

    /* 13. Publish. Write to a temporary file and link to destination, so an
     * existing path is never overwritten (matches Python os.link). */
    {
        char tmp[PATH_MAX];
        int w = snprintf(tmp, sizeof(tmp), "%s.XXXXXX", output_path);
        if (w < 0 || (size_t)w >= sizeof(tmp)) { fprintf(stderr, "Reclaim: output path too long\n"); goto done; }
        int tfd = mkstemp(tmp);
        if (tfd < 0) { perror("mkstemp"); goto done; }
        ssize_t written = write(tfd, output, input_len);
        if (written != (ssize_t)input_len) {
            fprintf(stderr, "Reclaim: short write\n"); close(tfd); unlink(tmp); goto done;
        }
        if (close(tfd) != 0) { perror("close"); unlink(tmp); goto done; }
        if (link(tmp, output_path) != 0) {
            fprintf(stderr, "Reclaim: cannot link %s -> %s: %s\n", tmp, output_path, strerror(errno));
            unlink(tmp); goto done;
        }
        unlink(tmp);
    }

    /* Mirror the Python tool's console output so existing callers' logs are stable. */
    {
        /* Sort retired ids alphabetically — Python does ', '.join(sorted(removed)). */
        char **sorted = malloc(n_retired * sizeof(char *));
        for (size_t i = 0; i < n_retired; i++) sorted[i] = retired_ids[i];
        for (size_t i = 0; i < n_retired; i++)
            for (size_t j = i + 1; j < n_retired; j++)
                if (strcmp(sorted[i], sorted[j]) > 0) {
                    char *t = sorted[i]; sorted[i] = sorted[j]; sorted[j] = t;
                }
        printf("Retired: ");
        for (size_t i = 0; i < n_retired; i++) printf("%s%s", sorted[i], i + 1 < n_retired ? ", " : "");
        printf("\nPreserved %zu slide slots; metadata %zu bytes\n", n_kept, new_xml.len);
        free(sorted);
    }

    rc = 0;

done:
    free(new_xml.data);
    free(input);
    free(output);
    rc_macho_free(&outer);
    rc_xml_free(xml_root);
    free(idmap.rows);
    rc_free(plist);
    rc_images_free(&images);
    free(retired.items);
    free(retired_ids);
    free(kept_slots);
    free(all_slots);
    /* no capstone to close */
    return rc;
}

#endif /* KEXTPORT_RECLAIM_H */
