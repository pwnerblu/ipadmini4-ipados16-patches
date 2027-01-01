/*
 * dtmerge.c
 *
 * Adds iPadOS 17.x or 18.x device tree properties to the iPad mini 4's 15.8.x device tree, taking them from
 * the iPad 6's 17.x device tree or the iPad 7's 18.x one (the iPad 6 has no iPadOS 18).
 *
 * Most of what the donor has and the mini 4 lacks is donor hardware (CPU tables, SEP size, memory
 * protection, ...), and a device tree does not say which is which. So only the properties in rules[] are
 * taken, and everything else that is missing is listed but left alone. Nothing the mini 4 already has is
 * ever changed or removed.
 *
 * No offsets are hardcoded: both trees are parsed, and nodes and properties are looked up by name.
 *
 * Usage:
 *   cc -O2 -Wall -Wextra -o dtmerge dtmerge.c
 *   ./dtmerge <mini 4 15.8.x DeviceTree.raw> <iPad 6 17.x or iPad 7 18.x DeviceTree.raw> <output DeviceTree.raw>
 *
 * Takes raw device trees (no im4p). No output is written if anything does not match.
 */

#include <errno.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define NAME_LEN    32
#define PLACEHOLDER 0x80000000u /* set in a property's length: iBoot fills in the value */
#define MAX_DEPTH   16
#define MAX_FILE    (16u << 20)

/* ------------------------------------------------------------------ rules */

enum kind { U32, U64, STRING, SYSCFG /* placeholder that iBoot reads from syscfg */ };

enum how {
    COPY,
    BOARD, /* the board name, taken from the mini 4's own "compatible" */
    MEMORY, /* only if both devices have the same memory class */
    OFF,    /* must be 0: a state that is only switched on for special boots */
    CONSOLE /* the handle of the console UART. Handles differ per tree, so the mini 4's own is used */
};

/* A node that does not exist on the mini 4 is created. */
static const struct rule {
    const char *node, *prop;
    enum kind kind;
    enum how how;
    int ios18; /* new in 18.x, so nothing is said when an iPad 6 tree lacks it */
} rules[] = {
    { "/", "country-of-origin", SYSCFG, COPY, 0 },
    { "/", "target-sub-type", STRING, BOARD, 0 },
    { "/", "device-tree-tag", STRING, COPY, 0 },

    /* Free memory (MB) at which the kernel starts closing apps. New in the 17.0 kernel. */
    { "/defaults", "kern.memstat_pressure_mb", U32, MEMORY, 0 },
    { "/defaults", "kern.memstat_idle_mb", U32, MEMORY, 0 },
    { "/defaults", "kern.memstat_critical_mb", U32, MEMORY, 0 },

    { "/product", "app-macho-architecture", STRING, COPY, 0 },
    { "/product", "multiuser-sessions", U32, COPY, 0 },
    { "/product", "has-boot-chime", U32, COPY, 0 },
    { "/product", "has-applelpm", U32, COPY, 0 },
    { "/product", "framebuffer-identifier", STRING, COPY, 0 }, /* not in 17.0 */
    { "/product", "chrome-identifier", STRING, COPY, 0 },      /* not in 17.0 */

    /* Time limits for kernel code. Release kernels look for the node but do not know these four. */
    { "/machine-timeouts", "interrupt-masked", U64, COPY, 0 },
    { "/machine-timeouts", "interrupt-masked-b", U64, COPY, 0 },
    { "/machine-timeouts", "interrupt-masked-debug-mode", U32, COPY, 0 },
    { "/machine-timeouts", "sched-preemption-disable-mode", U32, COPY, 0 },

    /* The 18.x kernel only finds its serial console through this. Without it there is no kernel log on the
     * UART, and with a handle that is not a UART it panics. */
    { "/defaults", "serial-device", U32, CONSOLE, 1 },

    { "/product", "has-exclaves", U32, OFF, 1 },
    { "/product", "exclaves-enabled", U32, OFF, 1 },
    { "/product", "has-virtualization", U32, COPY, 1 }, /* the A8 Apple TV has it too */

    /* Repair environment. iBoot switches an environment on by writing each "value" below it to the property
     * of /chosen named in "property_name", so both halves are needed. */
    { "/chosen", "repair-environment", U32, OFF, 1 },
    { "/chosen", "repair-history", SYSCFG, COPY, 1 },
    { "/osenvironments/repair-environment/set-repair-env", "property_name", STRING, COPY, 1 },
    { "/osenvironments/repair-environment/set-repair-env", "value", U32, COPY, 1 },

    /* darwinOS environments, which work the same way. */
    { "/chosen", "darwinos-security-environment", U32, OFF, 1 },
    { "/osenvironments/macos-darwinos-environment/set-macos-darwinos-env", "property_name", STRING, COPY, 1 },
    { "/osenvironments/macos-darwinos-environment/set-macos-darwinos-env", "value", U32, COPY, 1 },
    { "/osenvironments/embedded-darwinos-environment/set-embedded-darwinos-env", "property_name", STRING, COPY, 1 },
    { "/osenvironments/embedded-darwinos-environment/set-embedded-darwinos-env", "value", U32, COPY, 1 },
    { "/osenvironments/trusted-darwinos-environment/set-trusted-darwinos-env", "property_name", STRING, COPY, 1 },
    { "/osenvironments/trusted-darwinos-environment/set-trusted-darwinos-env", "value", U32, COPY, 1 },
};
#define RULES (sizeof(rules) / sizeof(rules[0]))

/* Why a missing property or node is left out. A rule for a node covers everything below it, and the first
 * match counts. */
static const struct skip {
    const char *node, *prop, *why;
} skips[] = {
    { "/filesystems", "e-apfs", "enhanced APFS is not tested" },
    { "/filesystems/fstab/xart-vol", NULL, "the mini 4 has no xART volume" },
    { "/chosen/lock-regs", NULL, "memory protection hardware" },
    { "/chosen", NULL, "filled in by iBoot, and 15.8.x trees do not have it" },
    { "/defaults", "trm-enabled", "turns USB restricted mode on" },
    { "/defaults", "trm-profile", "turns USB restricted mode on" },
    { "/defaults", "cpx-encryption-mode", "storage encryption" },
    { "/defaults", "sep-size", "SEP firmware" },
    { "/defaults", "sep-is-firmware-payload", "SEP firmware" },
    { "/defaults", "l2-ecc-correctable-panic", "CPU cache hardware" },
    { "/product", "activation-protocol-version", "activation" },
    { "/product", "partition-style", "storage layout" },
    { "/product", "public-key-accelerator", "SEP hardware" },
    { "/product", "primary-calibration-matrix", "display hardware" },
    { "/product", "display-backlight-compensation", "display hardware" },
    { "/product", "display-temp-compensation", "display hardware" },
    { "/product", "ui-floating-live-app", "unclear if it is an iPad 7 feature" },
    { "/product", NULL, "feature of the %s" },
    { "/osenvironments/recovery-environment/image4-allow-magazine-updates", NULL,
      "SEP nonce storage, and 15.8.x has no such property in /chosen" },
    { "/backlight", NULL, "display hardware" },
    { "/dock-orion", NULL, "hardware" },
    { "/buttons", NULL, "hardware" },
    { "/charger", NULL, "hardware" },
    { "/dock", NULL, "hardware" },
};
#define SKIPS (sizeof(skips) / sizeof(skips[0]))

static const char *donor = "iPad 6"; /* what the second tree is from */

/* ---------------------------------------------------------------- helpers */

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

static void *xcalloc(size_t n, size_t size)
{
    void *p = calloc(n ? n : 1, size);
    if (!p) die("out of memory");
    return p;
}

static void *xrealloc(void *p, size_t size)
{
    p = realloc(p, size);
    if (!p) die("out of memory");
    return p;
}

static uint32_t rd32(const uint8_t *p)
{
    return p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}

static void wr32(uint8_t *p, uint32_t v)
{
    for (int i = 0; i < 4; i++) p[i] = (uint8_t)(v >> 8 * i);
}

struct buf {
    uint8_t *p;
    size_t len;
};

static struct buf load(const char *path)
{
    FILE *f = fopen(path, "rb");
    if (!f) die("%s: %s", path, strerror(errno));
    struct buf b = { NULL, 0 };
    size_t n;
    do {
        b.p = xrealloc(b.p, b.len + 65536);
        n = fread(b.p + b.len, 1, 65536, f);
        b.len += n;
        if (b.len > MAX_FILE) die("%s: too large for a device tree", path);
    } while (n);
    if (ferror(f)) die("%s: read error", path);
    fclose(f);
    return b;
}

/* ------------------------------------------------------------ device tree
 *
 * node:     u32 property count, u32 child count, properties, children
 * property: char name[32], u32 length (top bit: placeholder), value padded to 4 bytes
 */

struct prop {
    char name[NAME_LEN + 1];
    const uint8_t *raw; /* the whole property as stored, padding included */
    size_t raw_len;
    uint32_t len; /* of the value */
    int placeholder;
};

struct node {
    struct prop *props;
    struct node **kids;
    uint32_t nprops, nkids;
};

static const uint8_t *value(const struct prop *p) { return p->raw + NAME_LEN + 4; }

static struct prop *find_prop(const struct node *n, const char *name)
{
    for (uint32_t i = 0; i < n->nprops; i++)
        if (!strcmp(n->props[i].name, name)) return &n->props[i];
    return NULL;
}

static int is_string(const struct prop *p)
{
    return p && !p->placeholder && p->len && memchr(value(p), 0, p->len);
}

static const char *node_name(const struct node *n)
{
    const struct prop *p = find_prop(n, "name");
    return is_string(p) ? (const char *)value(p) : "?";
}

static struct node *parse(const char *path, const struct buf *b, size_t *off, int depth)
{
    if (depth > MAX_DEPTH) die("%s: nodes nested too deeply", path);
    if (b->len - *off < 8) die("%s: not a raw device tree (cut off at 0x%zx)", path, *off);
    struct node *n = xcalloc(1, sizeof(*n));
    n->nprops = rd32(b->p + *off);
    n->nkids = rd32(b->p + *off + 4);
    *off += 8;
    if (n->nprops > (b->len - *off) / (NAME_LEN + 4) || n->nkids > (b->len - *off) / 8)
        die("%s: not a raw device tree (extract it from the im4p first)", path);

    n->props = xcalloc(n->nprops, sizeof(*n->props));
    for (uint32_t i = 0; i < n->nprops; i++) {
        struct prop *p = &n->props[i];
        if (b->len - *off < NAME_LEN + 4) die("%s: property cut off at 0x%zx", path, *off);
        p->raw = b->p + *off;
        memcpy(p->name, p->raw, NAME_LEN);
        uint32_t len = rd32(p->raw + NAME_LEN);
        p->placeholder = (len & PLACEHOLDER) != 0;
        p->len = len & ~PLACEHOLDER;
        size_t padded = ((size_t)p->len + 3) & ~(size_t)3;
        if (!p->name[0] || padded > b->len - *off - NAME_LEN - 4)
            die("%s: bad property at 0x%zx", path, *off);
        p->raw_len = NAME_LEN + 4 + padded;
        *off += p->raw_len;
    }
    n->kids = xcalloc(n->nkids, sizeof(*n->kids));
    for (uint32_t i = 0; i < n->nkids; i++) n->kids[i] = parse(path, b, off, depth + 1);
    return n;
}

static size_t tree_size(const struct node *n)
{
    size_t s = 8;
    for (uint32_t i = 0; i < n->nprops; i++) s += n->props[i].raw_len;
    for (uint32_t i = 0; i < n->nkids; i++) s += tree_size(n->kids[i]);
    return s;
}

static uint8_t *write_tree(const struct node *n, uint8_t *o)
{
    wr32(o, n->nprops);
    wr32(o + 4, n->nkids);
    o += 8;
    for (uint32_t i = 0; i < n->nprops; i++) {
        memcpy(o, n->props[i].raw, n->props[i].raw_len);
        o += n->props[i].raw_len;
    }
    for (uint32_t i = 0; i < n->nkids; i++) o = write_tree(n->kids[i], o);
    return o;
}

static struct buf serialize(const struct node *root)
{
    struct buf b;
    b.len = tree_size(root);
    b.p = xcalloc(1, b.len);
    if (write_tree(root, b.p) != b.p + b.len) die("internal error: size mismatch");
    return b;
}

static struct node *load_tree(const char *path, struct buf *b)
{
    size_t off = 0;
    *b = load(path);
    struct node *root = parse(path, b, &off, 0);
    if (off != b->len) die("%s: 0x%zx bytes after the end of the tree", path, b->len - off);
    if (strcmp(node_name(root), "device-tree")) die("%s: the root node is not \"device-tree\"", path);
    return root;
}

static struct node *find_kid(const struct node *n, const char *name, size_t len)
{
    struct node *found = NULL;
    for (uint32_t i = 0; i < n->nkids; i++) {
        const char *k = node_name(n->kids[i]);
        if (strlen(k) != len || memcmp(k, name, len)) continue;
        if (found) die("two nodes are named %s", k);
        found = n->kids[i];
    }
    return found;
}

/* "/" is the root. */
static struct node *find_node(struct node *n, const char *path)
{
    while (n && *path) {
        path += *path == '/';
        size_t len = strcspn(path, "/");
        if (len) n = find_kid(n, path, len);
        path += len;
    }
    return n;
}

static uint32_t max_handle(const struct node *n)
{
    const struct prop *p = find_prop(n, "AAPL,phandle");
    uint32_t m = p && !p->placeholder && p->len == 4 ? rd32(value(p)) : 0;
    for (uint32_t i = 0; i < n->nkids; i++) {
        uint32_t k = max_handle(n->kids[i]);
        if (k > m) m = k;
    }
    return m;
}

static void add_prop(struct node *n, const char *name, const void *data, uint32_t len, int placeholder)
{
    if (strlen(name) >= NAME_LEN) die("property name %s is too long", name);
    struct prop p = { .len = len, .placeholder = placeholder };
    p.raw_len = NAME_LEN + 4 + (((size_t)len + 3) & ~(size_t)3);
    uint8_t *raw = xcalloc(1, p.raw_len);
    memcpy(raw, name, strlen(name));
    memcpy(p.name, name, strlen(name));
    wr32(raw + NAME_LEN, len | (placeholder ? PLACEHOLDER : 0));
    memcpy(raw + NAME_LEN + 4, data, len);
    p.raw = raw;
    n->props = xrealloc(n->props, (n->nprops + 1) * sizeof(*n->props));
    n->props[n->nprops++] = p;
}

/* Parents that are missing are created as well. */
static struct node *add_node(struct node *root, const char *path)
{
    const char *name = strrchr(path, '/') + 1;
    struct node *parent = root;
    if (name != path + 1) {
        size_t len = (size_t)(name - path);
        char *up = xcalloc(1, len);
        memcpy(up, path, len - 1);
        parent = find_node(root, up);
        if (!parent) parent = add_node(root, up);
        free(up);
    }
    uint8_t handle[4];
    uint32_t max = max_handle(root);
    if (!max || max == UINT32_MAX) die("cannot number the new node %s", path);
    wr32(handle, max + 1);
    struct node *n = xcalloc(1, sizeof(*n));
    add_prop(n, "name", name, (uint32_t)strlen(name) + 1, 0);
    add_prop(n, "AAPL,phandle", handle, 4, 0);
    parent->kids = xrealloc(parent->kids, (parent->nkids + 1) * sizeof(*parent->kids));
    parent->kids[parent->nkids++] = n;
    printf("  + %s (new node)\n", path);
    return n;
}

/* ------------------------------------------------------------------ merge */

static int has_model(const struct node *root, const char *a, const char *b)
{
    const struct prop *p = find_prop(root, "model");
    if (!is_string(p)) return 0;
    const char *m = (const char *)value(p);
    return !strcmp(m, a) || !strcmp(m, b);
}

/* First string of "compatible", e.g. J96AP. */
static const char *board(const struct node *root)
{
    const struct prop *p = find_prop(root, "compatible");
    if (!is_string(p) || !value(p)[0]) die("no board name in the root node");
    return (const char *)value(p);
}

static int same_value(struct node *a, struct node *b, const char *path, const char *name)
{
    struct node *x = find_node(a, path), *y = find_node(b, path);
    const struct prop *p = x ? find_prop(x, name) : NULL, *q = y ? find_prop(y, name) : NULL;
    return p && q && !p->placeholder && !q->placeholder && p->len == q->len &&
           !memcmp(value(p), value(q), p->len);
}

/* The one node iBoot and the kernel use as the console. */
static void find_console(const struct node *n, const struct node **found)
{
    if (find_prop(n, "boot-console")) {
        if (*found) die("%s and %s are both marked as the console", node_name(*found), node_name(n));
        *found = n;
    }
    for (uint32_t i = 0; i < n->nkids; i++) find_console(n->kids[i], found);
}

/* The handle of the console UART. "compatible" is what the kernel picks its driver by. */
static const struct prop *console(const struct node *root, const char *who, const struct prop **compatible)
{
    const struct node *n = NULL;
    find_console(root, &n);
    if (!n) die("the %s tree has no console UART", who);
    const struct prop *h = find_prop(n, "AAPL,phandle");
    *compatible = find_prop(n, "compatible");
    if (!h || h->placeholder || h->len != 4 || !is_string(*compatible) || !find_prop(n, "reg"))
        die("the console UART in the %s tree is incomplete", who);
    return h;
}

static void check_kind(const struct rule *r, const struct prop *p)
{
    int ok = 0;
    switch (r->kind) {
    case U32: ok = !p->placeholder && p->len == 4; break;
    case U64: ok = !p->placeholder && p->len == 8; break;
    case STRING: ok = is_string(p) && strlen((const char *)value(p)) + 1 == p->len; break;
    case SYSCFG:
        ok = p->placeholder && p->len > 7 && !memcmp(value(p), "syscfg/", 7) && !value(p)[p->len - 1];
        break;
    }
    if (!ok) die("%s %s in the %s tree is not of the expected type", r->node, r->prop, donor);
}

static void print_value(const struct rule *r, const uint8_t *v)
{
    if (r->kind == U32) printf("%u", rd32(v));
    else if (r->kind == U64) printf("%llu", (unsigned long long)(rd32(v) | (uint64_t)rd32(v + 4) << 32));
    else printf("\"%s\"", (const char *)v);
}

static unsigned merge(struct node *mini, struct node *ipad, int ios18)
{
    int same_memory = same_value(mini, ipad, "/defaults", "kern.max_task_pmem") &&
                      same_value(mini, ipad, "/product", "device-perf-memory-class");
    unsigned added = 0;

    for (size_t i = 0; i < RULES; i++) {
        const struct rule *r = &rules[i];
        struct node *from = find_node(ipad, r->node), *to = find_node(mini, r->node);
        const struct prop *p = from ? find_prop(from, r->prop) : NULL;
        if (to && find_prop(to, r->prop)) {
            printf("  = %s %s: already there, kept\n", r->node, r->prop);
            continue;
        }
        if (!p) {
            if (!r->ios18 || ios18) printf("  - %s %s: not in this %s tree\n", r->node, r->prop, donor);
            continue;
        }
        check_kind(r, p);
        const uint8_t *v = value(p);
        uint32_t len = p->len;
        if (r->how == MEMORY && !same_memory) {
            printf("  - %s %s: the memory class differs\n", r->node, r->prop);
            continue;
        }
        if (r->how == BOARD) {
            if (strcmp((const char *)v, board(ipad)))
                die("%s %s is not the %s's board name", r->node, r->prop, donor);
            v = (const uint8_t *)board(mini);
            len = (uint32_t)strlen(board(mini)) + 1;
        }
        if (r->how == OFF && rd32(v)) die("%s %s is %u in the %s tree, not 0", r->node, r->prop, rd32(v), donor);
        if (r->how == CONSOLE) {
            const struct prop *theirs, *ours;
            if (memcmp(v, value(console(ipad, donor, &theirs)), 4))
                die("%s %s is not the %s's console UART", r->node, r->prop, donor);
            v = value(console(mini, "mini 4", &ours));
            if (strcmp((const char *)value(theirs), (const char *)value(ours)))
                die("the mini 4's console UART is a %s, not a %s", (const char *)value(ours),
                    (const char *)value(theirs));
        }
        if (!to) to = add_node(mini, r->node);
        add_prop(to, r->prop, v, len, p->placeholder);
        printf("  + %s %s = ", r->node, r->prop);
        print_value(r, v);
        printf("\n");
        added++;
    }
    return added;
}

static int below(const char *path, const char *node)
{
    size_t n = strlen(node);
    return !strncmp(path, node, n) && (!path[n] || path[n] == '/');
}

static void left_out(const char *path, const char *prop)
{
    const char *why = "unknown, not in the list of dtmerge.c";
    for (size_t i = 0; i < SKIPS; i++)
        if (skips[i].prop ? prop && !strcmp(path, skips[i].node) && !strcmp(prop, skips[i].prop)
                          : below(path, skips[i].node)) {
            why = skips[i].why;
            break;
        }
    const char *who = strstr(why, "%s"); /* only ever at the end */
    printf("  - %s%s%s: %.*s%s\n", path, prop ? " " : " (node)", prop ? prop : "",
           (int)(who ? (size_t)(who - why) : strlen(why)), why, who ? donor : "");
}

/* List what the donor has and the merged tree still lacks. Returns how much of it is below /arm-io, which
 * is all hardware and only counted. */
static unsigned report(const struct node *mini, const struct node *ipad, const char *path)
{
    unsigned hw = 0;
    int arm = below(path, "/arm-io") || below(path, "/cpus");
    for (uint32_t i = 0; i < ipad->nprops; i++) {
        if (find_prop(mini, ipad->props[i].name)) continue;
        if (arm) hw++;
        else left_out(*path ? path : "/", ipad->props[i].name);
    }
    for (uint32_t i = 0; i < ipad->nkids; i++) {
        const char *name = node_name(ipad->kids[i]);
        const struct node *k = NULL;
        for (uint32_t j = 0; j < mini->nkids && !k; j++)
            if (!strcmp(node_name(mini->kids[j]), name)) k = mini->kids[j];
        size_t len = strlen(path) + strlen(name) + 2;
        char *sub = xcalloc(1, len);
        snprintf(sub, len, "%s/%s", path, name);
        if (k) hw += report(k, ipad->kids[i], sub);
        else if (below(sub, "/arm-io") || below(sub, "/cpus")) hw++;
        else left_out(sub, NULL);
        free(sub);
    }
    return hw;
}

/* Every original property must still be there, unchanged and in the same place. */
static void check_kept(const struct node *old, const struct node *new)
{
    if (new->nprops < old->nprops || new->nkids < old->nkids) die("internal error: something was lost");
    for (uint32_t i = 0; i < old->nprops; i++)
        if (old->props[i].raw_len != new->props[i].raw_len ||
            memcmp(old->props[i].raw, new->props[i].raw, old->props[i].raw_len))
            die("internal error: %s changed", old->props[i].name);
    for (uint32_t i = 0; i < old->nkids; i++) check_kept(old->kids[i], new->kids[i]);
}

int main(int argc, char **argv)
{
    if (argc != 4) {
        fprintf(stderr,
                "usage: %s <mini 4 15.8.x DeviceTree.raw> <iPad 6 17.x or iPad 7 18.x DeviceTree.raw> "
                "<output DeviceTree.raw>\n",
                argv[0]);
        return 1;
    }
    struct buf in, in2;
    struct node *mini = load_tree(argv[1], &in), *ipad = load_tree(argv[2], &in2);
    if (!has_model(mini, "iPad5,1", "iPad5,2")) die("%s is not an iPad mini 4 device tree", argv[1]);
    int ios18 = has_model(ipad, "iPad7,11", "iPad7,12");
    if (ios18) donor = "iPad 7";
    else if (!has_model(ipad, "iPad7,5", "iPad7,6"))
        die("%s is not an iPad 6 or iPad 7 device tree", argv[2]);
    const struct prop *tag = find_prop(ipad, "device-tree-tag");
    if (!is_string(tag)) die("%s has no device-tree-tag, so it is not from 17.x or later", argv[2]);

    struct buf same = serialize(mini);
    if (same.len != in.len || memcmp(same.p, in.p, in.len)) die("%s cannot be rebuilt exactly", argv[1]);

    printf("Mini 4: %s, %zu bytes\n", board(mini), in.len);
    printf("%s: %s, %s\n\nMerging:\n", donor, board(ipad), (const char *)value(tag));
    unsigned added = merge(mini, ipad, ios18);
    printf("\nLeft out:\n");
    unsigned hw = report(mini, ipad, "");
    printf("  - %u more in /arm-io and /cpus: hardware\n", hw);

    struct buf out = serialize(mini);
    size_t off = 0;
    struct node *again = parse("output", &out, &off, 0);
    if (off != out.len) die("internal error: the output does not parse");
    off = 0;
    check_kept(parse(argv[1], &in, &off, 0), again);

    FILE *f = fopen(argv[3], "wb");
    if (!f) die("%s: %s", argv[3], strerror(errno));
    int ok = fwrite(out.p, 1, out.len, f) == out.len;
    if (fclose(f) || !ok) {
        remove(argv[3]);
        die("%s: write error", argv[3]);
    }
    printf("\nAdded %u properties, nothing changed or removed. %zu -> %zu bytes: %s\n", added, in.len, out.len,
           argv[3]);
    return 0;
}
