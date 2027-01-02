/*
 * kextport - graft prelinked kexts between arm64 kernelcaches
 *
 * Copies HDQ, Oscar, audio and camera from iPad mini 4 / Darwin 21, or USB drivers
 * from iPad 5th gen / Darwin 22, into a tvOS / Darwin 22 kernelcache,
 * finding free zero-filled space dynamically. USB mode expands kext storage.
 * Cross-build private imports use unique masked instruction windows, xrefs,
 * metaclass reference records and base-vtable checks. Unsupported/ambiguous
 * inputs fail without emitting a kernel. Input files are never overwritten.
 * Build: make bin/kextport-tvos (uses the installed Capstone development files)
 *
 * Adapted from the user's pasted kextport source. Experimental: cross-major
 * private ABI compatibility is not established by instruction matching.
 * --t7001 (off by default) ports the A8X platform and GPU drivers from an iPad Air 2
 * kernel: AppleT7001 (arm-io) and the AppleT7001PMGR methods. See
 * kextport_t7001.h. The result only boots T7001.
 * Usage: ./bin/kextport-tvos <dst_kernel> <src_kernel> <output|--audit>
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <stdbool.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>
#include <limits.h>
#include <sys/wait.h>
/* capstone removed — use in-tree kextport_arm64_decode.h, pulled in by the
 * headers that need it. */
#include "kextport_reclaim.h"

/* Mach-O constants */
#define MH_MAGIC_64      0xfeedfacf
#define LC_SEGMENT_64    0x19
#define LC_SYMTAB        0x02

#pragma pack(push, 1)
struct mach_header_64 {
    uint32_t magic, cputype, cpusubtype, filetype;
    uint32_t ncmds, sizeofcmds, flags, reserved;
};

struct load_command {
    uint32_t cmd, cmdsize;
};

struct segment_command_64 {
    uint32_t cmd, cmdsize;
    char segname[16];
    uint64_t vmaddr, vmsize, fileoff, filesize;
    uint32_t maxprot, initprot, nsects, flags;
};

struct section_64 {
    char sectname[16], segname[16];
    uint64_t addr, size;
    uint32_t offset, align, reloff, nreloc, flags;
    uint32_t reserved1, reserved2, reserved3;
};

struct symtab_command {
    uint32_t cmd, cmdsize;
    uint32_t symoff, nsyms, stroff, strsize;
};
#pragma pack(pop)

/* kmod_info offsets (arm64, packed struct) */
#define KMOD_NAME_OFF    0x10
#define KMOD_VERS_OFF    0x50
#define KMOD_ID_OFF      0x08
#define KMOD_REFCOUNT_OFF 0x90
#define KMOD_REFLIST_OFF 0x94
#define KMOD_ADDR_OFF    0x9c
#define KMOD_SIZE_OFF    0xa4
#define KMOD_HDRSIZE_OFF 0xac
#define KMOD_START_OFF   0xb4
#define KMOD_STOP_OFF    0xbc

#define MAX_SEGS  32
#define MAX_SECTS 32
#define MAX_GAPS  512
#define MAX_KEXTS 256

struct seg_info {
    char name[17];
    uint64_t vmaddr, vmsize, fileoff, filesize;
    uint32_t nsects;
    struct {
        char name[17];
        uint64_t addr, size;
        uint32_t offset;
    } sects[MAX_SECTS];
};

struct kext_seg {
    struct seg_info seg;
};

struct kext_info {
    char bundle_id[256];
    uint64_t load_addr;
    uint64_t size;
    uint64_t source_addr;
    uint64_t kmod_info_addr;
    int nseg;
    struct seg_info segs[8];
};

struct gap {
    uint64_t vmaddr;
    uint64_t fileoff;
    uint64_t size;
};

struct kernel {
    uint8_t *data;
    size_t len;
    int nseg;
    struct seg_info segs[MAX_SEGS];
    uint32_t symoff, nsyms, stroff, strsize;
};

/* ---- helpers ---- */

static int seg_by_name(struct kernel *k, const char *name) {
    for (int i = 0; i < k->nseg; i++)
        if (strcmp(k->segs[i].name, name) == 0) return i;
    return -1;
}

static int64_t vm_to_fileoff(struct kernel *k, uint64_t vm) {
    for (int i = 0; i < k->nseg; i++) {
        struct seg_info *s = &k->segs[i];
        if (vm >= s->vmaddr && vm < s->vmaddr + s->filesize)
            return (int64_t)(vm - s->vmaddr + s->fileoff);
    }
    return -1;
}

static void parse_kernel(struct kernel *k) {
    struct mach_header_64 *mh = (struct mach_header_64 *)k->data;
    if (k->len < 32 || mh->magic != MH_MAGIC_64 || mh->cputype != 0x0100000c || (mh->cpusubtype & 0xffffff) != 0 ||
        mh->sizeofcmds > k->len - 32) {
        fprintf(stderr, "Not a Mach-O 64 file\n");
        exit(1);
    }
    uint32_t off = 32;
    k->nseg = 0;
    for (uint32_t i = 0; i < mh->ncmds; i++) {
        if (off > k->len || k->len - off < 8) { fprintf(stderr,"Truncated load command\n"); exit(1); }
        struct load_command *lc = (struct load_command *)(k->data + off);
        if (lc->cmdsize < 8 || lc->cmdsize > k->len - off || off + lc->cmdsize > 32ULL + mh->sizeofcmds) { fprintf(stderr,"Invalid load command size\n"); exit(1); }
        if (lc->cmd == LC_SEGMENT_64) {
            struct segment_command_64 *sc = (struct segment_command_64 *)(k->data + off);
            if (k->nseg == MAX_SEGS || sc->cmdsize < sizeof(*sc) || sc->nsects > MAX_SECTS ||
                sc->nsects * sizeof(struct section_64) > sc->cmdsize - sizeof(*sc) ||
                sc->fileoff > k->len || sc->filesize > k->len - sc->fileoff) {
                fprintf(stderr,"Invalid outer segment\n"); exit(1);
            }
            struct seg_info *si = &k->segs[k->nseg++];
            memset(si, 0, sizeof(*si));
            memcpy(si->name, sc->segname, 16); si->name[16] = 0;
            si->vmaddr = sc->vmaddr;
            si->vmsize = sc->vmsize;
            si->fileoff = sc->fileoff;
            si->filesize = sc->filesize;
            si->nsects = sc->nsects;
            struct section_64 *sec = (struct section_64 *)(k->data + off + sizeof(struct segment_command_64));
            for (uint32_t j = 0; j < sc->nsects && j < MAX_SECTS; j++) {
                memcpy(si->sects[j].name, sec[j].sectname, 16);
                si->sects[j].name[16] = 0;
                si->sects[j].addr = sec[j].addr;
                si->sects[j].size = sec[j].size;
                si->sects[j].offset = sec[j].offset;
            }
        } else if (lc->cmd == LC_SYMTAB) {
            if (lc->cmdsize < sizeof(struct symtab_command)) exit(1);
            struct symtab_command *st = (struct symtab_command *)(k->data + off);
            k->symoff = st->symoff;
            k->nsyms = st->nsyms;
            k->stroff = st->stroff;
            k->strsize = st->strsize;
        }
        off += lc->cmdsize;
    }
    if (!k->nsyms || k->symoff > k->len || k->nsyms > (k->len-k->symoff)/16 ||
        k->stroff > k->len || k->strsize > k->len-k->stroff) {
        fprintf(stderr,"Missing or invalid symbol table\n"); exit(1);
    }
    for (uint32_t i=0;i<k->nsyms;i++) {
        uint32_t name; memcpy(&name,k->data+k->symoff+i*16,4);
        if(name>=k->strsize || !memchr(k->data+k->stroff+name,0,k->strsize-name)) {
            fprintf(stderr,"Invalid symbol name\n");exit(1);
        }
    }
}

static void parse_kext_segs(struct kernel *k, uint64_t load_addr, struct kext_info *ki) {
    int64_t fo = vm_to_fileoff(k, load_addr);
    if (fo < 0 || k->len-(uint64_t)fo<32) return;
    struct mach_header_64 *mh = (struct mach_header_64 *)(k->data + fo);
    if (mh->magic != MH_MAGIC_64 || mh->sizeofcmds>k->len-(uint64_t)fo-32) return;
    uint32_t off = (uint32_t)fo + 32;
    ki->nseg = 0;
    for (uint32_t i = 0; i < mh->ncmds; i++) {
        if (off > k->len || k->len - off < 8) { fprintf(stderr,"Truncated load command\n"); exit(1); }
        struct load_command *lc = (struct load_command *)(k->data + off);
        if (lc->cmdsize < 8 || lc->cmdsize > k->len - off || off+lc->cmdsize>(uint64_t)fo+32+mh->sizeofcmds) { fprintf(stderr,"Invalid load command size\n"); exit(1); }
        if (lc->cmd == LC_SEGMENT_64) {
            struct segment_command_64 *sc = (struct segment_command_64 *)(k->data + off);
            if (ki->nseg == 8 || sc->cmdsize < sizeof(*sc) || sc->nsects > MAX_SECTS ||
                sc->nsects * sizeof(struct section_64) > sc->cmdsize - sizeof(*sc)) {
                fprintf(stderr,"Invalid kext segment\n"); exit(1);
            }
            struct seg_info *si = &ki->segs[ki->nseg++];
            memset(si, 0, sizeof(*si));
            memcpy(si->name, sc->segname, 16); si->name[16] = 0;
            si->vmaddr = sc->vmaddr;
            si->vmsize = sc->vmsize;
            si->fileoff = sc->fileoff;
            si->filesize = sc->filesize;
            si->nsects = sc->nsects;
            int64_t backing=vm_to_fileoff(k,si->vmaddr);
            if(si->vmsize<si->filesize || (si->filesize &&
                (backing<0 || si->filesize>k->len-(uint64_t)backing))) {
                fprintf(stderr,"Kext segment has no backing\n");exit(1);
            }
            struct section_64 *sec = (struct section_64 *)(k->data + off + sizeof(struct segment_command_64));
            for (uint32_t j = 0; j < sc->nsects && j < MAX_SECTS; j++) {
                memcpy(si->sects[j].name, sec[j].sectname, 16);
                si->sects[j].name[16] = 0;
                si->sects[j].addr = sec[j].addr;
                si->sects[j].size = sec[j].size;
                si->sects[j].offset = sec[j].offset;
            }
        }
        off += lc->cmdsize;
    }
}

static void protect_slide_slots(struct kernel *, const struct seg_info *, uint8_t *);

/* Only allocate outside every embedded kext's declared VM ranges.
 * Zero bytes inside a live segment include BSS, vtables and reserved storage. */
/* Set when the caller wants find_gaps to treat retired bundles' __TEXT bodies
 * as free (sandbox-replacement flow needs a MB-scale contiguous RO slot that
 * only a reclaimed __TEXT can provide). For USB-only the default (busy) keeps
 * the single large chain-tail gap intact for new mach-o header placement. */
static bool expose_retired_text = false;
static bool audio_enabled;
static bool camera_enabled;
static bool biometric_enabled;
static bool t7001_enabled;
static int find_gaps(struct kernel *k, const char *segname, uint64_t min_size,
                     struct gap *gaps, int max_gaps)
{
    int si = seg_by_name(k, segname), pt = seg_by_name(k, "__PRELINK_TEXT");
    if (si < 0 || pt < 0) return 0;
    struct seg_info *s = &k->segs[si], *headers = &k->segs[pt];
    uint8_t *busy = calloc(s->filesize, 1);
    protect_slide_slots(k,s,busy);
    if (!strcmp(segname,"__DATA") || !strcmp(segname,"__DATA_CONST") || !strcmp(segname,"__TEXT_EXEC")) {
        /* Main-kernel pool fallback: protect every declared section, including
         * zerofill and typed-allocation storage. Nonzero patch bytes are also
         * excluded by the subsequent scan. */
        for (uint32_t j=0;j<s->nsects;j++) {
            uint64_t lo=s->sects[j].addr, hi=lo+s->sects[j].size;
            if (lo<s->vmaddr) lo=s->vmaddr;
            if (hi>s->vmaddr+s->filesize) hi=s->vmaddr+s->filesize;
            if (hi>lo) memset(busy+lo-s->vmaddr,1,hi-lo);
        }
    }
    for (uint64_t pos = 0; pos + 32 <= headers->filesize; pos += 4) {
        uint64_t fo = headers->fileoff + pos;
        struct mach_header_64 mh;
        memcpy(&mh, k->data + fo, sizeof(mh));
        if (mh.magic != MH_MAGIC_64 || mh.cputype != 0x0100000c) continue;
        if (mh.sizeofcmds > headers->filesize - pos - 32) {
            fprintf(stderr, "Invalid embedded Mach-O header\n"); exit(1);
        }
        if (si == pt) memset(busy + pos, 1, 32 + mh.sizeofcmds);
        /* KPI pseudoextensions contain overlapping, stripped headers and no VM storage. */
        struct segment_command_64 *first = (void *)(k->data + fo + 32);
        if (first->cmd == LC_SEGMENT_64 && !strncmp(first->segname, "__LINKEDIT",16) && !first->vmaddr) continue;
        /* Reclaim zeros vmaddr on every non-__TEXT segment of a retired
         * bundle. Treat such a bundle's __TEXT body (beyond the mach-o
         * header) as free so its space is returned to the gap pool; the
         * segment descriptor itself stays intact for walk_headers. */
        bool retired_bundle = true, has_text = false;
        uint64_t text_vm = 0, text_vmsize = 0;
        {
            uint64_t off2 = fo + 32, end2 = off2 + mh.sizeofcmds;
            for (uint32_t j = 0; j < mh.ncmds && retired_bundle; j++) {
                struct load_command *lc = (void *)(k->data + off2);
                if (off2 + 8 > end2 || lc->cmdsize < 8 || lc->cmdsize > end2 - off2) break;
                if (lc->cmd == LC_SEGMENT_64) {
                    struct segment_command_64 *sc = (void *)lc;
                    if (!strncmp(sc->segname, "__TEXT", 16)) {
                        has_text = true; text_vm = sc->vmaddr; text_vmsize = sc->vmsize;
                    } else if (strncmp(sc->segname, "__LINKEDIT", 16) && sc->vmaddr != 0) {
                        retired_bundle = false;
                    }
                }
                off2 += lc->cmdsize;
            }
        }
        if (!has_text) retired_bundle = false;
        uint64_t off = fo + 32, end = off + mh.sizeofcmds;
        for (uint32_t j = 0; j < mh.ncmds; j++) {
            struct load_command *lc = (void *)(k->data + off);
            if (off + 8 > end || lc->cmdsize < 8 || lc->cmdsize > end - off) {
                fprintf(stderr, "Invalid embedded load command at header %llx cmd %u ncmds %u size %u\n", (unsigned long long)fo, j, mh.ncmds, mh.sizeofcmds); exit(1);
            }
            if (lc->cmd == LC_SEGMENT_64) {
                struct segment_command_64 *sc = (void *)lc;
                uint64_t lo = sc->vmaddr > s->vmaddr ? sc->vmaddr : s->vmaddr;
                uint64_t hi = sc->vmaddr + sc->vmsize;
                if (hi > s->vmaddr + s->filesize) hi = s->vmaddr + s->filesize;
                /* For a retired bundle's __TEXT segment, mark only the
                 * mach-o header portion as busy; the rest is free. */
                if (expose_retired_text && retired_bundle && !strncmp(sc->segname, "__TEXT", 16) && si == pt) {
                    uint64_t hdr_end = sc->vmaddr + 32 + mh.sizeofcmds;
                    if (hdr_end > hi) hdr_end = hi;
                    if (hdr_end > lo) memset(busy + lo - s->vmaddr, 1, hdr_end - lo);
                } else if (hi > lo) memset(busy + lo - s->vmaddr, 1, hi - lo);
            }
            off += lc->cmdsize;
        }
        (void)text_vm; (void)text_vmsize;
    }
    int n = 0;
    for (uint64_t i = 0; i < s->filesize;) {
        if (busy[i] || k->data[s->fileoff + i]) { i++; continue; }
        uint64_t start = i;
        while (i < s->filesize && !busy[i] && !k->data[s->fileoff + i]) i++;
        /* Eight-byte alignment also keeps GOT loads encodable. */
        start = (start + 7) & ~7ULL;
        if (i >= start && i - start >= min_size) {
            if (n == max_gaps) { fprintf(stderr, "Too many free gaps\n"); exit(1); }
            gaps[n++] = (struct gap){s->vmaddr + start, s->fileoff + start, i - start};
        }
    }
    free(busy);
    return n;
}

/* Intern repeated ordinary string leaves only when the prelink plist has
 * no room for the grafted entries. Apple XML ID/IDREF preserves the values;
 * every existing ID and reference is retained verbatim. */
static char *xml_string_tag(char *at,char *end,const char *format,uint32_t id) {
    if(at>=end) { fprintf(stderr,"tvos.c:%d\n",__LINE__); exit(1); }
    size_t remaining=(size_t)(end-at);int n=snprintf(at,remaining,format,id);
    if(n<0 || (size_t)n>=remaining){fprintf(stderr,"XML string tag exceeds output buffer\n");exit(1);}
    return at+n;
}
static uint64_t string_hash(const char *p,size_t n) {
    uint64_t h=UINT64_C(1469598103934665603);
    for(size_t i=0;i<n;i++){h^=(unsigned char)p[i];h*=UINT64_C(1099511628211);}return h;
}
static char *intern_plist_strings(const char *xml) {
    struct literal {const char *text;size_t len,count,next;uint64_t hash;uint32_t id;bool seen,identifier;};
    enum {BUCKETS=8192};size_t buckets[BUCKETS],count=0,capacity=1024;
    for(size_t i=0;i<BUCKETS;i++)buckets[i]=SIZE_MAX;
    struct literal *rows=calloc(capacity,sizeof(*rows));if(!rows) { fprintf(stderr,"tvos.c:%d\n",__LINE__); exit(1); }
    uint32_t next_id=0;
    for(const char *p=xml;(p=strstr(p,"ID=\""));p+=4) {
        char *end;unsigned long id=strtoul(p+4,&end,10);
        if(end==p+4 || *end!='"' || id>=UINT32_MAX){fprintf(stderr,"Unsupported XML ID\n");exit(1);}
        if(id>=next_id)next_id=(uint32_t)id+1;
    }
    for(const char *p=xml;(p=strstr(p,"<string>"));) {
        const char *end=strstr(p+8,"</string>");if(!end) { fprintf(stderr,"tvos.c:%d\n",__LINE__); exit(1); }
        size_t len=(size_t)(end-(p+8));uint64_t h=string_hash(p+8,len);size_t slot=h%BUCKETS,row=buckets[slot];
        for(;row!=SIZE_MAX;row=rows[row].next)if(rows[row].hash==h && rows[row].len==len && !memcmp(rows[row].text,p+8,len))break;
        if(row==SIZE_MAX) {
            if(count==capacity){capacity*=2;rows=realloc(rows,capacity*sizeof(*rows));if(!rows) { fprintf(stderr,"tvos.c:%d\n",__LINE__); exit(1); }}
            row=count++;rows[row]=(struct literal){p+8,len,0,buckets[slot],h,0,false,false};buckets[slot]=row;
        }
        /* Pongo's prelink lookup scans CFBundleIdentifier using literal
         * <string> tags. Keep every occurrence of those values literal,
         * including dependency references that appear before the identity. */
        const char *before=p;
        while(before>xml && (before[-1]==' ' || before[-1]=='\t' || before[-1]=='\r' || before[-1]=='\n'))before--;
        const char identity[]="<key>CFBundleIdentifier</key>";
        if((size_t)(before-xml)>=sizeof(identity)-1 &&
           !memcmp(before-(sizeof(identity)-1),identity,sizeof(identity)-1))rows[row].identifier=true;
        rows[row].count++;p=end+9;
    }
    for(size_t i=0;i<count;i++)if(rows[i].count>1 && rows[i].len>=40 && !rows[i].identifier) {
        if(next_id==UINT32_MAX) { fprintf(stderr,"tvos.c:%d\n",__LINE__); exit(1); }rows[i].id=next_id++;
    }
    size_t original=strlen(xml);if(original>SIZE_MAX/2-1) { fprintf(stderr,"tvos.c:%d\n",__LINE__); exit(1); }
    char *out=malloc(original*2+1),*dst=out;if(!out) { fprintf(stderr,"tvos.c:%d\n",__LINE__); exit(1); }const char *cursor=xml,*p=xml;
    while((p=strstr(p,"<string>"))) {
        const char *end=strstr(p+8,"</string>");size_t len=(size_t)(end-p-8);
        uint64_t h=string_hash(p+8,len);size_t row=buckets[h%BUCKETS];
        for(;row!=SIZE_MAX;row=rows[row].next)if(rows[row].hash==h && rows[row].len==len && !memcmp(rows[row].text,p+8,len))break;
        if(row==SIZE_MAX) { fprintf(stderr,"tvos.c:%d\n",__LINE__); exit(1); }
        memcpy(dst,cursor,(size_t)(p-cursor));dst+=p-cursor;
        if(rows[row].count>1 && len>=40 && !rows[row].identifier) {
            if(rows[row].seen)dst=xml_string_tag(dst,out+original*2+1,"<string IDREF=\"%u\"/>",rows[row].id);
            else {
                dst=xml_string_tag(dst,out+original*2+1,"<string ID=\"%u\">",rows[row].id);
                memcpy(dst,p+8,len);dst+=len;memcpy(dst,"</string>",9);dst+=9;rows[row].seen=true;
            }
        } else {memcpy(dst,p,(size_t)(end+9-p));dst+=end+9-p;}
        p=end+9;cursor=p;
    }
    strcpy(dst,cursor);free(rows);
    if(strlen(out)>original){free(out);return strdup(xml);}return out;
}

/* Find a gap that fits 'needed' bytes, prefer smallest fit */
static struct gap *find_best_gap(struct gap *gaps, int ngap, uint64_t needed,
                                 uint64_t *used_addrs, int nused)
{
    struct gap *best = NULL;
    for (int i = 0; i < ngap; i++) {
        if (gaps[i].size < needed) continue;
        /* skip if overlaps a used region */
        bool ok = true;
        for (int j = 0; j < nused; j++) {
            if (gaps[i].vmaddr == used_addrs[j]) { ok = false; break; }
        }
        if (!ok) continue;
        if (!best || gaps[i].size < best->size) best = &gaps[i];
    }
    static struct gap selected;
    if (!best) return NULL;
    selected = *best;
    uint64_t take = (needed + 7) & ~7ULL;
    if (take > best->size) take = needed;
    best->vmaddr += take; best->fileoff += take; best->size -= take;
    return &selected;
}

/* ---- XML plist helpers ---- */

static char *find_prelink_info(struct kernel *k, uint64_t *offset, uint64_t *max_size) {
    int si = seg_by_name(k, "__PRELINK_INFO");
    if (si < 0) return NULL;
    struct seg_info *s = &k->segs[si];
    if (!memchr(k->data + s->fileoff,0,s->filesize)) {
        fprintf(stderr,"Unterminated prelink plist\n"); exit(1);
    }
    *offset = s->fileoff;
    *max_size = s->filesize;
    return (char *)(k->data + s->fileoff);
}

static char *extract_kext_dict(const char *, const char *);
static char *expand_xml(const char *, const char *, int);

/* Find a kext entry in the plist by bundle ID, return its load addr + kmod addr */
static bool find_kext_in_plist(const char *plist, const char *bundle_id,
                               uint64_t *load_addr, uint64_t *size,
                               uint64_t *source_addr, uint64_t *kmod_info)
{
    char *raw = extract_kext_dict(plist,bundle_id);
    if (!raw) return false;
    char *entry = expand_xml(raw,plist,0); free(raw);
    const char *keys[] = {"_PrelinkExecutableLoadAddr", "_PrelinkExecutableSize",
                          "_PrelinkExecutableSourceAddr", "_PrelinkKmodInfo"};
    uint64_t *values[] = {load_addr,size,source_addr,kmod_info};
    for (int i=0;i<4;i++) {
        char needle[128]; snprintf(needle,sizeof(needle),"<key>%s</key>",keys[i]);
        const char *q=strstr(entry,needle);
        if (!q || !(q=strstr(q,"<integer")) || !(q=strchr(q,'>'))) { free(entry); return false; }
        *values[i]=strtoull(q+1,NULL,0);
    }
    free(entry); return true;
}

/* Find AppleARMPlatform load addr in a kernel's plist */
static uint64_t find_arm_platform_addr(struct kernel *k) {
    uint64_t off, maxsz;
    char *plist = find_prelink_info(k, &off, &maxsz);
    if (!plist) return 0;
    uint64_t la = 0, sz = 0, sa = 0, km = 0;
    if (find_kext_in_plist(plist, "com.apple.driver.AppleARMPlatform", &la, &sz, &sa, &km))
        return la;
    return 0;
}

/* ---- KASLR offset table ---- */

struct kaslr_table {
    uint64_t plist_data_fileoff;  /* file offset of the base64 <data> content start */
    uint64_t base64_len;
    uint32_t *offsets;
    uint32_t count;
    uint64_t prelink_text_base;
};

/* Simple base64 decoder */
static int b64_val(char c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}

static uint8_t *b64_decode(const char *in, size_t in_len, size_t *out_len) {
    uint8_t *out = malloc(in_len);
    size_t oi = 0;
    uint32_t buf = 0;
    int bits = 0;
    for (size_t i = 0; i < in_len; i++) {
        int v = b64_val(in[i]);
        if (v < 0) continue;
        buf = (buf << 6) | v;
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            out[oi++] = (buf >> bits) & 0xff;
        }
    }
    *out_len = oi;
    return out;
}

/* Simple base64 encoder */
static const char b64_chars[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

static char *b64_encode(const uint8_t *in, size_t in_len, size_t *out_len) {
    size_t olen = 4 * ((in_len + 2) / 3);
    char *out = malloc(olen + 1);
    size_t oi = 0;
    for (size_t i = 0; i < in_len; i += 3) {
        uint32_t n = (uint32_t)in[i] << 16;
        if (i + 1 < in_len) n |= (uint32_t)in[i+1] << 8;
        if (i + 2 < in_len) n |= (uint32_t)in[i+2];
        out[oi++] = b64_chars[(n >> 18) & 0x3f];
        out[oi++] = b64_chars[(n >> 12) & 0x3f];
        out[oi++] = (i + 1 < in_len) ? b64_chars[(n >> 6) & 0x3f] : '=';
        out[oi++] = (i + 2 < in_len) ? b64_chars[n & 0x3f] : '=';
    }
    out[oi] = 0;
    *out_len = oi;
    return out;
}

static bool parse_kaslr_table(struct kernel *k, struct kaslr_table *kt) {
    uint64_t pi_off, pi_max;
    char *plist = find_prelink_info(k, &pi_off, &pi_max);
    if (!plist) return false;

    int si = seg_by_name(k, "__PRELINK_TEXT");
    if (si < 0) return false;
    kt->prelink_text_base = k->segs[si].vmaddr;

    const char *key = strstr(plist, "_PrelinkLinkKASLROffsets");
    if (!key) return false;
    const char *data_start = strstr(key, "<data");
    if (!data_start) return false;
    data_start = strchr(data_start, '>');
    if (!data_start) return false;
    data_start++;
    const char *data_end = strstr(data_start, "</data>");
    if (!data_end) return false;

    kt->plist_data_fileoff = pi_off + (data_start - plist);
    kt->base64_len = data_end - data_start;

    size_t decoded_len;
    uint8_t *decoded = b64_decode(data_start, data_end - data_start, &decoded_len);
    if (decoded_len < 4) { free(decoded); return false; }

    memcpy(&kt->count, decoded, 4);
    if (kt->count > (decoded_len-4)/4) { free(decoded); return false; }

    kt->offsets = malloc(kt->count * 4);
    memcpy(kt->offsets, decoded + 4, kt->count * 4);
    free(decoded);
    return true;
}

/* A tracked slot remains live even if it happens to contain zero and lies
 * outside an embedded segment. Never allocate across it. */
static void protect_slide_slots(struct kernel *k,const struct seg_info *s,uint8_t *busy) {
    struct kaslr_table table={0};
    if(!parse_kaslr_table(k,&table)) { fprintf(stderr,"Invalid receiver slide table\n");exit(1); }
    for(uint32_t j=0;j<table.count;j++) {
        uint64_t a=table.prelink_text_base+table.offsets[j];
        if(a>UINT64_MAX-8) { fprintf(stderr,"tvos.c:%d\n",__LINE__); exit(1); }
        uint64_t z=a+8;
        if(a<s->vmaddr)a=s->vmaddr;
        if(z>s->vmaddr+s->filesize)z=s->vmaddr+s->filesize;
        if(z>a)memset(busy+a-s->vmaddr,1,z-a);
    }
    free(table.offsets);
}

#include "kextport_kcexpand.h"

/* ---- The main grafting logic ---- */

#define MAX_RO_PAGES 512
#define MAX_RO_GROUPS 256
/* room: free bytes kept after hi, for a vtable that must grow. */
struct ro_page { uint64_t source, lo, hi, vm, fo; unsigned group, room; bool assigned, primary; };
struct ro_group { uint64_t vm,fo,size; };
#define MAX_RX_CHUNKS 256
/* An __TEXT_EXEC donor slice placed into an output RX gap. A single-gap
 * placement uses nchunks=1 and the first chunk alone; multi-gap placements
 * chain N chunks with a fall-through B written in the 4-byte slot that
 * immediately follows each non-final chunk's donor bytes. */
struct exec_chunk {
    uint64_t donor_off;   /* donor __TEXT_EXEC byte offset where this chunk starts */
    uint64_t size;        /* donor bytes placed in this chunk */
    uint64_t out_vm;      /* output VM address */
    uint64_t out_fo;      /* output file offset */
    uint64_t veneer_vm;   /* intra-chunk branch-veneer pool (0 if unused) */
    uint64_t veneer_fo;
    uint64_t veneer_end;
};
struct placement {
    struct ro_page ro[MAX_RO_PAGES];unsigned nro,ngroups;
    struct ro_group groups[MAX_RO_GROUPS];
    uint64_t text_vm, text_fo;       /* __TEXT (Mach-O header) */
    uint64_t texec_vm, texec_fo;     /* mirror of chunks[0].out_vm/out_fo */
    uint64_t data_vm, data_fo;       /* __DATA */
    uint64_t dconst_vm, dconst_fo;   /* __DATA_CONST */
    uint64_t text_header_size, text_payload_vm, text_payload_fo;
    uint64_t text_header_span;bool slim_header;
    unsigned nchunks;
    struct exec_chunk chunks[MAX_RX_CHUNKS];
    uint64_t text_payload_size, dconst_payload_offset; /* compact fallback only */
    /* Shared veneer pool used by split-RX images whose chunks are too tight
     * to carry their own per-chunk pool. Set once per placement; translate()
     * allocates from it when the containing chunk has no local pool. */
    uint64_t global_veneer_vm, global_veneer_fo, global_veneer_end;
};
static struct exec_chunk *chunk_for(struct placement *pl, uint64_t donor_off) {
    for (unsigned i = 0; i < pl->nchunks; i++) {
        struct exec_chunk *c = &pl->chunks[i];
        if (donor_off >= c->donor_off && donor_off < c->donor_off + c->size) return c;
    }
    return NULL;
}

static void copy_and_fixup_segment(uint8_t *dst, struct kernel *src_k,
                                   struct seg_info *src_seg,
                                   uint64_t dst_fo, uint64_t dst_vm)
{
    (void)dst_vm;
    if (src_seg->filesize == 0) return;
    int64_t src_fo = vm_to_fileoff(src_k, src_seg->vmaddr);
    if (src_fo < 0) {
        /* Segment lives in inner Mach-O with fileoff=0, compute from parent */
        return;
    }
    memcpy(dst + dst_fo, src_k->data + src_fo, src_seg->filesize);
}

/* Rewrite the kext's inner Mach-O header to reflect new addresses */
static void rewrite_kext_header(uint8_t *out, uint64_t header_fo,
                                struct kext_info *ki, struct placement *pl, bool runtime_offsets)
{
    (void)ki;
    struct mach_header_64 *mh = (struct mach_header_64 *)(out + header_fo);
    if (mh->magic != MH_MAGIC_64) return;

    uint32_t off = (uint32_t)header_fo + 32;
    for (uint32_t i = 0; i < mh->ncmds; i++) {
        struct load_command *lc = (struct load_command *)(out + off);
        if (lc->cmd == LC_SEGMENT_64) {
            struct segment_command_64 *sc = (struct segment_command_64 *)(out + off);
            uint64_t new_vm = 0, new_fo = 0;

            if (strncmp(sc->segname, "__TEXT", 6) == 0 && sc->segname[6] == 0) {
                new_vm = pl->text_vm; new_fo = pl->text_fo;
            } else if (strncmp(sc->segname, "__TEXT_EXEC", 11) == 0) {
                new_vm = pl->texec_vm; new_fo = pl->texec_fo;
            } else if (strncmp(sc->segname, "__DATA_CONST", 12) == 0) {
                new_vm = pl->dconst_vm; new_fo = pl->dconst_fo;
            } else if (strncmp(sc->segname, "__DATA", 6) == 0 && sc->segname[6] == 0) {
                new_vm = pl->data_vm; new_fo = pl->data_fo;
            } else if (strncmp(sc->segname, "__LINKEDIT", 10) == 0) {
                if (sc->vmsize || sc->filesize) { fprintf(stderr,"Nonempty kext LINKEDIT unsupported\n"); exit(1); }
                sc->vmaddr = 0; sc->fileoff = 0;
                /* No donor linkedit storage survives in the receiver. */
                off += lc->cmdsize;
                continue;
            }

            if (new_vm) {
                /* Native KCGEN embedded offsets describe the runtime image.
                 * Charger mode also uses storage earlier in the physical file. */
                uint64_t relative=runtime_offsets?new_vm-pl->text_vm:new_fo-header_fo;
                if ((runtime_offsets?new_vm<pl->text_vm:new_fo<header_fo) || relative > UINT32_MAX) {
                    fprintf(stderr,"Kext segment cannot be represented relative to header\n"); exit(1);
                }
                uint64_t old_vm = sc->vmaddr;
                uint64_t old_fo = sc->fileoff;

                /* Update sections */
                struct section_64 *sec = (struct section_64 *)(out + off + sizeof(struct segment_command_64));
                for (uint32_t j = 0; j < sc->nsects; j++) {
                    uint64_t sect_delta = sec[j].addr - old_vm;
                    sec[j].addr = new_vm + sect_delta;
                    if (sec[j].size > 0 && sec[j].offset != 0) {
                        sec[j].offset = (uint32_t)(relative + (sec[j].offset - old_fo));
                    }
                }
                sc->vmaddr = new_vm;
                sc->fileoff = relative;
            }
        }
        off += lc->cmdsize;
    }
}

/* Keep the sequential header chain small when its zero tail cannot hold the
 * donor strings. Move __TEXT's sections into the existing read-only
 * __DATA_CONST allocation; the number/size of load commands stays unchanged.
 * This path is used only when the original placement cannot fit. */
static void compact_text_header(uint8_t *out, struct placement *p,uint64_t header_fo) {
    if (!p->text_header_size) return;
    struct mach_header_64 *mh=(void *)(out+header_fo);
    uint8_t *commands=malloc(mh->sizeofcmds+sizeof(struct segment_command_64)+MAX_SECTS*sizeof(struct section_64));
    uint8_t sections[MAX_SECTS*sizeof(struct section_64)];
    unsigned count=0;uint64_t off=32;
    for(uint32_t i=0;i<mh->ncmds;i++) {
        struct load_command *lc=(void *)((uint8_t *)mh+off);
        if(lc->cmd==LC_SEGMENT_64) {
            struct segment_command_64 *sc=(void *)lc;
            if(!strcmp(sc->segname,"__TEXT")) {
                count=sc->nsects;
                if(count>MAX_SECTS) { fprintf(stderr,"tvos.c:%d\n",__LINE__); exit(1); }
                memcpy(sections,sc+1,count*sizeof(struct section_64));
                struct section_64 *sec=(void *)sections;
                for(unsigned j=0;j<count;j++) {
                    uint64_t delta=sec[j].addr-p->text_vm;
                    if(delta<p->text_header_size || sec[j].size>p->text_payload_size ||
                       delta-p->text_header_size>p->text_payload_size-sec[j].size) {
                        fprintf(stderr,"Unsupported compact __TEXT section\n");exit(1);
                    }
                    sec[j].addr=p->text_payload_vm+delta-p->text_header_size;
                    sec[j].offset=(uint32_t)(sec[j].addr-p->text_vm);
                    memset(sec[j].segname,0,16);memcpy(sec[j].segname,"__DATA_CONST",12);
                }
            }
        }
        off+=lc->cmdsize;
    }
    off=32;uint64_t used=0;
    uint8_t *tail_command=p->nchunks>1
        ? malloc((p->nchunks-1)*(sizeof(struct segment_command_64)+MAX_SECTS*sizeof(struct section_64)))
        : NULL;
    uint32_t tail_size=0;
    for(uint32_t i=0;i<mh->ncmds;i++) {
        struct load_command *lc=(void *)((uint8_t *)mh+off);
        uint32_t size=lc->cmdsize;
        if(lc->cmd==LC_SEGMENT_64 && !strcmp(((struct segment_command_64 *)lc)->segname,"__TEXT")) {
            struct segment_command_64 sc=*(struct segment_command_64 *)lc;
            sc.nsects=0;sc.cmdsize=sizeof(sc);
            sc.filesize=sc.vmsize=p->text_header_span?p->text_header_span:(p->text_header_size+sizeof(struct segment_command_64)+sizeof(struct section_64)+63)&~63ULL;
            memcpy(commands+used,&sc,sizeof(sc));used+=sizeof(sc);
        } else if(p->nchunks>1 && lc->cmd==LC_SEGMENT_64 && !strcmp(((struct segment_command_64 *)lc)->segname,"__TEXT_EXEC")) {
            /* Emit chunks[0] in place of the original __TEXT_EXEC; stash chunks[1..N-1]
             * as __TEXT_EXEC2..__TEXT_EXECn to be appended after the rest of the
             * commands. Each chunk's segment covers its donor bytes plus the fall-
             * through B / veneer pool reserved in its gap. */
            struct segment_command_64 *original=(void *)lc;
            struct section_64 *secs=(void *)(original+1);
            struct segment_command_64 *head=(void *)(commands+used);
            *head=*original; head->nsects=0;
            struct section_64 *hs=(void *)(head+1);
            uint64_t c0_donor_end=p->chunks[0].donor_off+p->chunks[0].size;
            uint64_t c0_veneer_hi=p->chunks[0].veneer_end?p->chunks[0].veneer_end:
                                  p->chunks[0].out_vm+p->chunks[0].size+4; /* +4 fall-through */
            head->filesize=head->vmsize=c0_veneer_hi-p->chunks[0].out_vm;
            for(uint32_t j=0;j<original->nsects;j++) {
                uint64_t delta=secs[j].addr-original->vmaddr;
                if(delta<c0_donor_end) {
                    hs[head->nsects]=secs[j];
                    if(delta+secs[j].size>c0_donor_end) hs[head->nsects].size=c0_donor_end-delta;
                    head->nsects++;
                }
            }
            head->cmdsize=sizeof(*head)+head->nsects*sizeof(*hs);
            used+=head->cmdsize;
            /* Stash trailing chunks for post-commands append. */
            if(p->nchunks-1>MAX_RX_CHUNKS) exit(1);
            uint32_t tsz=0;
            for(unsigned k=1;k<p->nchunks;k++) {
                struct segment_command_64 *tail=(void *)(tail_command+tsz);
                *tail=*original; tail->nsects=0;
                tail->vmaddr=p->chunks[k].out_vm;
                tail->fileoff=p->chunks[k].out_vm-p->text_vm;
                uint64_t veneer_hi=p->chunks[k].veneer_end?p->chunks[k].veneer_end:
                                   (k+1<p->nchunks?p->chunks[k].out_vm+p->chunks[k].size+4:
                                                   p->chunks[k].out_vm+p->chunks[k].size);
                tail->filesize=tail->vmsize=veneer_hi-p->chunks[k].out_vm;
                memset(tail->segname,0,16);
                char nm[16]; snprintf(nm,sizeof(nm),"__TEXT_EXEC%u",k+1);
                memcpy(tail->segname,nm,strlen(nm));
                struct section_64 *ts=(void *)(tail+1);
                uint64_t ck_lo=p->chunks[k].donor_off, ck_hi=p->chunks[k].donor_off+p->chunks[k].size;
                for(uint32_t j=0;j<original->nsects;j++) {
                    uint64_t delta=secs[j].addr-original->vmaddr;
                    uint64_t send=delta+secs[j].size;
                    if(send<=ck_lo || delta>=ck_hi) continue;
                    uint64_t start=delta<ck_lo?ck_lo:delta;
                    uint64_t stop =send>ck_hi?ck_hi:send;
                    ts[tail->nsects]=secs[j];
                    ts[tail->nsects].addr=p->chunks[k].out_vm+start-ck_lo;
                    ts[tail->nsects].offset=(uint32_t)(ts[tail->nsects].addr-p->text_vm);
                    ts[tail->nsects].size=stop-start;
                    memset(ts[tail->nsects].segname,0,16);
                    memcpy(ts[tail->nsects].segname,nm,strlen(nm));
                    tail->nsects++;
                }
                tail->cmdsize=sizeof(*tail)+tail->nsects*sizeof(*ts);
                tsz+=tail->cmdsize;
            }
            tail_size=tsz;
        } else {
            memcpy(commands+used,lc,size);
            if(lc->cmd==LC_SEGMENT_64 && !strcmp(((struct segment_command_64 *)lc)->segname,"__DATA_CONST")) {
                struct segment_command_64 *sc=(void *)(commands+used);
                sc->nsects+=count;sc->cmdsize+=count*sizeof(struct section_64);
                sc->filesize=sc->vmsize=p->dconst_payload_offset+p->text_payload_size;
                memcpy(commands+used+size,sections,count*sizeof(struct section_64));
                size+=count*sizeof(struct section_64);
            }
            used+=size;
        }
        off+=lc->cmdsize;
    }
    if(tail_size) {memcpy(commands+used,tail_command,tail_size);used+=tail_size;}
    /* For the 2-way split the growth was exactly one extra segment + one section;
     * assert that when nchunks<=2. For N>2 each extra tail contributes variable
     * section counts, so skip the strict check. */
    if(p->nchunks<=2) {
        uint64_t extra=tail_size?sizeof(struct segment_command_64)+sizeof(struct section_64):0;
        if(used!=mh->sizeofcmds+extra) {fprintf(stderr,"Compact header size mismatch\n");exit(1);}
    }
    memcpy((uint8_t *)mh+32,commands,used);free(commands);free(tail_command);
    mh->sizeofcmds=(uint32_t)used;
    if(tail_size) mh->ncmds += (p->nchunks>1?p->nchunks-1:1);
}

/* Last-resort header representation for a smaller sequential tail. The
 * enclosing segments still describe every code/data byte. Retain executable
 * section metadata and loader-consumed init/term/typed-allocation sections;
 * discard only descriptors for ordinary strings/data/GOT/constant payloads.
 * Empty symbol-table commands carry no surviving symbols or relocations. */
static bool slim_keep_section(const struct section_64 *s) {
    const char *drop[]={"__cstring","__const","__got","__data","__common"};
    for(size_t i=0;i<sizeof(drop)/sizeof(drop[0]);i++)if(!strncmp(s->sectname,drop[i],16))return false;
    return true; /* Unknown sections are retained, never silently discarded. */
}
static size_t slim_header(uint8_t *header,bool rewrite) {
    struct mach_header_64 *mh=(void *)header;
    uint8_t *commands=malloc(mh->sizeofcmds);if(!commands) { fprintf(stderr,"tvos.c:%d\n",__LINE__); exit(1); }
    size_t off=32,used=0;uint32_t count=0;
    for(uint32_t i=0;i<mh->ncmds;i++) {
        struct load_command *lc=(void *)(header+off);
        if(lc->cmd==LC_SEGMENT_64) {
            struct segment_command_64 *old=(void *)lc,*sc=(void *)(commands+used);
            *sc=*old;sc->nsects=0;
            struct section_64 *sec=(void *)(old+1),*next=(void *)(sc+1);
            for(uint32_t j=0;j<old->nsects;j++)if(slim_keep_section(&sec[j]))next[sc->nsects++]=sec[j];
            sc->cmdsize=sizeof(*sc)+sc->nsects*sizeof(*next);used+=sc->cmdsize;count++;
        } else if(lc->cmd==LC_SYMTAB || lc->cmd==0xb) {
            for(size_t j=8;j<lc->cmdsize;j++)if(header[off+j]) {
                fprintf(stderr,"Cannot slim nonempty donor symbol commands\n");exit(1);
            }
        } else {memcpy(commands+used,lc,lc->cmdsize);used+=lc->cmdsize;count++;}
        off+=lc->cmdsize;
    }
    if(rewrite){memcpy(header+32,commands,used);mh->ncmds=count;mh->sizeofcmds=(uint32_t)used;}
    free(commands);return 32+used;
}

/* Fix up KASLR-tracked pointers in DATA and DATA_CONST regions */
static uint64_t placed_base(const char *name, const struct placement *p) {
    if (!strcmp(name, "__TEXT")) return p->text_vm;
    if (!strcmp(name, "__TEXT_EXEC")) return p->texec_vm;
    if (!strcmp(name, "__DATA")) return p->data_vm;
    if (!strcmp(name, "__DATA_CONST")) return p->dconst_vm;
    return 0;
}

static char **pass_argv; /* this pass's own arguments, for repeating it */
/* Receiver change to IOAudio2Device (see kextport_audioshift.h); by is 0 when
 * there is none, or none is known yet. */
#define AUDIOSHIFT_ENV "KEXTPORT_AUDIO_SHIFT"
#define AUDIOSHIFT_TABLES 16u /* most classes that derive from it */
#define AUDIOSHIFT_BY      8u /* most methods inserted */
struct audio_shift { uint64_t src,dst; unsigned first,by,slots; };
static struct audio_shift audio_shift;
struct audio_table { uint64_t vm; unsigned slots; };
static unsigned audio_shift_tables(struct kernel *src,uint64_t lo,uint64_t hi,struct audio_table *t);
#define PANEL_ID "com.apple.driver.AppleDPDisplay"
static bool panel_enabled;
#include "kextport_ro.h"

/* Cross-build private bindings: compare unique instruction windows in the
 * dependency, masking only PC-relative operands and ADRP consumer offsets.
 * Both source and receiver must contain the window exactly once. Independent
 * windows and data xrefs must agree. No UUIDs or segment-relative guesses. */
struct code_image { uint64_t base; size_t count; uint32_t *raw, *norm; };
struct dependency { struct code_image code[2];struct kext_info image[2]; };
static struct dependency dependencies[32];static unsigned dependency_count;
static bool oscar_enabled;
static bool usb_enabled;
static bool sandbox_enabled;

/* Sibling-kext table: for multi-kext grafts, cross-references between
 * siblings need to translate through the receiving sibling's placement.
 * Populated after each sibling's placement is finalized; consumed by
 * translate() when a value falls outside the current kext's segments. */
struct sibling { struct kext_info *ki; struct placement *pl; };
static struct sibling sibling_kexts[16];
static unsigned sibling_count;
static struct dependency *dependency_for(uint64_t value) {
    for(unsigned i=0;i<dependency_count;i++)for(int j=0;j<dependencies[i].image[0].nseg;j++) {
        struct seg_info *s=&dependencies[i].image[0].segs[j];
        if(value>=s->vmaddr && value-s->vmaddr<s->filesize)return &dependencies[i];
    }
    return NULL;
}
static struct { uint64_t src,dst; } bindings[4096];
static unsigned nbindings;
static uint32_t u32(const void *p) { uint32_t v; memcpy(&v,p,4); return v; }
static uint64_t u64(const void *p) { uint64_t v; memcpy(&v,p,8); return v; }
#include "kextport_bindings.h"
static int64_t sx(uint64_t v,unsigned b) { return (int64_t)(v^(1ULL<<(b-1)))-(int64_t)(1ULL<<(b-1)); }
static bool pagepair(uint32_t a,uint32_t b) {
    /* ADRP paired with an immediate-offset consumer whose base register is
     * the ADRP's destination. Accepts: ADD imm (0x91000000), and LDR/STR
     * variants with 12-bit unsigned immediate offset — 64-bit LDR
     * (0xf9400000), plus narrower loads/stores: LDR/STR W (0xb9000000/
     * 0xb9400000), LDRH/STRH (0x79000000/0x79400000), and LDRB/STRB
     * (0x39000000/0x39400000). These are the pair-consumer shapes the
     * fixup_instructions ADRP walker handles; pair_target normalizes the
     * imm12 scale from the LDR/STR size bits. */
    if((a&0x9f000000)!=0x90000000 || ((b>>5)&31)!=(a&31)) return false;
    if((b&0xffc00000)==0x91000000) return true;      /* ADD imm */
    if((b&0x3b000000)==0x39000000) return true;      /* LDR/STR imm (any size) */
    return false;
}
static uint64_t pair_target(struct code_image *c,size_t i) {
    uint32_t a=c->raw[i],b=c->raw[i+1];
    unsigned scale;
    if ((b&0xffc00000)==0x91000000) scale = 0;        /* ADD imm */
    else if ((b&0x3b000000)==0x39000000) scale = (b>>30)&3; /* LDR/STR imm: size in bits[31:30] */
    else scale = 0;
    return ((c->base+i*4)&~4095ULL) + sx(((a>>5&0x7ffff)<<2)|(a>>29&3),21)*4096 +
        ((uint64_t)(b>>10&4095) << scale);
}
static void private_code_image(struct kernel *kernel,struct kext_info *ap,struct code_image *c) {
    for(int s=0;s<ap->nseg;s++) {
            struct seg_info *seg=&ap->segs[s];
            if(strcmp(seg->name,"__TEXT_EXEC"))continue;
            c->base=seg->vmaddr; c->count=seg->filesize/4;
            int64_t fo=vm_to_fileoff(kernel,c->base);
            if(fo<0 || seg->filesize>kernel->len-(uint64_t)fo) { fprintf(stderr,"tvos.c:%d\n",__LINE__); exit(1); }
            c->raw=malloc(c->count*4); c->norm=malloc(c->count*4);
            memcpy(c->raw,kernel->data+fo,c->count*4);
            for(size_t j=0;j<c->count;j++) {
                uint32_t w=c->raw[j],n=w;
                if((w&0x9f000000)==0x90000000 || (w&0x9f000000)==0x10000000)n&=~0x60ffffe0U;
                else if((w&0x7c000000)==0x14000000)n&=0xfc000000;
                else if((w&0xff000010)==0x54000000 || (w&0x7e000000)==0x34000000 ||
                        (w&0x3b000000)==0x18000000)n&=~0xffffe0U;
                else if((w&0x7e000000)==0x36000000)n&=~0x7ffe0U;
                c->norm[j]=n;
            }
            for(size_t j=0;j<c->count;j++)if((c->raw[j]&0x9f000000)==0x90000000)
                for(size_t t=j+1;t<c->count && t<j+6;t++)if(pagepair(c->raw[j],c->raw[t])) {
                    c->norm[t]&=~(4095U<<10);break;
                }
        }
    if(!c->count){fprintf(stderr,"Private image missing executable code\n");exit(1);}
}
static void init_private(struct kernel *src,struct kernel *dst) {
    const char *base_names[]={"com.apple.driver.AppleARMPlatform","com.apple.iokit.IODisplayPortFamily",
                         "com.apple.iokit.IOAVFamily","com.apple.driver.AppleOnboardSerial"};
    const char *oscar_extra[]={"com.apple.iokit.IOSerialFamily","com.apple.iokit.IOHIDFamily",
                               "com.apple.iokit.IOReportFamily","com.apple.driver.IOSlaveProcessor"};
    /* USB graft from iPadOS 16 iPad5thgen needs these private families as
     * window-match sources; they host methods and vtable rows that the USB
     * stack kexts cross-reference. */
    const char *usb_extra[]={"com.apple.iokit.IOUSBDeviceFamily","com.apple.iokit.IOUSBHostFamily",
                             "com.apple.iokit.IOAudio2Family","com.apple.driver.usb.AppleUSBCommon",
                             "com.apple.iokit.IONetworkingFamily",
                             "com.apple.driver.usb.AppleUSBHostCompositeDevice",
                             "com.apple.driver.usb.AppleUSBHub",
                             "com.apple.driver.usb.AppleUSBHostiOSDevice",
                             "com.apple.driver.usb.IOUSBHostHIDDevice",
                             "com.apple.driver.usb.networking",
                             "com.apple.driver.AppleIISController",
                             "com.apple.driver.AppleM2ScalerCSCDriver",
                             "com.apple.driver.AppleAudioClockLibs"};
    /* Sandbox replacement: donor sandbox calls into AppleMobileFileIntegrity
     * and AppleMatch; both are also receiver-side kexts whose code we match
     * against for private bindings. AppleCredentialManager hosts shared
     * __DATA/__DATA_CONST pointers that sandbox references (TRM gating). */
    const char *sandbox_extra[]={"com.apple.driver.AppleMobileFileIntegrity",
                                 "com.apple.kext.AppleMatch",
                                 "com.apple.driver.AppleCredentialManager"};
    const char *audio_extra[]={"com.apple.iokit.IOAudio2Family",
        "com.apple.driver.AppleAudioClockLibs", "com.apple.driver.AppleIISController",
        "com.apple.iokit.IOHIDFamily", "com.apple.iokit.IOAccessoryManager",
        "com.apple.driver.AppleFirmwareUpdateKext"};
    const char *camera_extra[]={"com.apple.iokit.IOSurface",
        "com.apple.iokit.IOReportFamily", "com.apple.kec.corecrypto"};
    const char *biometric_extra[]={"com.apple.driver.AppleSEPManager",
        "com.apple.driver.IOSlaveProcessor","com.apple.iokit.IOHIDFamily",
        "com.apple.iokit.IOReportFamily","com.apple.iokit.CoreAnalyticsFamily",
        "com.apple.driver.AppleSMC"};
    const char *t7001_extra[]={"com.apple.iokit.IOReportFamily",
        "com.apple.driver.AppleCycloneErrorHandler","com.apple.driver.ApplePMGR",
        /* AGXG4G */
        "com.apple.iokit.IOAcceleratorFamily2","com.apple.iokit.IOSurface",
        "com.apple.kec.Libm"};
    const char *names[32];unsigned nn=0;
    for(unsigned i=0;i<sizeof(base_names)/sizeof(base_names[0]);i++)names[nn++]=base_names[i];
    if(oscar_enabled)for(unsigned i=0;i<sizeof(oscar_extra)/sizeof(oscar_extra[0]);i++)names[nn++]=oscar_extra[i];
    if(usb_enabled)for(unsigned i=0;i<sizeof(usb_extra)/sizeof(usb_extra[0]);i++)names[nn++]=usb_extra[i];
    if(sandbox_enabled)for(unsigned i=0;i<sizeof(sandbox_extra)/sizeof(sandbox_extra[0]);i++)names[nn++]=sandbox_extra[i];
    if(audio_enabled)for(unsigned i=0;i<sizeof(audio_extra)/sizeof(audio_extra[0]);i++)names[nn++]=audio_extra[i];
    if(biometric_enabled)for(unsigned i=0;i<sizeof(biometric_extra)/sizeof(biometric_extra[0]);i++)names[nn++]=biometric_extra[i];
    if(camera_enabled)for(unsigned i=0;i<sizeof(camera_extra)/sizeof(camera_extra[0]);i++)names[nn++]=camera_extra[i];
    if(t7001_enabled)for(unsigned i=0;i<sizeof(t7001_extra)/sizeof(t7001_extra[0]);i++)names[nn++]=t7001_extra[i];
    unsigned out=0;
    for(unsigned dep=0;dep<nn;dep++) {
    struct code_image *ac=dependencies[out].code;struct kext_info *ap=dependencies[out].image;
    struct kernel *ks[]={src,dst};bool skip=false;
    for (int k=0;k<2 && !skip;k++) {
        uint64_t addr=0,sz=0,sa=0,km=0,po=0,ps=0;
        if(dep==0)addr=find_arm_platform_addr(ks[k]);
        else {char *xml=find_prelink_info(ks[k],&po,&ps);if(xml)find_kext_in_plist(xml,names[dep],&addr,&sz,&sa,&km);}
        if (!addr) {
            /* Merged-into-kernel or interface-only dependency: skip private
             * binding support; LINKEDIT-exported references still resolve. */
            fprintf(stderr,"Skipping private dependency %s (absent in %s)\n",
                names[dep], k ? "receiver" : "donor");
            skip=true; continue;
        }
        parse_kext_segs(ks[k],addr,&ap[k]);
        private_code_image(ks[k],&ap[k],&ac[k]);
        if(!ac[k].count) { fprintf(stderr,"tvos.c:%d\n",__LINE__); exit(1); }
    }
    if(!skip)out++;
    else memset(&dependencies[out],0,sizeof(dependencies[out]));
    }
    /* Main kernel pseudo-dependency: window-match against the receiver's own
     * __TEXT_EXEC so donor references into unexported main-kernel helpers
     * (which never appear in LINKEDIT exports) can still be resolved. The
     * sandbox replacement needs this too — sandbox makes many static calls
     * into private kernel helpers (vnode lookups, MAC framework glue). */
    if((oscar_enabled || usb_enabled || audio_enabled || camera_enabled || biometric_enabled || sandbox_enabled || t7001_enabled) && out<32) {
    struct dependency *mdep=&dependencies[out];memset(mdep,0,sizeof(*mdep));
    struct kernel *ks[]={src,dst};bool mok=true;
    for(int k=0;k<2 && mok;k++) {
        struct kext_info *ap=&mdep->image[k];struct code_image *c=&mdep->code[k];
        int64_t text_exec_fo=-1;uint64_t text_exec_vm=0,text_exec_sz=0;
        for(int s=0;s<ks[k]->nseg;s++) {
            if(!strcmp(ks[k]->segs[s].name,"__TEXT_EXEC")) {
                text_exec_vm=ks[k]->segs[s].vmaddr;
                text_exec_sz=ks[k]->segs[s].filesize;
                text_exec_fo=vm_to_fileoff(ks[k],text_exec_vm);
                break;
            }
        }
        if(text_exec_fo<0 || !text_exec_sz) { mok=false; break; }
        ap->nseg=1;
        strcpy(ap->segs[0].name,"__TEXT_EXEC");
        ap->segs[0].vmaddr=text_exec_vm;ap->segs[0].vmsize=text_exec_sz;
        ap->segs[0].fileoff=(uint64_t)text_exec_fo;ap->segs[0].filesize=text_exec_sz;
        c->base=text_exec_vm;c->count=text_exec_sz/4;
        c->raw=malloc(c->count*4);c->norm=malloc(c->count*4);
        memcpy(c->raw,ks[k]->data+text_exec_fo,c->count*4);
        for(size_t j=0;j<c->count;j++) {
            uint32_t w=c->raw[j],n=w;
            if((w&0x9f000000)==0x90000000 || (w&0x9f000000)==0x10000000)n&=~0x60ffffe0U;
            else if((w&0x7c000000)==0x14000000)n&=0xfc000000;
            else if((w&0xff000010)==0x54000000 || (w&0x7e000000)==0x34000000 ||
                    (w&0x3b000000)==0x18000000)n&=~0xffffe0U;
            else if((w&0x7e000000)==0x36000000)n&=~0x7ffe0U;
            c->norm[j]=n;
        }
        for(size_t j=0;j<c->count;j++)if((c->raw[j]&0x9f000000)==0x90000000)
            for(size_t t=j+1;t<c->count && t<j+6;t++)if(pagepair(c->raw[j],c->raw[t])) {
                c->norm[t]&=~(4095U<<10);break;
            }
    }
    if(mok) out++;
    else { memset(mdep,0,sizeof(*mdep)); fprintf(stderr,"Main-kernel window-match dep unavailable\n"); }
    }
    dependency_count=out;
}
static uint64_t active_probe;
static void agree(uint64_t *result,uint64_t candidate) {
    if(*result && *result!=candidate) { fprintf(stderr,"Conflicting private binding evidence for %llx: %llx versus %llx\n",(unsigned long long)active_probe,(unsigned long long)*result,(unsigned long long)candidate);exit(1); }
    *result=candidate;
}
static bool leaf_end(uint32_t w) {
    return (w&0xfffffc1f)==0xd65f0000 || (w&0xfffffc1f)==0xd61f0000;
}
static bool leaf_boundary(struct code_image *c,size_t i) {
    return !i || leaf_end(c->raw[i-1]) || (c->raw[i-1]&0xfc000000)==0x14000000;
}
static uint64_t match_code_in(struct dependency *dep,uint64_t addr) {
    if(!dep)return 0;
    struct code_image *s=&dep->code[0],*d=&dep->code[1];
    if(addr<s->base || addr-s->base>=s->count*4 || (addr-s->base)%4)return 0;
    size_t idx=(addr-s->base)/4; uint64_t result=0;
    unsigned sizes[]={256,192,128,96,64,48,32,24,16,12};
    for(unsigned nidx=0;nidx<sizeof(sizes)/sizeof(sizes[0]);nidx++) {
        size_t n=sizes[nidx],before[]={0,n/4,n/2,(3*n)/4,n-1};
        for(int q=0;q<5;q++) {
            if(idx<before[q])continue;
            size_t start=idx-before[q]; if(start+n>s->count)continue;
            size_t hits=0,where=0;
            for(size_t j=0;j+n<=s->count;j++)if(!memcmp(s->norm+start,s->norm+j,n*4))hits++;
            if(hits!=1)continue;
            hits=0;
            for(size_t j=0;j+n<=d->count;j++)if(!memcmp(s->norm+start,d->norm+j,n*4)) {hits++;where=j;}
            if(hits==1)agree(&result,d->base+(where+before[q])*4);
        }
    }
    /* Exhaustive slide: when the fixed-offset sweep fails, scan every valid
     * window position containing idx. Expensive, so only after the fast path
     * returns nothing. */
    if(!result) {
        unsigned slide_sizes[]={128,64,48,32};
        for(unsigned nidx=0;nidx<sizeof(slide_sizes)/sizeof(slide_sizes[0]) && !result;nidx++) {
            size_t n=slide_sizes[nidx];
            size_t lo=idx>=n-1?idx-(n-1):0,hi=idx+1<=s->count-n?idx+1:(s->count>=n?s->count-n+1:0);
            for(size_t start=lo;start<hi && !result;start++) {
                size_t shits=0;
                for(size_t j=0;j+n<=s->count;j++)if(!memcmp(s->norm+start,s->norm+j,n*4)){shits++;if(shits>1)break;}
                if(shits!=1)continue;
                size_t dhits=0,where=0;
                for(size_t j=0;j+n<=d->count;j++)if(!memcmp(s->norm+start,d->norm+j,n*4)){dhits++;where=j;if(dhits>1)break;}
                if(dhits==1)agree(&result,d->base+(where+(idx-start))*4);
            }
        }
    }
    /* Short complete leaf functions have no surrounding window to compare.
     * Accept only exact, unique bytes at independently bounded entries;
     * PC-relative instructions and internal control flow are excluded. */
    if(!result && leaf_boundary(s,idx)) {
        size_t n=0;
        while(idx+n<s->count && n<12) {
            uint32_t w=s->raw[idx+n++];
            if(leaf_end(w))break;
            if((w&0x1c000000)==0x14000000 || (w&0x9f000000)==0x90000000 ||
               (w&0x9f000000)==0x10000000 || (w&0x3b000000)==0x18000000) {n=0;break;}
        }
        if(n>=2 && leaf_end(s->raw[idx+n-1])) {
            size_t shits=0,dhits=0,where=0;
            for(size_t j=0;j+n<=s->count;j++)if(!memcmp(s->raw+idx,s->raw+j,n*4))shits++;
            for(size_t j=0;j+n<=d->count;j++)if(leaf_boundary(d,j) && !memcmp(s->raw+idx,d->raw+j,n*4)){dhits++;where=j;}
            if(shits==1 && dhits==1)result=d->base+where*4;
        }
    }
    return result;
}
static uint64_t match_code(uint64_t addr) {
    /* Try every dep whose donor image covers addr. Narrower deps (specific
     * kexts) tend to answer first; the main-kernel pseudo-dep catches the
     * rest. agree() flags any conflict. */
    uint64_t result=0;
    for(unsigned i=0;i<dependency_count;i++) {
        for(int j=0;j<dependencies[i].image[0].nseg;j++) {
            struct seg_info *s=&dependencies[i].image[0].segs[j];
            if(addr>=s->vmaddr && addr-s->vmaddr<s->filesize) {
                uint64_t r=match_code_in(&dependencies[i],addr);
                if(r)agree(&result,r);
                break;
            }
        }
    }
    return result;
}
static uint64_t named_symbol(struct kernel *src,struct kernel *dst,uint64_t value) {
    uint64_t result=0;
    for(uint32_t i=0;i<src->nsyms;i++) {
        const uint8_t *s=src->data+src->symoff+i*16;
        if(u64(s+8)!=value)continue;
        const char *name=(char *)src->data+src->stroff+u32(s);
        for(uint32_t j=0;j<dst->nsyms;j++) {
            const uint8_t *d=dst->data+dst->symoff+j*16;
            if(u64(d+8) && !strcmp(name,(char *)dst->data+dst->stroff+u32(d)))agree(&result,u64(d+8));
        }
    }
    return result;
}
/* Base vtables that are longer in the receiver (see kextport_hidshift.h). */
struct vtable_growth { uint64_t src,dst; unsigned first,slots,by; bool shifted; };
static struct vtable_growth vtable_growth[16];
static unsigned nvtable_growth;

/* Check the base-class ABI before accepting a vtable/metaclass record.
 * Exported slots must retain exact symbol identity and all private slots with
 * matching code must retain their indices. Private implementations can change
 * across releases; these remain at the same slot between the named anchors. */
static void check_vtable(struct kernel *src,struct kernel *dst,uint64_t a,uint64_t b) {
    int64_t af=vm_to_fileoff(src,a),bf=vm_to_fileoff(dst,b);
    if(af<0 || bf<0 || src->len-(uint64_t)af<16 || dst->len-(uint64_t)bf<16 ||
       u64(src->data+af) || u64(src->data+af+8) || u64(dst->data+bf) || u64(dst->data+bf+8)) { fprintf(stderr,"tvos.c:%d\n",__LINE__); exit(1); }
    unsigned named=0,private=0,changed=0,first=0,by=0,nshift=0;
    for(unsigned j=2;j<512;j++) {
        /* Methods known to have moved are compared at their new index. */
        unsigned d=audio_shift.by && a==audio_shift.src && j-2>=audio_shift.first?j+audio_shift.by:j;
        if(src->len-(uint64_t)af<(j+1ULL)*8 || dst->len-(uint64_t)bf<(d+1ULL)*8) { fprintf(stderr,"tvos.c:%d\n",__LINE__); exit(1); }
        uint64_t x=u64(src->data+af+j*8),y=u64(dst->data+bf+d*8);
        if(!x || !y) {
            if(x!=y) {
                /* Vtable lengths differ (methods added/removed across OS versions).
                 * As long as we have enough anchor matches, accept the shorter length. */
                if(named<4) { fprintf(stderr,"Base vtable length mismatch with too few anchors (%u named)\n",named);exit(1); }
                fprintf(stderr,"Base vtable length differs at +%x: src=%llx dst=%llx (truncating; %u named, %u private, %u changed)\n",
                        j*8,(unsigned long long)x,(unsigned long long)y,named,private,changed);
                bool known=false;
                for(unsigned i=0;i<nvtable_growth;i++)if(vtable_growth[i].src==a)known=true;
                if(!x && !known && nvtable_growth<16) {
                    /* "shifted": "by" slots were inserted at first (17.4 has two),
                     * and every later donor slot was found exactly that much
                     * further on, up to the end of the receiver's table. */
                    unsigned more=0;
                    while((j+more+1ULL)*8<=dst->len-(uint64_t)bf && u64(dst->data+bf+(j+more)*8))more++;
                    vtable_growth[nvtable_growth++]=(struct vtable_growth){
                        a,b,first-2,j-2,by,first && nshift==j-first && more==by};
                }
            }
            printf("  Base ABI: %u slots, %u named, %u private matches, %u changed private implementations\n",j-2,named,private,changed);
            return;
        }
        uint64_t mapped=0;
        for(unsigned bi=0;bi<nbindings;bi++)if(bindings[bi].src==x){mapped=bindings[bi].dst;break;}
        if(mapped) { private++; }
        else {
            mapped=named_symbol(src,dst,x);
            if(mapped)named++;
            else { mapped=match_code(x);if(mapped)private++;else changed++; }
        }
        if(mapped && mapped!=y) {
            /* Oscar crosses D21/D22 IOHID table extensions. A method whose
             * independently resolved identity is present elsewhere in this
             * destination table must retain that identity, not be replaced
             * by the unrelated method now occupying its former index. */
            bool shifted=false; unsigned to=0;
            if (oscar_enabled || audio_enabled || camera_enabled || biometric_enabled) {
                for(unsigned k=2;k<512 && (k+1ULL)*8<=dst->len-(uint64_t)bf;k++) {
                    uint64_t v=u64(dst->data+bf+k*8);
                    if (!v) break;
                    if (v==mapped) { shifted=true; to=k; break; }
                }
            }
            if (shifted) {
                if(!first){first=j;by=to>j?to-j:0;}
                if(by && to==j+by)nshift++;
                printf("  Base ABI: method identity retained across shifted slot +%x\n",j*8);
                continue;
            }
            /* Vtable identity is stronger evidence than code pattern matching.
             * Overwrite the stale binding with the vtable-derived truth. */
            fprintf(stderr,"Base vtable overrides match_code at +%x: %llx -> %llx (was %llx)\n",
                    j*8,(unsigned long long)x,(unsigned long long)y,(unsigned long long)mapped);
            bool updated=false;
            for(unsigned bi=0;bi<nbindings;bi++)if(bindings[bi].src==x){bindings[bi].dst=y;updated=true;break;}
            if(!updated){
                if(nbindings==4096) { fprintf(stderr,"tvos.c:%d\n",__LINE__); exit(1); }
                bindings[nbindings].src=x;bindings[nbindings++].dst=y;
            }
            mapped=y;
        }
        if(!mapped) {
            /* No evidence yet; record the vtable-derived mapping. */
            if(nbindings==4096) { fprintf(stderr,"tvos.c:%d\n",__LINE__); exit(1); }
            bindings[nbindings].src=x;bindings[nbindings++].dst=y;
            private++;
        }
    }
    fprintf(stderr,"Unterminated base vtable\n");exit(1);
}

/* Private metaclasses are registered with their class name:
 *   x0=metaclass, x1=name, x2=superclass, w3=instance size; bl OSMetaClass().
 * Returns the metaclass an image registers under name, or, with name NULL,
 * sets *found to the name it registers value under. Zero unless unique. */
static uint64_t metaclass_scan(struct kernel *k,struct code_image *c,const char *name,
                               uint64_t value,const char **found) {
    uint64_t result=0;const char *seen=NULL;
    for(size_t j=0;j+6<c->count;j++) {
        if(!pagepair(c->raw[j],c->raw[j+1]) || (c->raw[j+1]&31)!=0 ||
           !pagepair(c->raw[j+2],c->raw[j+3]) || (c->raw[j+3]&31)!=1)continue;
        bool call=false,size=false;
        for(size_t t=j+4;t<c->count && t<j+9 && !call;t++) {
            if((c->raw[t]&0xffe0001f)==0x52800003)size=true;
            call=(c->raw[t]&0xfc000000)==0x94000000;
        }
        if(!call || !size)continue;
        uint64_t meta=pair_target(c,j);
        int64_t fo=vm_to_fileoff(k,pair_target(c,j+2));
        if(fo<0 || !memchr(k->data+fo,0,k->len-(uint64_t)fo))continue;
        const char *text=(const char *)k->data+fo;
        if(!*text)continue;
        if(name) {
            if(strcmp(text,name))continue;
            if(result && result!=meta)return 0;
            result=meta;
        } else if(meta==value) {
            if(seen && strcmp(seen,text))return 0;
            seen=text;result=meta;
        }
    }
    if(found)*found=seen;
    return result;
}
/* The class name outranks references matched by code shape, which can pick a
 * sibling class when a release rearranges a family (17.2 IOAccessoryManager).
 * Consulted only when those references disagree. */
static uint64_t metaclass_by_name(struct kernel *src,struct kernel *dst,struct dependency *dep,uint64_t value) {
    const char *name=NULL;
    if(!dep || !metaclass_scan(src,&dep->code[0],NULL,value,&name) || !name)return 0;
    uint64_t target=metaclass_scan(dst,&dep->code[1],name,0,NULL);
    if(target)printf("  Private class %s: %llx -> %llx\n",name,(unsigned long long)value,(unsigned long long)target);
    return target;
}

#include "kextport_callers.h"
static bool camera_reference_owns(uint64_t);
static uint64_t camera_reference_binding(uint64_t);
static uint64_t biometric_reference_binding(uint64_t);
static uint64_t resolve_private(struct kernel *src,struct kernel *dst,uint64_t value,unsigned depth) {
    for(unsigned i=0;i<nbindings;i++)if(bindings[i].src==value)return bindings[i].dst;
    if(depth>3)return 0;
    if(camera_reference_owns(value)) {
        uint64_t mapped=camera_reference_binding(value);
        if(mapped) {
            if(nbindings==4096){fprintf(stderr,"Too many private bindings\n");exit(1);}
            bindings[nbindings].src=value;bindings[nbindings++].dst=mapped;
            printf("  Camera reference binding %llx -> %llx\n",(unsigned long long)value,(unsigned long long)mapped);
        }
        return mapped;
    }
    uint64_t result=named_symbol(src,dst,value);
    if(!result && biometric_enabled)result=biometric_reference_binding(value);
    if(!result)result=match_code(value);
    struct dependency *dep=dependency_for(value);
    struct code_image *ac=dep?dep->code:NULL;
    struct kext_info *ap=dep?dep->image:NULL;
    bool in_data=false;
    for(int j=0;ap && j<ap[0].nseg;j++)if(strcmp(ap[0].segs[j].name,"__TEXT_EXEC") &&
        value>=ap[0].segs[j].vmaddr && value-ap[0].segs[j].vmaddr<ap[0].segs[j].filesize)in_data=true;
    if(!result && in_data) {
        /* Matching code can still refer to different data once a release edits
         * one caller. Tolerate that only against overwhelming agreement. */
        struct { uint64_t target;unsigned votes; } seen[16];unsigned nseen=0,total=0,best=0;
        for(size_t j=0;j+1<ac[0].count;j++) {
            if(!pagepair(ac[0].raw[j],ac[0].raw[j+1]) || pair_target(&ac[0],j)!=value)continue;
            uint64_t pc=match_code(ac[0].base+j*4); if(!pc)continue;
            size_t dj=(pc-ac[1].base)/4;
            if(dj+1>=ac[1].count || !pagepair(ac[1].raw[dj],ac[1].raw[dj+1]))continue;
            uint64_t target=pair_target(&ac[1],dj);unsigned c=0;
            while(c<nseen && seen[c].target!=target)c++;
            if(c==nseen) {
                if(nseen==16){agree(&seen[0].target,target);continue;}
                seen[nseen].target=target;seen[nseen++].votes=0;
            }
            total++;
            if(++seen[c].votes>seen[best].votes)best=c;
        }
        if(nseen) {
            result=seen[best].target;
            unsigned against=total-seen[best].votes;
            if(against && (seen[best].votes<16 || seen[best].votes<against*16)) {
                uint64_t named=metaclass_by_name(src,dst,dep,value);unsigned c=0;
                while(c<nseen && seen[c].target!=named)c++;
                if(named && c<nseen) {
                    result=named;against=total-seen[c].votes;best=c;
                } else for(c=0;c<nseen;c++)agree(&result,seen[c].target);
            }
            if(against)printf("  Private data %llx: %u references agree on %llx, %u differ\n",
                (unsigned long long)value,seen[best].votes,(unsigned long long)result,against);
        }
        /* Metaclass reference records: [private metaclass, exported base class]. */
        int64_t fo=vm_to_fileoff(src,value);
        if(!result && fo>=0 && src->len-(uint64_t)fo>=32) {
            uint64_t first=u64(src->data+fo),second=u64(src->data+fo+8);
            uint64_t base=named_symbol(src,dst,second);
            if(!base && (audio_enabled || camera_enabled || biometric_enabled) && second)base=resolve_private(src,dst,second,depth+1);
            if(first && base && !u64(src->data+fo+16) && !u64(src->data+fo+24)) {
                uint64_t meta=resolve_private(src,dst,first,depth+1);
                if(meta)for(int j=0;j<ap[1].nseg;j++) {
                    struct seg_info *seg=&ap[1].segs[j];
                    if(strcmp(seg->name,"__DATA_CONST"))continue;
                    int64_t df=vm_to_fileoff(dst,seg->vmaddr);if(df<0)continue;
                    for(uint64_t n=0;n+32<=seg->filesize;n+=8)
                        if(u64(dst->data+df+n)==meta && u64(dst->data+df+n+8)==base &&
                           !u64(dst->data+df+n+16) && !u64(dst->data+df+n+24))agree(&result,seg->vmaddr+n);
                }
            }
            /* Itanium ABI vtable header: two zero words followed by its address
             * point. Only map the header if an actual code xref maps +16. */
            if(!result && !first && !second && u64(src->data+fo+16)) {
                uint64_t point=resolve_private(src,dst,value+16,depth+1);
                int64_t df=point ? vm_to_fileoff(dst,point-16):-1;
                if(df>=0 && !u64(dst->data+df) && !u64(dst->data+df+8))result=point-16;
            }
        }
    }
    if(result && in_data) {
        int64_t sf=vm_to_fileoff(src,value),df=vm_to_fileoff(dst,result);
        if(sf<0 || df<0) { fprintf(stderr,"tvos.c:%d\n",__LINE__); exit(1); }
        if(src->len-(uint64_t)sf>=32 && dst->len-(uint64_t)df>=32) {
            if(!u64(src->data+sf) && !u64(src->data+sf+8) && u64(src->data+sf+16))
                check_vtable(src,dst,value,result);
            else if(u64(src->data+sf) && !u64(src->data+sf+16) && !u64(src->data+sf+24) &&
                    (named_symbol(src,dst,u64(src->data+sf+8)) ||
                     ((audio_enabled || camera_enabled || biometric_enabled) && resolve_private(src,dst,u64(src->data+sf+8),depth+1))))
                check_vtable(src,dst,value+16,result+16);
        }
    }
    /* A changed private virtual method may be encountered before the base
     * vtable pointer that supplies its identity. Resolve that enclosing table
     * through its code xrefs, then use the existing named-slot ABI audit.
     * This retains the table evidence instead of weakening instruction masks
     * to guess across compiler register/frame changes. */
    if (!result && !in_data && ac && (oscar_enabled || audio_enabled || camera_enabled || biometric_enabled) && depth < 3) {
        for (int j=0;j<ap[0].nseg && !result;j++) {
            struct seg_info *seg=&ap[0].segs[j];
            if (strcmp(seg->name,"__DATA_CONST")) continue;
            int64_t fo=vm_to_fileoff(src,seg->vmaddr);
            if (fo<0) continue;
            for (uint64_t n=16;n+8<=seg->filesize && !result;n+=8) {
                if (u64(src->data+fo+n)!=value) continue;
                uint64_t start=n>512*8 ? n-512*8 : 0;
                for (uint64_t p=n-16;;p-=8) {
                    if (!u64(src->data+fo+p) && !u64(src->data+fo+p+8)) {
                        (void)resolve_private(src,dst,seg->vmaddr+p,depth+1);
                        for (unsigned b=0;b<nbindings;b++)
                            if (bindings[b].src==value) { result=bindings[b].dst; break; }
                        break;
                    }
                    if (p<start+8) break;
                }
            }
        }
    }
    /* The function itself changed; follow H6's own call to it instead. */
    if(!result && camera_enabled)result=camera_reference_binding(value);
    /* Or the calls from its own kext, or the message it still prints. */
    if(!result && !in_data)result=match_own_callers(dep,value);
    if(!result && !in_data)result=match_short_by_string(src,dst,dep,value);
    if(result) {
        if(nbindings==4096) { fprintf(stderr,"tvos.c:%d\n",__LINE__); exit(1); }
        bindings[nbindings].src=value;bindings[nbindings++].dst=result;
        printf("  Private binding %llx -> %llx\n",(unsigned long long)value,(unsigned long long)result);
    }
    return result;
}

/* Resolve by identity, never by nearest-symbol guesses or one global delta. */
static uint64_t translate(struct kernel *src, struct kernel *dst,
                          struct kext_info *ki, struct placement *pl, uint64_t value) {
    active_probe=value;
    uint64_t rovm,rofo;
    if(ro_location(pl,value,1,&rovm,&rofo))return rovm;
    for (int i = 0; i < ki->nseg; i++) {
        struct seg_info *s = &ki->segs[i];
        uint64_t base = placed_base(s->name, pl);
        if (base && value >= s->vmaddr && value - s->vmaddr < s->vmsize)
            {
            uint64_t delta=value-s->vmaddr;
            if(pl->nchunks>1 && !strcmp(s->name,"__TEXT_EXEC")) {
                struct exec_chunk *c = chunk_for(pl, delta);
                if (c) return c->out_vm + (delta - c->donor_off);
            }
            if(pl->text_header_size && !strcmp(s->name,"__TEXT") && delta>=pl->text_header_size)
                return pl->text_payload_vm+delta-pl->text_header_size;
            return base+delta;
        }
    }
    /* Cross-sibling reference: a graft batch (e.g. AppleUSBAudio and
     * AppleUSBDeviceAudioController) can reference each other's data. The
     * sibling's placement is already computed before any fixup runs. */
    for (unsigned s = 0; s < sibling_count; s++) {
        struct kext_info *sk = sibling_kexts[s].ki;
        struct placement *sp = sibling_kexts[s].pl;
        if (sk == ki) continue;
        if (ro_location(sp,value,1,&rovm,&rofo)) return rovm;
        for (int i = 0; i < sk->nseg; i++) {
            struct seg_info *sg = &sk->segs[i];
            uint64_t base = placed_base(sg->name, sp);
            if (base && value >= sg->vmaddr && value - sg->vmaddr < sg->vmsize) {
                uint64_t delta = value - sg->vmaddr;
                if (sp->nchunks > 1 && !strcmp(sg->name, "__TEXT_EXEC")) {
                    struct exec_chunk *c = chunk_for(sp, delta);
                    if (c) return c->out_vm + (delta - c->donor_off);
                }
                if (sp->text_header_size && !strcmp(sg->name, "__TEXT") && delta >= sp->text_header_size)
                    return sp->text_payload_vm + delta - sp->text_header_size;
                return base + delta;
            }
        }
    }
    uint64_t exported = named_symbol(src,dst,value);
    if (exported) return exported;
    uint64_t private_value = resolve_private(src,dst,value,0);
    if (private_value) return private_value;
    fprintf(stderr, "Unresolved source address %llx in %s; refusing output\n",
            (unsigned long long)value, ki->bundle_id);
    exit(1);
}

static int64_t sign_extend(uint64_t n, unsigned bits) {
    return (int64_t)(n ^ (1ULL << (bits - 1))) - (int64_t)(1ULL << (bits - 1));
}
static uint32_t read32(const uint8_t *p) { uint32_t n; memcpy(&n,p,4); return n; }
static void write32(uint8_t *p, uint32_t n) { memcpy(p,&n,4); }
static uint32_t encode_delta(uint32_t ins, int64_t delta, unsigned bits,
                             unsigned shift, unsigned field) {
    int64_t unit = 1LL << shift;
    if (delta % unit || delta / unit < -(1LL << (bits - 1)) ||
        delta / unit >= (1LL << (bits - 1))) {
        fprintf(stderr, "PC-relative relocation out of range/alignment\n"); exit(1);
    }
    uint32_t mask = ((1U << bits) - 1);
    return (ins & ~(mask << field)) | (((uint32_t)(delta / unit) & mask) << field);
}

#include "kextport_adrp.h"

#include "kextport_hidshift.h"

static void fixup_instructions(uint8_t *out, struct kernel *src, struct kernel *dst,
                               struct kext_info *ki, struct placement *pl) {
    unsigned pairs = 0, relatives = 0;
    for (int si = 0; si < ki->nseg; si++) {
        struct seg_info *s = &ki->segs[si];
        if (strcmp(s->name,"__TEXT_EXEC")) continue;
        int64_t sf = vm_to_fileoff(src,s->vmaddr);
        uint8_t *relocated=calloc(s->filesize/4,1);if(!relocated) { fprintf(stderr,"tvos.c:%d\n",__LINE__); exit(1); }
        pairs+=relocate_pages(out,src,dst,ki,pl,s,relocated);
        for (uint64_t i = 0; i + 4 <= s->filesize; i += 4) {
            uint32_t w = read32(src->data + sf + i), patched = w;
            uint64_t pc = s->vmaddr + i, npc = translate(src,dst,ki,pl,pc);
            uint64_t output_fo;
            if (pl->nchunks>1) {
                struct exec_chunk *c = chunk_for(pl, i);
                output_fo = c->out_fo + (i - c->donor_off);
            } else {
                output_fo = pl->texec_fo + i;
            }
            if (relocated[i/4]) continue;
            if ((w & 0x9f000000) == 0x10000000) {
                int64_t imm = sign_extend(((w >> 5 & 0x7ffff) << 2) | (w >> 29 & 3),21);
                int64_t delta = (int64_t)translate(src,dst,ki,pl,pc + imm) - (int64_t)npc;
                if (delta < -(1<<20) || delta >= (1<<20)) { fprintf(stderr,"ADR out of range\n"); exit(1); }
                uint32_t im = (uint32_t)delta & 0x1fffff;
                patched = (w & ~0x60ffffe0U) | ((im & 3) << 29) | ((im >> 2) << 5);
                relatives++;
            } else {
                unsigned bits = 0, field = 0;
                if ((w & 0x7c000000) == 0x14000000) bits = 26;
                else if ((w & 0xff000010) == 0x54000000 ||
                         (w & 0x7e000000) == 0x34000000 ||
                         (w & 0x3b000000) == 0x18000000) { bits = 19; field = 5; }
                else if ((w & 0x7e000000) == 0x36000000) { bits = 14; field = 5; }
                if (bits) {
                    int64_t off = sign_extend((w >> field) & ((1U << bits)-1),bits)*4;
                    uint64_t mapped = translate(src,dst,ki,pl,pc + off);
                    int64_t delta=(int64_t)mapped-(int64_t)npc;
                    if(pl->nchunks>1 && bits!=26 &&
                       (delta/4<-(1LL<<(bits-1)) || delta/4>=(1LL<<(bits-1)))) {
                        if((w&0x3b000000)==0x18000000) {
                            fprintf(stderr,"Split literal load requires unsupported relocation\n");exit(1);
                        }
                        struct exec_chunk *c = chunk_for(pl, i);
                        uint64_t *vvm, *vfo, vend;
                        if(c && c->veneer_end) { vvm=&c->veneer_vm; vfo=&c->veneer_fo; vend=c->veneer_end; }
                        else if(pl->global_veneer_end) { vvm=&pl->global_veneer_vm; vfo=&pl->global_veneer_fo; vend=pl->global_veneer_end; }
                        else {fprintf(stderr,"Chunk missing veneer pool\n");exit(1);}
                        if(*vvm+4>vend) {fprintf(stderr,"Split branch veneer pool exhausted\n");exit(1);}
                        write32(out+*vfo,encode_delta(0x14000000,(int64_t)mapped-(int64_t)*vvm,26,2,0));
                        delta=(int64_t)*vvm-(int64_t)npc;
                        *vvm+=4;*vfo+=4;
                    }
                    patched = encode_delta(w,delta,bits,2,field);
                    relatives++;
                }
            }
            write32(out + output_fo,patched);
        }
        free(relocated);
    }
    printf("  Relocated %u ADRP producers and %u other PC-relative instructions\n",pairs,relatives);
}

/* Iterate relocation records, including pointers aligned to four bytes. */
static int fixup_pointers(uint8_t *out, struct kernel *src_k, struct kernel *dst_k,
                          struct kext_info *ki, struct placement *pl,
                          struct kaslr_table *src_kt, struct kaslr_table *dst_kt,
                          uint64_t arm_platform_delta,
                          uint32_t **new_kaslr_offsets, int *new_kaslr_count) {
    (void)arm_platform_delta;
    *new_kaslr_count = 0;
    *new_kaslr_offsets = malloc((src_kt->count + 1ULL) * sizeof(uint32_t));
    for (uint32_t r = 0; r < src_kt->count; r++) {
        uint64_t loc = src_kt->prelink_text_base + src_kt->offsets[r];
        for (int i = 0; i < ki->nseg; i++) {
            struct seg_info *s = &ki->segs[i];
            uint64_t base = placed_base(s->name,pl), fo = 0;
            if (!base || loc < s->vmaddr || loc - s->vmaddr + 8 > s->filesize) continue;
            if (!strcmp(s->name,"__DATA")) fo = pl->data_fo;
            else if (!strcmp(s->name,"__DATA_CONST")) fo = pl->dconst_fo;
            else { fprintf(stderr,"Unexpected relocation in %s\n",s->name); exit(1); }
            uint64_t off = loc - s->vmaddr, ptr;
            int64_t sf = vm_to_fileoff(src_k,loc);
            memcpy(&ptr,src_k->data + sf,8);
            uint64_t target;
            ptr=bound_slot(loc,ptr,&target) ? target : translate(src_k,dst_k,ki,pl,ptr);
            uint64_t slot_vm=base+off,slot_fo=fo+off;
            if(pl->nro && !strcmp(s->name,"__DATA_CONST") && !ro_location(pl,loc,8,&slot_vm,&slot_fo)) {
                fprintf(stderr,"Relocation crosses a read-only extent\n");exit(1);
            }
            memcpy(out+slot_fo,&ptr,8);
            (*new_kaslr_offsets)[(*new_kaslr_count)++] = (uint32_t)(slot_vm-dst_kt->prelink_text_base);
        }
    }
    return *new_kaslr_count;
}

/* Fix kmod_info structure */
static void fixup_kmod_info(uint8_t *out, uint64_t kmod_fo, struct placement *pl,
                            uint64_t old_text_vm, uint64_t old_text_exec_vm,
                            uint64_t text_size)
{
    (void)old_text_vm; (void)old_text_exec_vm; (void)text_size;
    /* kmod_info.address = kext __TEXT base */
    memcpy(out + kmod_fo + KMOD_ADDR_OFF, &pl->text_vm, 8);

    /* kmod_info.size stays the same (total kext size, doesn't change) */

    /* kmod_info.start and stop are function pointers into __TEXT_EXEC,
       they're KASLR-tracked and handled by the pointer fixup */
}

/* ---- PRELINK_INFO plist manipulation ---- */

/* XML fragments here use Apple's serialized plist grammar (ID/IDREF).
 * Expand donor references before insertion to avoid colliding with receiver IDs. */
static const char *xml_end(const char *start) {
    char tag[64]; size_t n = 0;
    const char *p = start + 1;
    while (*p && *p != '>' && *p != ' ' && *p != '/' && n < sizeof(tag)-1) tag[n++] = *p++;
    tag[n] = 0;
    const char *gt = strchr(p,'>');
    if (!n || !gt) { fprintf(stderr,"Invalid plist XML element\n"); exit(1); }
    if (gt[-1] == '/') return gt+1;
    int depth = 1; p = gt+1;
    while ((p = strchr(p,'<'))) {
        bool close = p[1]=='/'; const char *name = p+1+close;
        if (!strncmp(name,tag,n) && (name[n]=='>' || name[n]==' ' || name[n]=='/')) {
            const char *e = strchr(name,'>');
            if (!e) break;
            if (close) depth--; else if (e[-1]!='/') depth++;
            if (!depth) return e+1;
        }
        p++;
    }
    fprintf(stderr,"Unterminated plist element\n"); exit(1);
}
static char *extract_kext_dict(const char *plist, const char *bundle_id) {
    char needle[512]; snprintf(needle,sizeof(needle),"<key>CFBundleIdentifier</key><string>%s</string>",bundle_id);
    /* A kext can reference its own bundle id inside nested dicts
     * (IOKitPersonalities, OSBundleLibraries). We want the TOP-level kext
     * entry — its enclosing dict must carry _PrelinkExecutableLoadAddr.
     * Scan every occurrence and return the first whose enclosing dict has
     * that key; if none do (e.g. kext merged into the kernel), fall back to
     * the first match so dependency-only lookups still work. */
    const char *first_fallback_start = NULL, *first_fallback_end = NULL;
    for (const char *scan = plist; ; ) {
        const char *match = strstr(scan, needle);
        if (!match) break;
        const char *stack[128]; int depth = 0;
        for (const char *p=plist; p<match; p++) {
            if (!strncmp(p,"<dict>",6)) { if (depth==128) exit(1); stack[depth++]=p; }
            else if (!strncmp(p,"</dict>",7)) depth--;
        }
        if (depth<=0) { scan = match + strlen(needle); continue; }
        const char *start = stack[depth-1], *end = xml_end(start);
        if (!first_fallback_start) { first_fallback_start = start; first_fallback_end = end; }
        /* Check if this dict contains _PrelinkExecutableLoadAddr directly
         * (not inside an inner dict — but a simple substring check works
         * since that key name is unique to the kext root). */
        size_t size = (size_t)(end - start);
        if (memmem(start, size, "<key>_PrelinkExecutableLoadAddr</key>", 37)) {
            char *out = malloc(size+1);
            memcpy(out, start, size); out[size] = 0; return out;
        }
        scan = match + strlen(needle);
    }
    if (!first_fallback_start) return NULL;
    size_t size = (size_t)(first_fallback_end - first_fallback_start);
    char *out = malloc(size+1);
    memcpy(out, first_fallback_start, size); out[size] = 0; return out;
}
static char *expand_xml(const char *fragment, const char *source, int depth) {
    if (depth > 32) { fprintf(stderr,"Cyclic plist reference\n"); exit(1); }
    size_t cap=1024, n=0; char *result=malloc(cap);
    for (const char *p=fragment; *p;) {
        const char *end=p+1; char *owned=NULL; const char *chunk=p; size_t count=1;
        if (*p=='<') {
            const char *gt=strchr(p,'>'); if (!gt) exit(1);
            const char *ref=strstr(p," IDREF=\"");
            if (ref && ref<gt) {
                const char *id=ref+8, *q=strchr(id,'"');
                char needle[128]; if (!q || q-id>80) exit(1);
                snprintf(needle,sizeof(needle)," ID=\"%.*s\"",(int)(q-id),id);
                const char *def=strstr(source,needle); if (!def) { fprintf(stderr,"Missing XML ID\n"); exit(1); }
                while (def>source && *def!='<') def--;
                const char *de=xml_end(def); char *tmp=malloc(de-def+1);
                memcpy(tmp,def,de-def); tmp[de-def]=0;
                owned=expand_xml(tmp,source,depth+1); free(tmp);
                chunk=owned; count=strlen(owned); end=xml_end(p);
            } else {
                const char *id=strstr(p," ID=\"");
                end=gt+1;
                if (id && id<gt) {
                    const char *q=strchr(id+5,'"'); if (!q || q>gt) exit(1);
                    owned=malloc(end-p+1); size_t head=id-p;
                    memcpy(owned,p,head); memcpy(owned+head,q+1,end-q-1);
                    count=head+end-q-1; owned[count]=0; chunk=owned;
                } else count=end-p;
            }
        }
        if (n+count+1>cap) { cap=(n+count+1)*2; result=realloc(result,cap); }
        memcpy(result+n,chunk,count); n+=count; free(owned); p=end;
    }
    result[n]=0; return result;
}
static char *set_xml_address(char *entry,const char *key,uint64_t address) {
    char needle[128]; snprintf(needle,sizeof(needle),"<key>%s</key>",key);
    char *p=strstr(entry,needle); if (!p) { fprintf(stderr,"Missing %s\n",key); exit(1); }
    p+=strlen(needle); while (*p==' '||*p=='\n'||*p=='\t') p++;
    const char *end=xml_end(p); char value[128];
    int n=snprintf(value,sizeof(value),"<integer size=\"64\">0x%llx</integer>",(unsigned long long)address);
    size_t head=p-entry, tail=strlen(end);
    char *out=malloc(head+n+tail+1); memcpy(out,entry,head); memcpy(out+head,value,n);
    memcpy(out+head+n,end,tail+1); free(entry); return out;
}

/* XNU's early KCGEN allocator walks this SECTION, not the plist. Headers
 * must form an unbroken chain advancing by round_up(__TEXT.filesize,64).
 * Constants can share the enclosing segment, but must be outside this section. */
static struct section_64 *header_section(struct kernel *k) {
    struct mach_header_64 *mh=(void *)k->data; uint64_t off=32;
    for(uint32_t i=0;i<mh->ncmds;i++) {
        struct load_command *lc=(void *)(k->data+off);
        if(lc->cmd==LC_SEGMENT_64) {
            struct segment_command_64 *seg=(void *)lc;
            if(!strncmp(seg->segname,"__PRELINK_TEXT",16)) {
                struct section_64 *sec=(void *)(seg+1);
                for(uint32_t j=0;j<seg->nsects;j++)
                    if(!strncmp(sec[j].sectname,"__text",16))return &sec[j];
            }
        }
        off+=lc->cmdsize;
    }
    fprintf(stderr,"Missing prelink header section\n");exit(1);
}
static uint64_t walk_headers(struct kernel *k) {
    struct section_64 *section=header_section(k);
    uint64_t cur=section->addr,end=cur+section->size;
    while(cur<end) {
        int64_t f=vm_to_fileoff(k,cur);
        if(f<0 || end-cur<32 || k->len-(uint64_t)f<32){ fprintf(stderr,"Header walk bounds failure line %d at %llx\n",__LINE__,(unsigned long long)cur);exit(1); }
        struct mach_header_64 *mh=(void *)(k->data+f);
        if(!mh->magic) {
            int64_t tail=vm_to_fileoff(k,end-1);
            if(tail<0 || (uint64_t)(tail-f)+1!=end-cur){ fprintf(stderr,"Header walk bounds failure line %d at %llx\n",__LINE__,(unsigned long long)cur);exit(1); }
            for(uint64_t j=0;j<end-cur;j++)if(k->data[f+j]) {
                fprintf(stderr,"Nonzero data after prelink header chain\n");{ fprintf(stderr,"Header walk bounds failure line %d at %llx\n",__LINE__,(unsigned long long)cur);exit(1); }
            }
            return cur;
        }
        if(mh->magic!=MH_MAGIC_64 || mh->sizeofcmds>end-cur-32) {
            fprintf(stderr,"Invalid sequential prelink header at %llx\n",(unsigned long long)cur);{ fprintf(stderr,"Header walk bounds failure line %d at %llx\n",__LINE__,(unsigned long long)cur);exit(1); }
        }
        uint64_t off=f+32,limit=off+mh->sizeofcmds,text=0;bool split=false;
        for(uint32_t j=0;j<mh->ncmds;j++) {
            if(off+8>limit){ fprintf(stderr,"Header walk bounds failure line %d at %llx\n",__LINE__,(unsigned long long)cur);exit(1); }
            struct load_command *lc=(void *)(k->data+off);
            if(lc->cmdsize<8 || lc->cmdsize>limit-off){ fprintf(stderr,"Header walk bounds failure line %d at %llx\n",__LINE__,(unsigned long long)cur);exit(1); }
            if(lc->cmd==0x1e)split=true;
            if(lc->cmd==LC_SEGMENT_64) {
                if(lc->cmdsize<sizeof(struct segment_command_64)){ fprintf(stderr,"Header walk bounds failure line %d at %llx\n",__LINE__,(unsigned long long)cur);exit(1); }
                struct segment_command_64 *s=(void *)lc;
                /* KPI pseudoextensions have overlapping stripped commands.
                 * Their first, empty LINKEDIT identifies the no-TEXT case. */
                if(j==0 && !strncmp(s->segname,"__LINKEDIT",16) && !s->vmaddr)break;
                if(!strncmp(s->segname,"__TEXT",16))text=s->filesize;
            }
            off+=lc->cmdsize;
        }
        if(text && !split) { fprintf(stderr,"Unsupported nonsplit header chain\n");{ fprintf(stderr,"Header walk bounds failure line %d at %llx\n",__LINE__,(unsigned long long)cur);exit(1); } }
        uint64_t step=text?text:mh->sizeofcmds;
        if(!step || step>UINT64_MAX-63){ fprintf(stderr,"Header walk bounds failure line %d at %llx\n",__LINE__,(unsigned long long)cur);exit(1); }
        step=(step+63)&~63ULL;
        if(step>end-cur){ fprintf(stderr,"Header walk bounds failure line %d at %llx\n",__LINE__,(unsigned long long)cur);exit(1); }
        cur+=step;
    }
    return cur;
}

/* Universal wrappers use big-endian fat_arch records. Mach-O offsets inside
 * an architecture are relative to its slice, so normalize the donor before
 * reading segments, symbols or prelink metadata. */
static uint32_t be32(const uint8_t *p) {
    return (uint32_t)p[0]<<24 | (uint32_t)p[1]<<16 | (uint32_t)p[2]<<8 | p[3];
}
static uint64_t be64(const uint8_t *p) { return (uint64_t)be32(p)<<32 | be32(p+4); }
static void select_source_slice(struct kernel *k) {
    if(k->len<8)return;
    uint32_t magic=be32(k->data);
    if(magic!=0xcafebabe && magic!=0xcafebabf)return;
    uint32_t count=be32(k->data+4),stride=magic==0xcafebabf?32:20;
    if(!count || count>(k->len-8)/stride) { fprintf(stderr,"Invalid universal donor table\n");exit(1); }
    uint64_t offset=0,size=0;unsigned matches=0;
    for(uint32_t i=0;i<count;i++) {
        const uint8_t *arch=k->data+8+(uint64_t)i*stride;
        uint64_t a=stride==32?be64(arch+8):be32(arch+8);
        uint64_t n=stride==32?be64(arch+16):be32(arch+12);
        if(a<8+(uint64_t)count*stride || a>k->len || n>k->len-a) {
            fprintf(stderr,"Invalid universal donor slice bounds\n");exit(1);
        }
        /* These receivers are plain arm64, not arm64e/PAC. */
        if(be32(arch)==0x100000c && (be32(arch+4)&0xffffff)==0) {offset=a;size=n;matches++;}
    }
    if(matches!=1 || size<32) { fprintf(stderr,"Need exactly one plain arm64 donor slice\n");exit(1); }
    uint8_t *slice=malloc((size_t)size);if(!slice) { fprintf(stderr,"tvos.c:%d\n",__LINE__); exit(1); }
    memcpy(slice,k->data+offset,(size_t)size);free(k->data);k->data=slice;k->len=(size_t)size;
    printf("Selected arm64 donor slice: %llu bytes at wrapper offset %llu\n",(unsigned long long)size,(unsigned long long)offset);
}

/* Firmware-family gate only. T7000 identifies an SoC build, not a board.
 * A real DeviceTree and runtime evidence are still needed for device validation. */
static bool has_build(struct kernel *k, const char *version) {
    /* Accepts T7000 (Apple TV HD, iPad mini 4) and S8000 (iPad 5th gen);
     * donor may be either on the iPadOS-16 flow since the USB/Sandbox code is
     * platform-independent, while the receiver (tvOS) is always T7000. */
    int index=seg_by_name(k,"__TEXT");
    if(index<0)return false;
    struct seg_info *s=&k->segs[index];
    unsigned matches=0;
    for(uint64_t i=0;i<s->filesize;i++) {
        const char *p=(const char *)k->data+s->fileoff+i;
        size_t remaining=(size_t)(s->filesize-i),n=strlen(version);
        if(remaining<n || memcmp(p,version,n))continue;
        const char *end=memchr(p,0,remaining);
        if(end && (strstr(p,"/RELEASE_ARM64_T7000") || strstr(p,"/RELEASE_ARM64_S8000")))matches++;
    }
    return matches>0;
}
static bool has_build_strict_t7000(struct kernel *k, const char *version) {
    int index=seg_by_name(k,"__TEXT");
    if(index<0)return false;
    struct seg_info *s=&k->segs[index];
    unsigned matches=0;
    for(uint64_t i=0;i<s->filesize;i++) {
        const char *p=(const char *)k->data+s->fileoff+i;
        size_t remaining=(size_t)(s->filesize-i),n=strlen(version);
        if(remaining<n || memcmp(p,version,n))continue;
        const char *end=memchr(p,0,remaining);
        if(end && strstr(p,"/RELEASE_ARM64_T7000"))matches++;
    }
    return matches>0;
}

/* ---- reclaim shim ----
 * The reclaim step is implemented in kextport_reclaim.h (a byte-exact C port
 * of kextport_reclaim.py). This wrapper only sets up a scratch path for the
 * reclaimed intermediate used by plan/emit flows; --reclaim-only writes
 * straight to argv[3]. The resulting file hashes identically to the standalone
 * Python reclaim output. */

static int reclaim_to_temp(const char *source, char *out_path, size_t cap) {
    int w = snprintf(out_path, cap, "/tmp/kextport-tvos-reclaim-XXXXXX");
    if (w < 0 || (size_t)w >= cap) return -1;
    int fd = mkstemp(out_path);
    if (fd < 0) { perror("mkstemp"); return -1; }
    close(fd);
    if (unlink(out_path) != 0) { perror("unlink tmp"); return -1; }
    if (reclaim_kernel_c(source, out_path) != 0) return -1;
    return 0;
}

#include "kextport_oscarbase.h"
#include "kextport_camera.h"
#include "kextport_biometric.h"
#include "kextport_aksproto.h"
#include "kextport_aksolder.h"
#include "kextport_catacombproto.h"
#include "kextport_aksclass.h"
#include "kextport_akspasscode.h"
#include "kextport_sandboxroom.h"
#include "kextport_audioshift.h"
#include "kextport_accessory.h"
#include "kextport_t7001.h"
#include "kextport_t7001gpu.h"

/* ---- main ---- */

/* Combined-donor dispatcher. Argv layout:
 *   kextport-tvos <tvos> <mini4_15> <ipad5_16> <output> [--biometric] [--t7001] [--map path]
 * Runs four passes: mini4 HDQ/Oscar, iPad5 USB (+ optional Sandbox),
 * mini4 embedded audio/codec/amps, then mini4 camera. Camera reuses the
 * storage reserved by the preceding expansion passes.
 * --biometric adds a fifth pass with the mini4 Touch ID drivers and makes the
 * audio pass reserve room for it. Without the flag nothing changes.
 * --t7001 puts the iPad Air 2 platform pass in front; the D21 donor must then
 * be the Air 2 kernel. It also adds AppleDPDisplay, the built-in panel's
 * driver, to the iPad5 pass. Without the flag nothing changes.
 * Scratch intermediates are removed on success or failure. Each pass is a self-invocation of argv[0], so the single-donor
 * code path is used unchanged. */
static int run_combined(int argc, char **argv) {
    const char *dst_path = argv[1];
    const char *d21_donor = argv[2];
    const char *d22_donor = argv[3];
    const char *out_path  = argv[4];
    bool sandbox=false, biometric=false, t7001=false, panel=false;
    const char *final_map=NULL;
    for (int i=5; i<argc; i++) {
        if (!strcmp(argv[i],"--oscar")) continue; /* Legacy option; now the default. */
        else if (!strcmp(argv[i],"--sandbox")) {
            fprintf(stderr,"--sandbox is disabled in this build: native Sandbox.kext replacement has never been validated on hardware. Re-enable in source if you want to experiment.\n");
            return 1;
        }
        else if (!strcmp(argv[i],"--biometric")) biometric=true;
        else if (!strcmp(argv[i],"--t7001")) t7001=true;
        else if (!strcmp(argv[i],"--panel")) panel=true; /* set by --t7001 below */
        else if (!strcmp(argv[i],"--map") && !final_map && i+1<argc)final_map=argv[++i];
        else { fprintf(stderr,"Unknown combined-mode option: %s\n", argv[i]); return 1; }
    }
    if (t7001) {
        /* Platform pass first, then the usual passes on its output. */
        char platform[]="/tmp/kextport-tvos-t7001-XXXXXX";
        int pfd=mkstemp(platform);
        if(pfd<0){perror("mkstemp");return 1;}
        close(pfd);
        if(unlink(platform)){perror("unlink tmp");return 1;}
        printf("\n=== Platform pass: Air 2/D21 (AppleT7001 + PMGR) ===\n");fflush(stdout);
        const char *pv[]={argv[0],dst_path,d21_donor,platform,"--t7001",NULL};
        pid_t pid=fork();
        if(pid<0){perror("fork");return 1;}
        if(!pid){execv(argv[0],(char *const *)pv);perror("execv");_exit(127);}
        int status=0;
        if(waitpid(pid,&status,0)<0 || !WIFEXITED(status) || WEXITSTATUS(status)) {
            fprintf(stderr,"T7001 platform pass failed (status %d)\n",status);unlink(platform);return 1;
        }
        char **next=calloc((size_t)argc+2,sizeof(*next));int nn=0;
        if(!next){unlink(platform);return 1;}
        for(int i=0;i<argc;i++)if(i<5 || (strcmp(argv[i],"--t7001") && strcmp(argv[i],"--panel")))next[nn++]=i==1?platform:argv[i];
        next[nn++]="--panel";
        int rc=run_combined(nn,next);
        free(next);unlink(platform);
        return rc;
    }
    char tmp3_path[PATH_MAX];
    snprintf(tmp3_path,sizeof(tmp3_path),"/tmp/kextport-tvos-audio-XXXXXX");
    int fd3=mkstemp(tmp3_path);
    if(fd3<0){perror("mkstemp");return 1;}
    close(fd3);
    if(unlink(tmp3_path)){perror("unlink tmp");return 1;}
    char tmp2_path[PATH_MAX];
    snprintf(tmp2_path,sizeof(tmp2_path),"/tmp/kextport-tvos-usb-XXXXXX");
    int fd2=mkstemp(tmp2_path);
    if(fd2<0){perror("mkstemp");return 1;}
    close(fd2);
    if(unlink(tmp2_path)){perror("unlink tmp");return 1;}
    char tmp_path[PATH_MAX];
    snprintf(tmp_path, sizeof(tmp_path), "/tmp/kextport-tvos-combined-XXXXXX");
    int fd = mkstemp(tmp_path);
    if (fd < 0) { perror("mkstemp"); return 1; }
    close(fd);
    /* The per-pass invocation opens its output with O_EXCL. Reserve the unique
     * name and let the first pass create the file afresh. */
    if (unlink(tmp_path) != 0) { perror("unlink tmp"); return 1; }

    const char *pass1[8]; int n1=0;
    pass1[n1++] = argv[0]; pass1[n1++] = dst_path;
    pass1[n1++] = d21_donor; pass1[n1++] = tmp_path;
    pass1[n1++] = NULL;

    const char *pass2[8]; int n2=0;
    pass2[n2++] = argv[0]; pass2[n2++] = tmp_path;
    pass2[n2++] = d22_donor; pass2[n2++] = tmp2_path;
    pass2[n2++] = "--usb";
    if (panel) pass2[n2++] = "--panel";
    if (sandbox) pass2[n2++] = "--sandbox";
    pass2[n2++] = NULL;

    const char *pass3[]={argv[0],tmp2_path,d21_donor,tmp3_path,"--audio",NULL};
    /* Touch ID is the optional last pass; without it camera writes the output. */
    char tmp4_path[PATH_MAX+16];
    snprintf(tmp4_path,sizeof(tmp4_path),"%s-camera",tmp3_path);
    const char *pass4[10]={argv[0],tmp3_path,d21_donor,biometric?tmp4_path:out_path,"--camera","--reference",d22_donor,NULL,NULL,NULL};
    const char *pass5[10]={argv[0],tmp4_path,d21_donor,out_path,"--biometric","--reference",d22_donor,NULL,NULL,NULL};
    const int npasses=biometric?5:4;
    if(final_map){const char **last=biometric?pass5:pass4;last[7]="--map";last[8]=final_map;}
    uint64_t room=0;
    unsetenv(SANDBOX_ROOM_ENV);unsetenv(HIDSHIFT_ROOM_ENV);unsetenv(AUDIOSHIFT_ENV);
    if (biometric ? setenv(BIOMETRIC_ROOM_ENV,"1",1) : unsetenv(BIOMETRIC_ROOM_ENV)) { perror("setenv"); return 1; }
    for (int pass=0; pass<npasses; pass++) {
        const char **pv = pass==0 ? pass1 : pass==1 ? pass2 : pass==2 ? pass3 : pass==3 ? pass4 : pass5;
        printf("\n=== Pass %d/%d: %s donor ===\n", pass+1, npasses,
               pass==0 ? "mini4/D21 (HDQ + Oscar)" : pass==1 ? panel ? "iPad5thgen/D22 (USB + panel)" : "iPad5thgen/D22 (USB)" : pass==2 ? "mini4/D21 (codec + amps + embedded audio)" : pass==3 ? "mini4/D21 (AppleH6CameraInterface)" : "mini4/D21 (Touch ID)");
        fflush(stdout);
        pid_t pid = fork();
        if (pid < 0) { perror("fork"); unlink(tmp_path); unlink(tmp2_path); unlink(tmp3_path); unlink(tmp4_path); return 1; }
        if (pid == 0) {
            execv(argv[0], (char *const *)pv);
            perror("execv"); _exit(127);
        }
        int status=0;
        if (waitpid(pid,&status,0) < 0) { perror("waitpid"); unlink(tmp_path); unlink(tmp2_path); unlink(tmp3_path); unlink(tmp4_path); return 1; }
        if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
            fprintf(stderr,"Pass %d failed (status %d)\n", pass+1, status);
            unlink(tmp_path); unlink(tmp2_path); unlink(tmp3_path); unlink(tmp4_path); return 1;
        }
        uint64_t more = pass==npasses-1 ? sandbox_room_check(out_path,d22_donor) : 0;
        if (more && !room) {
            /* Repeat the audio pass, the last one that can expand the kernel. */
            char value[32]; room=more;
            snprintf(value,sizeof(value),"0x%llx",(unsigned long long)room);
            printf("\nSandbox profiles will not fit: repeating passes 3 to %d with %llu KiB more __PRELINK_TEXT\n",
                   npasses,(unsigned long long)(room>>10));
            if (setenv(SANDBOX_ROOM_ENV,value,1)) { perror("setenv"); return 1; }
            unlink(tmp3_path); unlink(tmp4_path); unlink(out_path);
            if (final_map) unlink(final_map);
            pass=1;
        } else if (more) fprintf(stderr,"warning: still %llu KiB short of space for the sandbox profiles\n",(unsigned long long)(more>>10));
    }
    unlink(tmp_path);
    unlink(tmp2_path);
    unlink(tmp3_path);
    unlink(tmp4_path);
    printf("\nCombined graft written to %s\n", out_path);
    return 0;
}

static const struct { const char *bid, *sn; } usb_list[] = {
    { "com.apple.driver.AppleUSBMike",                  "AppleUSBMike" },
    { "com.apple.driver.AppleIDAMInterface",            "AppleIDAMInterface" },
    { "com.apple.driver.AppleUSBEthernetDevice",        "AppleUSBEthernetDevice" },
    { "com.apple.driver.AppleUSBAudio",                 "AppleUSBAudio" },
    { "com.apple.driver.AppleUSBDeviceAudioController", "AppleUSBDeviceAudioController" },
    /* --panel only, so it has to stay last. Powers the built-in eDP panel and
     * trains its link; without it the display does not return from sleep. */
    { PANEL_ID,                                         "AppleDPDisplay" },
};
#define USB_LIST_MAX (sizeof(usb_list)/sizeof(usb_list[0]))
static unsigned usb_count(void) { return USB_LIST_MAX-(panel_enabled?0:1); }

/* The USB pass gives the largest __PRELINK_DATA gap to read-only payloads and
 * places each __DATA in the others. Returns how much of the largest gap must
 * stay writable: zero while the others suffice, as they do through 16.6. */
static uint64_t usb_writable_reserve(const uint64_t *sizes,int count,const struct gap *gaps,int ngaps) {
    static struct gap rest[MAX_GAPS];int n=0,largest=-1;uint64_t total=0;
    for(int j=0;j<ngaps;j++)if(largest<0 || gaps[j].size>gaps[largest].size)largest=j;
    for(int j=0;j<ngaps;j++)if(j!=largest)rest[n++]=gaps[j];
    bool fits=true;
    for(int i=0;i<count;i++) {
        total+=(sizes[i]+63)&~63ULL;
        if(fits && !find_best_gap(rest,n,sizes[i],NULL,0))fits=false;
    }
    return fits?0:(total+1023)&~1023ULL;
}

/* Bytes to add to __PRELINK_DATA for the USB batch. Its largest gap backs the
 * grafted read-only payloads, and the other fragments shrink as the receiver
 * kernel grows, so size it from the actual shortfall. The need counts donor
 * headers that are later stripped, which leaves slack for fragmentation. */
static uint64_t usb_data_growth(struct kernel *src,struct kernel *dst,uint64_t minimum) {
    uint64_t need=0,pool=0,largest=0,off,max,data[USB_LIST_MAX]={0};
    char *plist=find_prelink_info(src,&off,&max);
    if(!plist)return minimum;
    for(unsigned i=0;i<usb_count();i++) {
        static struct kext_info ki;memset(&ki,0,sizeof(ki));
        if(!find_kext_in_plist(plist,usb_list[i].bid,&ki.load_addr,&ki.size,&ki.source_addr,&ki.kmod_info_addr))
            return minimum; /* reported by the normal donor lookup */
        parse_kext_segs(src,ki.load_addr,&ki);
        for(int s=0;s<ki.nseg;s++)
            if(!strcmp(ki.segs[s].name,"__DATA"))data[i]=ki.segs[s].vmsize;
            else if(!strcmp(ki.segs[s].name,"__TEXT") || !strcmp(ki.segs[s].name,"__DATA_CONST"))need+=ki.segs[s].filesize;
    }
    static struct gap gaps[MAX_GAPS];
    const char *shared[]={"__DATA_CONST","__PLK_DATA_CONST"};
    for(unsigned i=0;i<2;i++) {
        int n=find_gaps(dst,shared[i],0x08,gaps,MAX_GAPS);
        for(int j=0;j<n;j++)pool+=gaps[j].size;
    }
    int n=find_gaps(dst,"__PRELINK_DATA",0x40,gaps,MAX_GAPS);
    for(int j=0;j<n;j++)if(gaps[j].size>largest)largest=gaps[j].size;
    pool+=largest;
    need+=usb_writable_reserve(data,(int)usb_count(),gaps,n);
    uint64_t growth=minimum;
    while(pool+growth<need)growth+=0x4000;
    printf("USB read-only need: %llu bytes, receiver offers %llu + %llu grown\n",
           (unsigned long long)need,(unsigned long long)pool,(unsigned long long)growth);
    return growth;
}

/* Bytes to add to __PRELINK_DATA for the first pass: zero while the read-only
 * payloads pack into the receiver's own constant-data padding, which is true
 * through 16.6. Rehearse the real packing, since fragmentation rather than the
 * byte total decides it. None of these gaps move when the kernel is expanded.
 * *writable receives the part of the grown gap to leave for __DATA. */
static uint64_t oscar_data_growth(struct kernel *src,struct kernel *dst,bool private_base,uint64_t *writable) {
    const char *bids[3];int nk=0;
    static struct kext_info ki[3];static struct placement pl[3];
    static struct gap gaps[MAX_GAPS],base[MAX_GAPS*2+1],pool[MAX_GAPS*2+1];
    int nbase=0;
    bids[nk++]="com.apple.driver.AppleHDQGasGaugeControl";
    if(private_base)bids[nk++]=OSCAR_BASE_ID;
    bids[nk++]="com.apple.driver.AppleOscar";
    *writable=0;
    for(int i=0;i<nk;i++) {
        if(!load_kext_image(src,bids[i],&ki[i]))return 0; /* reported by the normal donor lookup */
        for(int s=0;s<ki[i].nseg;s++)if(!strcmp(ki[i].segs[s].name,"__DATA"))*writable+=(ki[i].segs[s].vmsize+63)&~63ULL;
    }
    *writable=(*writable+1023)&~1023ULL;
    int n=find_gaps(dst,"__DATA_CONST",0x100,gaps,MAX_GAPS);
    for(int j=0;j<n;j++)base[nbase++]=gaps[j];
    n=find_gaps(dst,"__PLK_DATA_CONST",0x40,gaps,MAX_GAPS);
    for(int j=0;j<n;j++)base[nbase++]=gaps[j];
    struct gap tail={0};
    n=find_gaps(dst,"__PRELINK_DATA",0x40,gaps,MAX_GAPS);
    for(int j=0;j<n;j++)if(gaps[j].size>tail.size)tail=gaps[j];
    for(uint64_t growth=0;growth<=0x10000;growth+=0x4000) {
        int npool=nbase;
        memcpy(pool,base,sizeof(pool));memset(pl,0,sizeof(pl));
        if(growth) {
            struct gap g=tail;g.size+=growth-*writable;
            g.vmaddr+=*writable;g.fileoff+=*writable;pool[npool++]=g;
        }
        for(int i=0;i<nk;i++)plan_readonly(src,&ki[i],&pl[i],pool,npool,false);
        for(int i=0;i<nk;i++)reserve_ro_text(&pl[i],pool,npool);
        bool ok=true;
        for(int i=0;i<nk && ok;i++)ok=fill_readonly_retry(src,bids[i],&pl[i],pool,npool,true);
        if(ok)return growth;
    }
    return 0; /* let the real pass report the shortage */
}

int main(int argc, char **argv) {
    /* Combined-donor mode: <tvos> <mini4_15> <ipad5_16> <output> [opts].
     * Detected when 4 positional arguments are provided and none of them is a
     * reserved sentinel (--plan, --audit, --audit-pointers, --reclaim-only). */
    if (argc >= 5) {
        bool reserved = false;
        for (int i=1; i<=4; i++) {
            if (!strcmp(argv[i],"--plan") || !strcmp(argv[i],"--audit") ||
                !strcmp(argv[i],"--audit-pointers") || !strcmp(argv[i],"--reclaim-only") ||
                !strncmp(argv[i],"--",2)) { reserved = true; break; }
        }
        if (!reserved) return run_combined(argc, argv);
    }

    pass_argv=argv;
    audio_shift_load();
    const char *binding_path=NULL,*map_path=NULL,*reference_path=NULL;
    bool reclaim_only=false;
    bool oscar=false, usb=false, sandbox=false, audio=false, camera=false, biometric=false, t7001=false, panel=false;
    if(argc>=4) {
        for(int i=4;i<argc;) {
            if(!strcmp(argv[i],"--reclaim-only") && !reclaim_only){reclaim_only=true;i+=1;continue;}
            if(!strcmp(argv[i],"--oscar") && !oscar){oscar=true;i+=1;continue;}
            if(!strcmp(argv[i],"--camera") && !camera){camera=true;i+=1;continue;}
            if(!strcmp(argv[i],"--biometric") && !biometric){biometric=true;i+=1;continue;}
            if(!strcmp(argv[i],"--audio") && !audio){audio=true;i+=1;continue;}
            if(!strcmp(argv[i],"--t7001") && !t7001){t7001=true;i+=1;continue;}
            if(!strcmp(argv[i],"--usb") && !usb){usb=true;i+=1;continue;}
            if(!strcmp(argv[i],"--panel") && !panel){panel=true;i+=1;continue;}
            if(!strcmp(argv[i],"--sandbox")){
                fprintf(stderr,"--sandbox is disabled in this build: native Sandbox.kext replacement has never been validated on hardware. Re-enable in source if you want to experiment.\n");
                return 1;
            }
            if(i+1==argc){fprintf(stderr,"Missing option argument\n");return 1;}
            if(!strcmp(argv[i],"--reference") && !reference_path){reference_path=argv[i+1];i+=2;}
            else if(!strcmp(argv[i],"--bindings") && !binding_path){binding_path=argv[i+1];i+=2;}
            else if(!strcmp(argv[i],"--map") && !map_path){map_path=argv[i+1];i+=2;}
            else {fprintf(stderr,"Unknown or duplicate option\n");return 1;}
        }
        argc=4;
    }
    bool plan = argc == 4 && !strcmp(argv[3],"--plan");
    bool pointer_audit = argc == 4 && !strcmp(argv[3],"--audit-pointers");
    bool audit = argc == 4 && (!strcmp(argv[3], "--audit") || pointer_audit);
    if (argc != 4) {
        fprintf(stderr, "Usage: %s <dst_kernel> <src_kernel> <output|--plan|--audit|--audit-pointers> [--reclaim-only] [--oscar] [--audio] [--camera] [--biometric] [--usb [--panel]] [--t7001] [--sandbox] [--bindings path] [--reference kernel] [--map path]\n", argv[0]);
        return 1;
    }
    if(panel && !usb){fprintf(stderr,"--panel is part of the --usb pass\n");return 1;}
    if(reference_path && !camera && !biometric){fprintf(stderr,"--reference is only supported with --camera or --biometric\n");return 1;}
    if(biometric && !reference_path){fprintf(stderr,"--biometric requires --reference <iPadOS donor kernel>\n");return 1;}
    if(camera && !reference_path){fprintf(stderr,"--camera requires --reference <iPadOS donor kernel>\n");return 1;}
    if(camera && (audio || oscar || usb || sandbox || reclaim_only)) {
        fprintf(stderr,"--camera is a separate mini4 camera-only pass after audio\n");return 1;
    }
    if(biometric && (camera || audio || oscar || usb || sandbox || reclaim_only)) {
        fprintf(stderr,"--biometric is a separate mini4 Touch ID pass after camera\n");return 1;
    }
    if(t7001 && (biometric || camera || audio || oscar || usb || sandbox || reclaim_only)) {
        fprintf(stderr,"--t7001 is a separate iPad Air 2 platform pass, before the others\n");return 1;
    }
    if (audio && (oscar || usb || sandbox || reclaim_only)) {
        fprintf(stderr,"--audio is a separate mini4 audio-only pass\n"); return 1;
    }
    if (oscar && (usb || sandbox)) {
        /* --oscar is mini4-donor (Darwin 21); --usb and --sandbox are
         * iPad5thgen-donor (Darwin 22). --usb+--sandbox is allowed. Any mix
         * of --oscar with --usb/--sandbox is incoherent: donor mismatch. */
        fprintf(stderr,"--oscar (mini4/D21 donor) cannot be combined with --usb or --sandbox (iPad5thgen/D22 donor)\n");
        return 1;
    }
    if (reclaim_only && (plan || audit)) {
        fprintf(stderr,"--reclaim-only expects an output path, not --plan or an audit mode\n");return 1;
    }

    /* Default both mini 4 grafts together. --oscar remains accepted for older
     * command lines; D22-only invocations must never source Oscar from iPad5. */
    bool d22_flow = usb || sandbox;
    oscar = !d22_flow && !audio && !camera && !biometric && !t7001;
    camera_enabled = camera;
    biometric_enabled = biometric;
    audio_enabled = audio;
    oscar_enabled = oscar;
    usb_enabled = usb;
    panel_enabled = panel;
    sandbox_enabled = sandbox;
    t7001_enabled = t7001;
    /* Exposing retired __TEXT bodies as RO pool recycles space from the six
     * reclaimed bundles. Needed for any D22 graft because the natural pool
     * is too small without it. */
    expose_retired_text = (usb || sandbox || audio || camera || biometric);
    /* Kext count:
     *   mini4/D21 flow: HDQ and Oscar by default.
     *   iPad5thgen/D22 flow: no HDQ (donor lacks T7000 HDQ). USB adds 5 kexts
     *   (Mike, IDAMInterface, EthernetDevice, Audio, DeviceAudioController);
     *   Sandbox adds 1. HDQ stays off when --usb or --sandbox is in play. */
    int kext_count;
    if(t7001) {
        kext_count = T7001_COUNT;
    } else if(biometric) {
        kext_count = BIOMETRIC_COUNT;
    } else if(camera) {
        kext_count = 1;
    } else if (audio) {
        kext_count = 8;
    } else if (d22_flow) {
        kext_count = (usb ? (int)usb_count() : 0) + (sandbox ? 1 : 0);
    } else {
        kext_count = oscar ? 2 : 1;
    }

    struct stat input_stat, output_stat;
    for (int i=1;i<=2;i++) {
        if (!stat(argv[i],&input_stat) && !stat(argv[3],&output_stat) &&
            input_stat.st_dev==output_stat.st_dev && input_stat.st_ino==output_stat.st_ino) {
            fprintf(stderr,"Output must not alias an input file\n"); return 1;
        }
    }
    /* Reclaim unconditionally for plan and emit paths. --reclaim-only writes
     * the Python reclaim output directly to argv[3] and exits; the audit modes
     * only touch donor content and skip reclaim. */
    const char *dst_path = argv[1];
    char reclaim_tmp[PATH_MAX] = {0};
    bool have_reclaim_tmp = false;
    /* Register sandbox for replacement before reclaim runs so its __TEXT /
     * __DATA_CONST space becomes available to the RO pool and its PRELINK_INFO
     * entry is removed. The dependent check is skipped because the graft step
     * inserts a same-bundle-id donor image. */
    if (sandbox_enabled) {
        reclaim_set_replacement("com.apple.security.sandbox");
    }
    if (reclaim_only) {
        if (reclaim_kernel_c(argv[1], argv[3]) != 0) return 1;
        printf("Reclaim-only output written to %s\n", argv[3]);
        return 0;
    }
    if (!audit) {
        if (reclaim_to_temp(argv[1], reclaim_tmp, sizeof(reclaim_tmp)) != 0) return 1;
        have_reclaim_tmp = true;
        dst_path = reclaim_tmp;
    }

    /* Load files */
    FILE *f;
    struct kernel dst, src;
    memset(&dst, 0, sizeof(dst));
    memset(&src, 0, sizeof(src));

    f = fopen(dst_path, "rb");
    if (!f) { perror(dst_path); if(have_reclaim_tmp)unlink(reclaim_tmp); return 1; }
    fseek(f, 0, SEEK_END); dst.len = ftell(f); fseek(f, 0, SEEK_SET);
    dst.data = malloc(dst.len);
    if (dst.len < 32 || fread(dst.data, 1, dst.len, f) != dst.len) { fprintf(stderr,"Invalid destination read\n"); if(have_reclaim_tmp)unlink(reclaim_tmp); return 1; }
    fclose(f);
    if (have_reclaim_tmp) unlink(reclaim_tmp);

    f = fopen(argv[2], "rb");
    if (!f) { perror(argv[2]); return 1; }
    fseek(f, 0, SEEK_END); src.len = ftell(f); fseek(f, 0, SEEK_SET);
    src.data = malloc(src.len);
    if (src.len < 32 || fread(src.data, 1, src.len, f) != src.len) { fprintf(stderr,"Invalid source read\n"); return 1; }
    fclose(f);

    select_source_slice(&src);
    parse_kernel(&dst);
    parse_kernel(&src);

    /* Oscar's short conditional branches cannot all reach a shared veneer
     * pool when its executable is scattered across the receiver. Reserve a
     * contiguous 128 KiB RX extent for the 0x1ad8c-byte mini4 image. The USB
     * pass retains its own storage budget when composing both donors. */
    uint64_t oscar_growth=0,oscar_writable=0;
    bool private_base=oscar && !audit && oscar_needs_private_base(&src,&dst);
    if(private_base){rename_oscar_base(&src);kext_count++;}
    if (oscar && !audit) {
        oscar_growth=oscar_data_growth(&src,&dst,private_base,&oscar_writable);
        printf("kc_expand: reserving 128 KiB contiguous RX space for mini4 Oscar\n");
        if(oscar_growth)printf("kc_expand: receiver constant data is too full for Oscar; adding %llu KiB\n",
                               (unsigned long long)(oscar_growth>>10));
        kc_expand(&dst,0x20000,0,oscar_growth,0);
    }

    /* Grow receiver kext-storage segments so USBAudio's 370 KB __TEXT_EXEC
     * fits in __PLK_TEXT_EXEC and the slim headers fit in __PRELINK_TEXT.
     * Active for --usb. Increments are
     * 16 KB-aligned; must all stay under iBoot's virtual-base alignment
     * window below __PRELINK_TEXT. */
    if (d22_flow && usb) {
        const char *s = getenv("KEXTPORT_KCEXPAND");
        if (s && !strcmp(s, "0")) {
            /* explicitly disabled */
        } else {
            uint64_t E = 0x80000;  /* +512 KB __PLK_TEXT_EXEC */
            if (panel) E += 0x14000; /* AppleDPDisplay: 69 KB of code */
            uint64_t P = 0x40000;  /* +256 KB __PRELINK_TEXT */
            uint64_t D = usb_data_growth(&src,&dst,0x10000); /* at least +64 KB __PRELINK_DATA */
            uint64_t I = 0x10000;  /* +64  KB __PRELINK_INFO */
            printf("kc_expand: +%llx PLK_TEXT_EXEC / +%llx PRELINK_TEXT / +%llx PRELINK_DATA / +%llx PRELINK_INFO\n",
                   (unsigned long long)E,(unsigned long long)P,(unsigned long long)D,(unsigned long long)I);
            kc_expand(&dst, E, P, D, I);
            printf("kc_expand: dst grown to %zu bytes, %d segments\n", dst.len, dst.nseg);
        }
    }

    if (audio && !audit) {
        printf("kc_expand: reserving mini4 embedded-audio storage before placement\n");
        const char *room=getenv(SANDBOX_ROOM_ENV); /* set by run_combined */
        uint64_t bio[4]={0};
        if(getenv(BIOMETRIC_ROOM_ENV))biometric_room(&src,bio); /* for pass 5 */
        kc_expand(&dst,0x80000+bio[0],0x40000+(room?strtoull(room,NULL,0):0)+bio[1],0x10000+bio[2],0x10000+bio[3]);
    }

    if (t7001 && !audit) {
        /* AGXG4G: 280 KiB of code, 110 KiB of constants; its firmware: 117 KiB.
         * All but the code goes into __PRELINK_DATA. __PRELINK_TEXT only gets
         * the headers, because the passes that follow expand it again. */
        printf("kc_expand: reserving A8X GPU driver storage before placement\n");
        kc_expand(&dst,0x48000,0x4000,0x40000,0x8000);
    }

    /* Camera reuses the preceding audio pass's remaining capacity. Do not
     * expand here: that receiver already has live slide slots in PRELINK_TEXT.
     * The normal allocator rejects insufficient storage before publishing. */
    /* No exact kernel version checks: this build accepts any Darwin arm64
     * kernelcache for donor and receiver so we can test on new kernels.
     * has_build / has_build_strict_t7000 kept above for optional use. */
    (void)has_build; (void)has_build_strict_t7000;

    printf("Dst kernel: %zu bytes, %d segments\n", dst.len, dst.nseg);
    printf("Src kernel: %zu bytes, %d segments\n", src.len, src.nseg);

    /* Edits the receiver's own AppleT7000PMGR, so it has to come before the
     * output copy and the free-space scan. Audit modes leave it out. */
    if(t7001 && !audit) {
        init_private(&src,&dst);
        port_t7001_pmgr(&src,&dst);
        agx_learn(&src,&dst);
    }

    /* Make output as copy of dst */
    uint8_t *out = malloc(dst.len);
    memcpy(out, dst.data, dst.len);

    uint64_t pi_off_check, pi_size_check;
    char *existing = find_prelink_info(&dst,&pi_off_check,&pi_size_check);
    if (!existing) {
        fprintf(stderr,"Destination missing metadata\n"); return 1;
    }
    if (!d22_flow && !audio && !camera && !biometric && !t7001 && strstr(existing,"com.apple.driver.AppleHDQGasGaugeControl</string>")) {
        fprintf(stderr,"Destination already contains AppleHDQGasGaugeControl\n"); return 1;
    }
    /* Find source plist */
    uint64_t src_pi_off, src_pi_max;
    char *src_plist = find_prelink_info(&src, &src_pi_off, &src_pi_max);
    if (!src_plist) { fprintf(stderr, "No __PRELINK_INFO in source\n"); return 1; }

    /* Only selected kexts are required, allocated, relocated and inserted.
     * The mini4 flow includes HDQ and Oscar by default; --usb substitutes
     * 5 iPad5thgen USB kexts for the mini4 batch;
     * --sandbox adds the iPad5thgen sandbox kext. */
    struct kext_entry {
        const char *bundle_id;
        const char *short_name;
        struct kext_info ki;
    };
    struct kext_entry kexts[16];
    unsigned ki_i = 0;
    if(t7001) {
        for(unsigned i=0;i<T7001_COUNT;i++) {
            char *entry=extract_kext_dict(existing,t7001_ids[i]);
            if(entry){free(entry);fprintf(stderr,"Destination already contains %s\n",t7001_ids[i]);return 1;}
            kexts[ki_i++]=(struct kext_entry){t7001_ids[i],strrchr(t7001_ids[i],'.')+1,{0}};
        }
    } else if(camera) {
        const char *bid="com.apple.driver.AppleH6CameraInterface";
        char *entry=extract_kext_dict(existing,bid);
        if(entry){free(entry);fprintf(stderr,"Destination already contains %s\n",bid);return 1;}
        entry=extract_kext_dict(existing,"com.apple.driver.AppleCS42L81Audio");
        if(!entry){fprintf(stderr,"--camera requires the completed audio graft as receiver\n");return 1;}
        free(entry);
        kexts[ki_i++]=(struct kext_entry){bid,"AppleH6CameraInterface",{0}};
    } else if(biometric) {
        for(unsigned i=0;i<BIOMETRIC_COUNT;i++) {
            char *entry=extract_kext_dict(existing,biometric_ids[i]);
            if(entry){free(entry);fprintf(stderr,"Destination already contains %s\n",biometric_ids[i]);return 1;}
            kexts[ki_i++]=(struct kext_entry){biometric_ids[i],strrchr(biometric_ids[i],'.')+1,{0}};
        }
    } else if (audio) {
        const char *audio_ids[]={
            "com.apple.driver.AppleEmbeddedAudioLibs",
            "com.apple.iokit.AppleARMIISAudio",
            "com.apple.driver.AppleEmbeddedAudio",
            "com.apple.driver.AppleCSEmbeddedAudio",
            "com.apple.iokit.IOMikeyBusFamily",
            "com.apple.driver.AppleCS42L81Audio",
            "com.apple.driver.AppleCS35L19Amp",
            "com.apple.driver.AppleMAX98721Amp"};
        for(unsigned i=0;i<sizeof(audio_ids)/sizeof(audio_ids[0]);i++) {
            char *entry=extract_kext_dict(existing,audio_ids[i]);
            if(entry) {free(entry);fprintf(stderr,"Destination already contains %s\n",audio_ids[i]);return 1;}
            if(!strcmp(audio_ids[i],"com.apple.driver.AppleCS35L19Amp")) {
                /* iPad Air 2 kernels do not have this amplifier's driver. */
                char *donor=extract_kext_dict(src_plist,audio_ids[i]);
                if(!donor){printf("Donor has no %s; skipping it\n",audio_ids[i]);kext_count--;continue;}
                free(donor);
            }
            kexts[ki_i++] = (struct kext_entry){audio_ids[i],strrchr(audio_ids[i],'.')+1,{0}};
        }
    } else if (!d22_flow) {
        kexts[ki_i++] = (struct kext_entry){
            "com.apple.driver.AppleHDQGasGaugeControl", "AppleHDQGasGaugeControl", {0} };
        if (oscar) {
            if (strstr(existing,"com.apple.driver.AppleOscar</string>")) {
                fprintf(stderr,"Destination already contains AppleOscar\n"); return 1;
            }
            if (private_base)
                kexts[ki_i++] = (struct kext_entry){ OSCAR_BASE_ID, "IOSlaveProcessor", {0} };
            kexts[ki_i++] = (struct kext_entry){
                "com.apple.driver.AppleOscar", "AppleOscar", {0} };
        }
    } else {
        if (usb) {
            /* All USB drivers come from this one iPad5thgen donor. Receiver
             * expansion above provides contiguous RX and header capacity for
             * AppleUSBAudio; the controller's dependency is in this batch. */
            for (unsigned i=0; i<usb_count(); i++) {
                char needle[128]; snprintf(needle, sizeof(needle), "<string>%s</string>", usb_list[i].bid);
                if (strstr(existing, needle)) {
                    fprintf(stderr,"Destination already contains %s\n", usb_list[i].bid); return 1;
                }
                kexts[ki_i++] = (struct kext_entry){ usb_list[i].bid, usb_list[i].sn, {0} };
            }
        }
        if (sandbox) {
            /* Sandbox already exists in receiver; replacement is handled by the
             * reclaim pass (sandbox is added to RECLAIM_BUNDLES when --sandbox
             * is active). After reclaim removes the old one, add the donor. */
            kexts[ki_i++] = (struct kext_entry){
                "com.apple.security.sandbox", "Sandbox", {0} };
        }
    }
    if (ki_i != (unsigned)kext_count) {
        fprintf(stderr,"Internal error: kext list population mismatch (%u != %d)\n",
                ki_i, kext_count);
        return 1;
    }

    for (int i = 0; i < kext_count; i++) {
        struct kext_info *ki = &kexts[i].ki;
        memset(ki, 0, sizeof(*ki));
        strncpy(ki->bundle_id, kexts[i].bundle_id, sizeof(ki->bundle_id) - 1);

        if (!find_kext_in_plist(src_plist, kexts[i].bundle_id,
                                &ki->load_addr, &ki->size,
                                &ki->source_addr, &ki->kmod_info_addr)) {
            fprintf(stderr, "Cannot find %s in source kernel\n", kexts[i].bundle_id);
            return 1;
        }

        parse_kext_segs(&src, ki->load_addr, ki);
        if(ki->nseg!=5) { fprintf(stderr,"Unsupported donor segment layout\n");return 1; }
        for(int j=0;j<ki->nseg;j++) {
            struct seg_info *s=&ki->segs[j];
            if(strcmp(s->name,"__TEXT") && strcmp(s->name,"__TEXT_EXEC") &&
               strcmp(s->name,"__DATA") && strcmp(s->name,"__DATA_CONST") && strcmp(s->name,"__LINKEDIT"))return 1;
        }
        char *raw=extract_kext_dict(src_plist,ki->bundle_id);
        char *entry=expand_xml(raw,src_plist,0);free(raw);
        const char *libs=strstr(entry,"<key>OSBundleLibraries</key>");
        if(!libs) { free(entry);return 1; }
        libs=strstr(libs,"<dict>"); const char *libs_end=xml_end(libs);
        for(const char *q=libs;(q=strstr(q,"<key>")) && q<libs_end;q+=5) {
            const char *end=strstr(q,"</key>");char id[256];
            if(!end || end-q-5>=255)return 1;
            snprintf(id,sizeof(id),"%.*s",(int)(end-q-5),q+5);
            char *dependency=extract_kext_dict(existing,id);
            if(!dependency) {
                /* A dep may be another kext in this same graft batch (e.g.
                 * AppleUSBDeviceAudioController depends on AppleUSBAudio,
                 * both grafted together). Accept it in that case. */
                bool sibling = false;
                for (int sj = 0; sj < kext_count; sj++) {
                    if (!strcmp(kexts[sj].bundle_id, id)) { sibling = true; break; }
                }
                if (!sibling) { fprintf(stderr,"Missing receiver dependency %s\n",id);return 1; }
            } else free(dependency);
        }
        free(entry);
        printf("\n%s: load=%llx size=%llx kmod=%llx segs=%d\n",
               kexts[i].short_name,
               (unsigned long long)ki->load_addr,
               (unsigned long long)ki->size,
               (unsigned long long)ki->kmod_info_addr,
               ki->nseg);
        for (int s = 0; s < ki->nseg; s++)
            printf("  %-16s vm=%llx vmsize=%llx filesize=%llx\n",
                   ki->segs[s].name,
                   (unsigned long long)ki->segs[s].vmaddr,
                   (unsigned long long)ki->segs[s].vmsize,
                   (unsigned long long)ki->segs[s].filesize);
    }

    /* Find free gaps in dst kernel */
    struct gap te_gaps[MAX_GAPS], pt_gaps[MAX_GAPS], pd_gaps[MAX_GAPS], pdc_gaps[MAX_GAPS];
    struct gap kernel_code[MAX_GAPS],kernel_const[MAX_GAPS];
    int nkcode=find_gaps(&dst,"__TEXT_EXEC",0x100,kernel_code,MAX_GAPS);
    /* Lower minimum for __DATA_CONST/__PLK_DATA_CONST scavenging on the d22
     * flow — bigger kext batches (5 USB kexts, Sandbox) exhaust the 256-byte
     * floor pool, but many small fragments (16-byte aligned) remain usable. */
    unsigned dc_min = (d22_flow || audio || camera || biometric) ? 0x08 : 0x100;
    unsigned pdc_min = (d22_flow || audio || camera || biometric) ? 0x08 : 0x40;
    int nkconst=find_gaps(&dst,"__DATA_CONST",dc_min,kernel_const,MAX_GAPS);
    int n_te = find_gaps(&dst, "__PLK_TEXT_EXEC", 0x100, te_gaps, MAX_GAPS);
    int n_pt = find_gaps(&dst, "__PRELINK_TEXT", 0x40, pt_gaps, MAX_GAPS);
    int n_pd = find_gaps(&dst, "__PRELINK_DATA", 0x40, pd_gaps, MAX_GAPS);
    int n_pdc = find_gaps(&dst, "__PLK_DATA_CONST", pdc_min, pdc_gaps, MAX_GAPS);

    printf("\nFree gaps: TEXT_EXEC=%d, PRELINK_TEXT=%d, PRELINK_DATA=%d, DATA_CONST=%d\n",
           n_te, n_pt, n_pd, n_pdc);

    if(binding_path)load_bindings(binding_path,&src,&dst);
    if(!t7001 || audit)init_private(&src,&dst);
    if(camera)init_camera_reference(reference_path,&src,&dst);
    if(biometric)init_biometric_reference(reference_path,&src,&dst);
    int64_t arm_delta = 0;

    /* Parse KASLR tables */
    struct kaslr_table src_kt, dst_kt;
    if (!parse_kaslr_table(&src, &src_kt)) {
        fprintf(stderr, "Failed to parse source KASLR table\n"); return 1;
    }
    if (!parse_kaslr_table(&dst, &dst_kt)) {
        fprintf(stderr, "Failed to parse dst KASLR table\n"); return 1;
    }
    printf("KASLR offsets: src=%u dst=%u\n", src_kt.count, dst_kt.count);

    /* Exercise the supported relocations without allocating receiver storage.
     * The scratch image uses donor coordinates; no file is created in this mode.
     * Passing this checks tool coverage, not cross-version ABI or hardware. */
    if (audit) {
        uint8_t *scratch = malloc(src.len);
        if (!scratch) return 1;
        memcpy(scratch, src.data, src.len);
        /* Audit uses donor coordinates as placements. Preload the sibling
         * table so each kext's fixup can resolve pointers into another kext
         * being grafted in this same batch; cross-sibling references
         * trivially map to the donor value, which is what audit needs. */
        static struct placement audit_pls[16];
        memset(audit_pls, 0, sizeof(audit_pls));
        sibling_count = 0;
        for (int i=0;i<kext_count;i++) {
            struct kext_info *ki=&kexts[i].ki;
            struct placement *pp=&audit_pls[i];
            for (int j=0;j<ki->nseg;j++) {
                struct seg_info *seg=&ki->segs[j];
                int64_t fo=vm_to_fileoff(&src,seg->vmaddr);
                if (!strcmp(seg->name,"__TEXT")) {pp->text_vm=seg->vmaddr;pp->text_fo=fo;}
                if (!strcmp(seg->name,"__TEXT_EXEC")) {pp->texec_vm=seg->vmaddr;pp->texec_fo=fo;}
                if (!strcmp(seg->name,"__DATA")) {pp->data_vm=seg->vmaddr;pp->data_fo=fo;}
                if (!strcmp(seg->name,"__DATA_CONST")) {pp->dconst_vm=seg->vmaddr;pp->dconst_fo=fo;}
            }
            sibling_kexts[sibling_count++] = (struct sibling){ ki, pp };
        }
        for (int i=0;i<kext_count;i++) {
            struct kext_info *ki=&kexts[i].ki;
            struct placement *p=&audit_pls[i];
            printf("Auditing %s relocation support\n",ki->bundle_id);
            if(!pointer_audit)fixup_instructions(scratch,&src,&dst,ki,p);
            uint32_t *offsets=NULL;int count=0;
            fixup_pointers(scratch,&src,&dst,ki,p,&src_kt,&dst_kt,0,&offsets,&count);
            free(offsets);
        }
        sibling_count = 0;
        free(scratch);free(src_kt.offsets);free(dst_kt.offsets);
        free(out);free(src.data);free(dst.data);
        printf("%s coverage audit passed; placement, ABI and device remain unvalidated.\n",
               pointer_audit ? "Pointer-binding" : "Relocation");
        return 0;
    }

    /* Place kexts */
    uint64_t used_te[MAX_RX_CHUNKS+16] = {0}, used_pt[16] = {0}, used_pd[16] = {0};
    uint64_t used_kcode[16]={0},used_kconst[16]={0};int nused_kcode=0,nused_kconst=0;
    int nused_te = 0, nused_pt = 0, nused_pd = 0;

    struct placement placements[16] = {0};
    uint64_t chain_end=walk_headers(&dst),header_bytes=0;
    /* Upper bound on the total header footprint, used only to gate pt_gaps
     * that would sit BEFORE the last kext's text_vm. Each kext consumes at
     * most slim_header(k,false) rounded up to a cache line, plus a
     * segment_command_64 + section_64 slack, so this always overestimates. */
    uint64_t header_bytes_bound = 0;
    for (int i=0; i<kext_count; i++) {
        int64_t f = vm_to_fileoff(&src, kexts[i].ki.load_addr);
        size_t est = slim_header(src.data+f, false);
        est += sizeof(struct segment_command_64) + sizeof(struct section_64);
        header_bytes_bound += (est + 63) & ~(uint64_t)63;
    }
    /* Audio/camera extra RO mappings add segment/section commands after RO
     * planning. Reserve a bounded header budget, and enforce it below. */
    if((audio || camera || biometric || t7001) && header_bytes_bound<0x10000)header_bytes_bound=0x10000;
    uint64_t text_vm_max = chain_end + header_bytes_bound;
    struct gap ro_pool[MAX_GAPS*4];int n_ro=0;
    for(int i=0;i<nkconst;i++)ro_pool[n_ro++]=kernel_const[i];
    for(int i=0;i<n_pdc;i++)ro_pool[n_ro++]=pdc_gaps[i];
    /* Larger grafts (5 USB kexts, Sandbox) exceed the main-kernel __DATA_CONST
     * and __PLK_DATA_CONST gap budget on their own. __PRELINK_TEXT holds the
     * kext __TEXT payloads already and remains read-only at runtime, so its
     * free fragments are valid additional RO pool. Gate pt_gaps by
     * text_vm_max (the last kext's upper-bound text_vm): each kext N takes
     * text_vm[N] = chain_end + sum(slim headers 0..N-1), and
     * build_fragmented_header encodes group fileoff as (vmaddr - text_vm[N]),
     * so a group's vmaddr must be >= the largest kext's text_vm to stay
     * non-negative for every kext. */
    if (d22_flow || audio || camera || biometric || oscar_growth || t7001) {
        for(int i=0;i<n_pt && !oscar_growth && !t7001;i++) {
            struct gap g=pt_gaps[i];
            /* Keep header capacity at the front of a newly expanded gap;
             * its remaining tail is safe for every sibling's RO payload. */
            if((audio || camera || biometric) && g.vmaddr<text_vm_max && text_vm_max-g.vmaddr<g.size) {
                uint64_t skip=(text_vm_max-g.vmaddr+63)&~63ULL;
                if(skip>=g.size)continue;
                g.vmaddr+=skip;g.fileoff+=skip;g.size-=skip;
            }
            if(g.vmaddr>=text_vm_max)ro_pool[n_ro++]=g;
        }
        /* The d22_flow 5-kext graft also needs the single largest
         * __PRELINK_DATA gap to cover AppleUSBAudio's partition tail.
         * Reserve the smaller pd_gaps for kext __DATA (total ~3 KB
         * across 5 kexts) and move the largest into the RO pool. */
        int biggest=-1;uint64_t bsize=0;
        for(int i=0;i<n_pd;i++)if(pd_gaps[i].size>bsize){bsize=pd_gaps[i].size;biggest=i;}
        if(!audio && !camera && !biometric && biggest>=0 && bsize>=0x1000) {
            /* Leave this gap's front for writable __DATA when needed. */
            uint64_t keep=oscar_growth?oscar_writable:0;
            if(usb || t7001) {
                uint64_t sizes[16]={0};
                for(int i=0;i<kext_count;i++)for(int j=0;j<kexts[i].ki.nseg;j++)
                    if(!strcmp(kexts[i].ki.segs[j].name,"__DATA"))sizes[i]=kexts[i].ki.segs[j].vmsize;
                keep=usb_writable_reserve(sizes,kext_count,pd_gaps,n_pd);
            }
            struct gap g=pd_gaps[biggest];
            g.vmaddr+=keep;g.fileoff+=keep;g.size-=keep;
            ro_pool[n_ro++]=g;
            if(keep)pd_gaps[biggest].size=keep;
            else {
            for(int i=biggest;i<n_pd-1;i++)pd_gaps[i]=pd_gaps[i+1];
            n_pd--;
            }
        }
    }
    /* Embedded runtime file offsets must remain nonnegative relative to headers. */
    uint64_t ro_total=0;for(int i=0;i<n_ro;i++)ro_total+=ro_pool[i].size;
    printf("Read-only pool: %llu bytes\n",(unsigned long long)ro_total);
    for(int i=0;i<kext_count;i++)plan_readonly(&src,&kexts[i].ki,&placements[i],ro_pool,n_ro,false);
    for(int i=0;i<kext_count;i++)reserve_ro_text(&placements[i],ro_pool,n_ro);
    for(int i=0;i<kext_count;i++)plan_readonly(&src,&kexts[i].ki,&placements[i],ro_pool,n_ro,true);
    for(int i=0;i<kext_count;i++)for(int j=0;j<kexts[i].ki.nseg;j++)
        if(!strcmp(kexts[i].ki.segs[j].name,"__TEXT"))
            header_bytes+=(kexts[i].ki.segs[j].filesize+63)&~63ULL;
    struct gap *header_gap=NULL;
    for(int i=0;i<n_pt;i++)if(chain_end>=pt_gaps[i].vmaddr &&
        chain_end-pt_gaps[i].vmaddr<=pt_gaps[i].size &&
        header_bytes<=pt_gaps[i].size-(chain_end-pt_gaps[i].vmaddr))header_gap=&pt_gaps[i];
    /* A receiver may have enough room for the original headers/strings but
     * still require a split RX allocation. Reserve compact-header capacity
     * for the extra segment command in that case too. Keep the original
     * placement path when each donor executable fits an existing RX gap. */
    if(placements[0].nro)header_gap=NULL;
    if(header_gap) {
        uint64_t largest_rx=0;
        for(int j=0;j<n_te;j++)if(te_gaps[j].size>largest_rx)largest_rx=te_gaps[j].size;
        for(int j=0;j<nkcode;j++)if(kernel_code[j].size>largest_rx)largest_rx=kernel_code[j].size;
        for(int i=0;i<kext_count;i++)for(int j=0;j<kexts[i].ki.nseg;j++)
            if(!strcmp(kexts[i].ki.segs[j].name,"__TEXT_EXEC") &&
               kexts[i].ki.segs[j].filesize>largest_rx)header_gap=NULL;
    }
    if(!header_gap) {
        header_bytes=0;
        for(int i=0;i<kext_count;i++) {
            struct placement *p=&placements[i];
            int64_t f=vm_to_fileoff(&src,kexts[i].ki.load_addr);
            struct mach_header_64 *mh=(void *)(src.data+f);
            p->text_header_size=32+mh->sizeofcmds;
            header_bytes+=(p->text_header_size+sizeof(struct segment_command_64)+sizeof(struct section_64)+63)&~63ULL;
            for(int j=0;j<kexts[i].ki.nseg;j++) {
                struct seg_info *seg=&kexts[i].ki.segs[j];
                if(!strcmp(seg->name,"__TEXT")) {
                    if(p->text_header_size>seg->filesize) { fprintf(stderr,"tvos.c:%d\n",__LINE__); exit(1); }
                    p->text_payload_size=seg->filesize-p->text_header_size;
                }
                if(!strcmp(seg->name,"__DATA_CONST"))
                    p->dconst_payload_offset=(seg->vmsize+7)&~7ULL;
            }
        }
        for(int i=0;i<n_pt;i++)if(chain_end>=pt_gaps[i].vmaddr &&
            chain_end-pt_gaps[i].vmaddr<=pt_gaps[i].size &&
            header_bytes<=pt_gaps[i].size-(chain_end-pt_gaps[i].vmaddr))header_gap=&pt_gaps[i];
        if(placements[0].nro)header_gap=NULL;
        if(!header_gap) {
            uint64_t largest_rx=0;header_bytes=0;
            for(int j=0;j<n_te;j++)if(te_gaps[j].size>largest_rx)largest_rx=te_gaps[j].size;
            for(int j=0;j<nkcode;j++)if(kernel_code[j].size>largest_rx)largest_rx=kernel_code[j].size;
            for(int i=0;i<kext_count;i++) {
                struct placement *p=&placements[i];struct kext_info *ki=&kexts[i].ki;
                int64_t f=vm_to_fileoff(&src,ki->load_addr);
                size_t size=slim_header(src.data+f,false);bool split=false;
                unsigned te_nsects=0;uint64_t te_size=0;
                for(int j=0;j<ki->nseg;j++)if(!strcmp(ki->segs[j].name,"__TEXT_EXEC")) {
                    if(ki->segs[j].filesize>largest_rx)split=true;
                    te_nsects=ki->segs[j].nsects;
                    te_size=ki->segs[j].filesize;
                }
                if(split) {
                    /* Estimate how many RX gaps the N-way allocator will burn:
                     * greedy largest-first across TE + main-kernel RX gaps,
                     * stopping once cumulative gap-size covers the segment.
                     * Mirrors the allocator's current overhead model (4-byte
                     * fall-through B per non-final chunk; shared veneer pool
                     * carved separately). */
                    uint64_t sizes[MAX_GAPS*2];int n=0;
                    for(int j=0;j<n_te;j++)if(te_gaps[j].size>=0x100)sizes[n++]=te_gaps[j].size;
                    for(int j=0;j<nkcode;j++)if(kernel_code[j].size>=0x100)sizes[n++]=kernel_code[j].size;
                    for(int a=0;a<n;a++)for(int b=a+1;b<n;b++)
                        if(sizes[b]>sizes[a]){uint64_t t=sizes[a];sizes[a]=sizes[b];sizes[b]=t;}
                    /* Reserve VENEER_POOL_BYTES from one gap first, matching
                     * the allocator. */
                    const uint64_t VENEER_POOL_BYTES=0x4000;
                    for(int a=0;a<n;a++)if(sizes[a]>=VENEER_POOL_BYTES){sizes[a]-=VENEER_POOL_BYTES;break;}
                    for(int a=0;a<n;a++)for(int b=a+1;b<n;b++)
                        if(sizes[b]>sizes[a]){uint64_t t=sizes[a];sizes[a]=sizes[b];sizes[b]=t;}
                    unsigned chunks=0;uint64_t need=te_size;
                    for(int j=0;j<n && need;j++) {
                        uint64_t take=sizes[j]>4?sizes[j]-4:sizes[j];
                        if(take>need)take=need;
                        if(!take)continue;
                        need-=take;chunks++;
                    }
                    chunks+=1; /* allocator may step back one word per chunk */
                    if(chunks<2)chunks=2;
                    if(chunks>MAX_RX_CHUNKS)chunks=MAX_RX_CHUNKS;
                    /* Extra __TEXT_EXECk chunks (part>0 in build_fragmented_header)
                     * are emitted section-less: only one segment command per
                     * extra chunk, 72 bytes. The first chunk reuses the original
                     * __TEXT_EXEC command and keeps its sections, so it adds no
                     * extra overhead to the slim baseline. */
                    size+=(chunks-1)*sizeof(struct segment_command_64);
                    (void)te_nsects;
                }
                size_t extra_ro=p->nro?extra_ro_sections(&src,ki,p):0;
                size_t ro_cmds=p->nro?(p->ngroups-1)*sizeof(struct segment_command_64):0;
                if(p->nro)size+=ro_cmds+extra_ro;
                p->slim_header=true;p->text_header_span=(size+63)&~63ULL;header_bytes+=p->text_header_span;
            }
            for(int i=0;i<n_pt;i++)if(chain_end>=pt_gaps[i].vmaddr &&
                chain_end-pt_gaps[i].vmaddr<=pt_gaps[i].size &&
                header_bytes<=pt_gaps[i].size-(chain_end-pt_gaps[i].vmaddr))header_gap=&pt_gaps[i];
            if(!header_gap){
                fprintf(stderr,"No free tail for loader-preserving slim headers: need %llu bytes at chain_end=%llx\n",
                    (unsigned long long)header_bytes,(unsigned long long)chain_end);
                return 1;
            }
            printf("Using slim header metadata; retaining all segment bytes and loader sections\n");
        }
        printf("Using compact donor headers; moving strings into read-only data allocations\n");
    }
    if((audio || camera || biometric || t7001) && header_bytes>header_bytes_bound) {
        fprintf(stderr,"Header metadata exceeds reserved budget\n");return 1;
    }
    uint64_t skip=chain_end-header_gap->vmaddr;
    header_gap->vmaddr+=skip;header_gap->fileoff+=skip;header_gap->size-=skip;
    for(int i=0;i<kext_count;i++) {
        uint64_t size=0;
        for(int j=0;j<kexts[i].ki.nseg;j++)if(!strcmp(kexts[i].ki.segs[j].name,"__TEXT"))size=kexts[i].ki.segs[j].filesize;
        if(placements[i].text_header_size)size=placements[i].text_header_size+sizeof(struct segment_command_64)+sizeof(struct section_64);
        if(placements[i].text_header_span)size=placements[i].text_header_span;
        size=(size+63)&~63ULL;
        placements[i].text_vm=header_gap->vmaddr;placements[i].text_fo=header_gap->fileoff;
        header_gap->vmaddr+=size;header_gap->fileoff+=size;header_gap->size-=size;
    }
    uint64_t new_header_end=chain_end+header_bytes;
    /* Preserve the enclosing mapping; only bound the header walker to headers.
     * The remaining mapped zero tail can hold the constant payloads. */
    struct kernel output_view=dst;output_view.data=out;
    struct section_64 *section=header_section(&output_view);
    section->size=new_header_end-section->addr;
    for(int i=0;i<n_pt;i++)if(pt_gaps[i].vmaddr<new_header_end)pt_gaps[i].size=0;
    uint32_t *all_new_kaslr = malloc(((uint64_t)kext_count * src_kt.count + 1) * sizeof(uint32_t));
    int total_new_kaslr = 0;

    for (int i = 0; i < kext_count; i++) {
        struct kext_info *ki = &kexts[i].ki;
        struct placement *pl = &placements[i];

        /* Find __TEXT header size */
        uint64_t text_size = 0, texec_size = 0, data_size = 0, dconst_size = 0;
        for (int s = 0; s < ki->nseg; s++) {
            if (strcmp(ki->segs[s].name, "__TEXT") == 0) text_size = ki->segs[s].filesize;
            else if (strcmp(ki->segs[s].name, "__TEXT_EXEC") == 0) texec_size = ki->segs[s].filesize;
            else if (strcmp(ki->segs[s].name, "__DATA") == 0) data_size = ki->segs[s].vmsize;
            else if (strcmp(ki->segs[s].name, "__DATA_CONST") == 0) dconst_size = ki->segs[s].filesize;
        }

        printf("\n--- Placing %s ---\n", kexts[i].short_name);
        printf("  Need: TEXT=%llx TEXT_EXEC=%llx DATA=%llx DATA_CONST=%llx\n",
               (unsigned long long)text_size, (unsigned long long)texec_size,
               (unsigned long long)data_size, (unsigned long long)dconst_size);

        struct gap *g;
        printf("  __TEXT -> sequential header slot %llx\n",(unsigned long long)pl->text_vm);

        /* __TEXT_EXEC */
        g = find_best_gap(te_gaps, n_te, texec_size, used_te, nused_te);
        if(!g) {
            g=find_best_gap(kernel_code,nkcode,texec_size,used_kcode,nused_kcode);
            if(g) {used_kcode[nused_kcode++]=g->vmaddr;printf("  Using unsectioned kernel RX padding\n");}
        }
        if(!g && pl->text_header_size) {
            /* A split RX image retains every source byte. Each non-final chunk
             * ends with a B fall-through and reserves a per-chunk branch-veneer
             * pool; translate() resolves every source PC-relative reference
             * through chunks[]. Try 2-way first for the smallest header growth,
             * then fall back to N-way greedy largest-first. */
            int64_t sf=0;
            for(int j=0;j<ki->nseg;j++)if(!strcmp(ki->segs[j].name,"__TEXT_EXEC"))sf=vm_to_fileoff(&src,ki->segs[j].vmaddr);
            struct gap *head=NULL;
            for(int j=0;j<n_te;j++)if(te_gaps[j].size>0x1000 &&
                (!head || te_gaps[j].size>head->size))head=&te_gaps[j];
            for(int j=0;j<nkcode;j++)if(kernel_code[j].size>0x1000 &&
                (!head || kernel_code[j].size>head->size))head=&kernel_code[j];
            if(head) {
                uint64_t split=(head->size-0x404)&~0xfffULL;
                if(split && (read32(src.data+sf+split-4)&0x9f000000)==0x90000000)split-=4;
                if(split && split<texec_size) {
                    uint64_t saved_size=head->size;head->size=0;
                    struct gap *tail=find_best_gap(te_gaps,n_te,texec_size-split+0x400,used_te,nused_te);
                    head->size=saved_size;
                    if(tail) {
                        static struct gap head_copy;head_copy=*head;g=&head_copy;
                        pl->nchunks=2;
                        pl->chunks[0]=(struct exec_chunk){
                            .donor_off=0,.size=split,
                            .out_vm=head->vmaddr,.out_fo=head->fileoff,
                            .veneer_vm=head->vmaddr+split+4,.veneer_fo=head->fileoff+split+4,
                            .veneer_end=head->vmaddr+head->size,
                        };
                        pl->chunks[1]=(struct exec_chunk){
                            .donor_off=split,.size=texec_size-split,
                            .out_vm=tail->vmaddr,.out_fo=tail->fileoff,
                            .veneer_vm=tail->vmaddr+texec_size-split,
                            .veneer_fo=tail->fileoff+texec_size-split,
                            .veneer_end=tail->vmaddr+texec_size-split+0x400,
                        };
                        head->size=0;
                        used_te[nused_te++]=tail->vmaddr;
                        printf("  Split RX image at +%llx; tail %llx\n",(unsigned long long)split,(unsigned long long)tail->vmaddr);
                    }
                }
            }
            if(!g) {
                /* N-way greedy: pick largest-remaining gaps until donor covered.
                 * Per chunk: donor slice up to (gap_size - 4), aligned down to a
                 * 4-byte instruction boundary. The final chunk takes whatever
                 * remains and reserves no fall-through B. Non-final chunks pay
                 * only the 4-byte fall-through B; branch veneers (for 19/14-bit
                 * CBZ/B.cond/TBZ overflow) are served from a single shared pool
                 * reserved below, so the tiny per-page gaps stay usable. */
                struct gap pool[MAX_GAPS*2]; int npool=0;
                for(int j=0;j<n_te;j++)if(te_gaps[j].size>=0x100)pool[npool++]=te_gaps[j];
                for(int j=0;j<nkcode;j++)if(kernel_code[j].size>=0x100)pool[npool++]=kernel_code[j];
                /* Exclude already-used gaps. */
                for(int j=0;j<npool;) {
                    bool used=false;
                    for(int u=0;u<nused_te;u++)if(pool[j].vmaddr==used_te[u])used=true;
                    for(int u=0;u<nused_kcode;u++)if(pool[j].vmaddr==used_kcode[u])used=true;
                    if(used){pool[j]=pool[--npool];continue;}
                    j++;
                }
                /* Greedy sort largest-first. */
                for(int a=0;a<npool;a++)for(int b=a+1;b<npool;b++)
                    if(pool[b].size>pool[a].size){struct gap t=pool[a];pool[a]=pool[b];pool[b]=t;}
                /* Reserve a global veneer pool before placing chunks. Pick the
                 * smallest usable gap that fits VENEER_POOL_BYTES; this leaves
                 * larger gaps available for actual code. 0x4000 = 4096 veneers,
                 * comfortably above any real cross-chunk-overflow count. */
                const uint64_t VENEER_POOL_BYTES=0x4000;
                int veneer_gi=-1;
                for(int j=0;j<npool;j++) {
                    if(pool[j].size<VENEER_POOL_BYTES+0x100) continue;
                    if(veneer_gi<0 || pool[j].size<pool[veneer_gi].size) veneer_gi=j;
                }
                /* If no gap is big enough to carve VENEER_POOL_BYTES off while
                 * still leaving >=0x100 for code, fall back to taking the gap
                 * whole. Only grab exactly what we need. */
                if(veneer_gi<0) {
                    for(int j=0;j<npool;j++) {
                        if(pool[j].size<VENEER_POOL_BYTES) continue;
                        if(veneer_gi<0 || pool[j].size<pool[veneer_gi].size) veneer_gi=j;
                    }
                }
                if(veneer_gi<0) {fprintf(stderr,"No gap >= %llx for shared veneer pool\n",(unsigned long long)VENEER_POOL_BYTES);return 1;}
                pl->global_veneer_vm=pool[veneer_gi].vmaddr+pool[veneer_gi].size-VENEER_POOL_BYTES;
                pl->global_veneer_fo=pool[veneer_gi].fileoff+pool[veneer_gi].size-VENEER_POOL_BYTES;
                pl->global_veneer_end=pool[veneer_gi].vmaddr+pool[veneer_gi].size;
                pool[veneer_gi].size-=VENEER_POOL_BYTES;
                /* Resort after the shrink. */
                for(int a=0;a<npool;a++)for(int b=a+1;b<npool;b++)
                    if(pool[b].size>pool[a].size){struct gap t=pool[a];pool[a]=pool[b];pool[b]=t;}
                /* Record the carved slice as used so later kexts in the same run
                 * won't try to reuse it. The visible gap in pool[] still has the
                 * code-only size; mark the original gap vmaddr as a different
                 * entry if it dropped to zero. */
                const uint64_t fallthru=4;
                uint64_t remain=texec_size;unsigned nc=0;int picked[MAX_RX_CHUNKS];
                for(int j=0;j<npool && nc<MAX_RX_CHUNKS && remain;j++) {
                    uint64_t slice_cap = pool[j].size;
                    if(slice_cap<=fallthru){
                        if(remain>slice_cap)continue;
                        slice_cap=remain;
                    } else if(slice_cap<remain) {
                        slice_cap -= fallthru;
                    }
                    if(slice_cap>remain) slice_cap=remain;
                    slice_cap &= ~3ULL; /* instruction-aligned */
                    if(!slice_cap) continue;
                    /* Avoid cutting an ADRP in the middle of its pair. */
                    if(slice_cap<remain && (read32(src.data+sf+texec_size-remain+slice_cap-4)&0x9f000000)==0x90000000)
                        slice_cap-=4;
                    if(!slice_cap) continue;
                    picked[nc]=j;
                    pl->chunks[nc]=(struct exec_chunk){
                        .donor_off=texec_size-remain,.size=slice_cap,
                        .out_vm=pool[j].vmaddr,.out_fo=pool[j].fileoff,
                    };
                    remain-=slice_cap;
                    nc++;
                }
                if(remain) {
                    uint64_t sum=0;for(int j=0;j<npool;j++)sum+=pool[j].size;
                    fprintf(stderr,"N-way split for %s cannot fit (need %llx; total free %llx across %d gaps)\n",
                            kexts[i].short_name,(unsigned long long)texec_size,
                            (unsigned long long)sum,npool);
                    return 1;
                }
                pl->nchunks=nc;
                /* Per-chunk veneer pools are deliberately left zeroed; all
                 * veneers come from pl->global_veneer_* above. */
                for(unsigned k=0;k<nc;k++) {
                    int pi=picked[k];
                    if(nused_te>=(int)(sizeof(used_te)/sizeof(used_te[0]))) {
                        fprintf(stderr,"used_te overflow\n");return 1;
                    }
                    used_te[nused_te++]=pool[pi].vmaddr;
                }
                /* Record the veneer-pool-donor gap as used too (its vmaddr
                 * still appears in te_gaps/kernel_code at the original size). */
                if(nused_te>=(int)(sizeof(used_te)/sizeof(used_te[0]))) {
                    fprintf(stderr,"used_te overflow (veneer pool)\n");return 1;
                }
                /* pool[veneer_gi] was resorted, so recover its vmaddr via the
                 * recorded global_veneer_end: the owning gap's hi vm matches
                 * pl->global_veneer_end, so look it up in te_gaps/kernel_code. */
                for(int j=0;j<n_te;j++)
                    if(te_gaps[j].vmaddr+te_gaps[j].size==pl->global_veneer_end) {
                        used_te[nused_te++]=te_gaps[j].vmaddr;break;
                    }
                static struct gap head_copy_n; head_copy_n = (struct gap){pl->chunks[0].out_vm, pl->chunks[0].out_fo, pool[picked[0]].size};
                g=&head_copy_n;
                printf("  Split RX image into %u chunks (shared veneer pool %llu bytes at vm %llx):\n",
                    nc,(unsigned long long)VENEER_POOL_BYTES,(unsigned long long)pl->global_veneer_vm);
                for(unsigned k=0;k<nc;k++)
                    printf("    chunk %u: donor +%llx size %llx -> vm %llx\n",
                        k,(unsigned long long)pl->chunks[k].donor_off,
                        (unsigned long long)pl->chunks[k].size,
                        (unsigned long long)pl->chunks[k].out_vm);
            }
        }
        if (!g) {
            uint64_t largest_te=0,largest_kc=0;
            for(int j=0;j<n_te;j++)if(te_gaps[j].size>largest_te)largest_te=te_gaps[j].size;
            for(int j=0;j<nkcode;j++)if(kernel_code[j].size>largest_kc)largest_kc=kernel_code[j].size;
            fprintf(stderr,"No gap for %s __TEXT_EXEC (need %llx; largest PLK_TEXT_EXEC %llx, kernel RX %llx, text_header_size=%llx)\n",
                    kexts[i].short_name,(unsigned long long)texec_size,
                    (unsigned long long)largest_te,(unsigned long long)largest_kc,
                    (unsigned long long)pl->text_header_size);
            return 1;
        }
        if(!pl->nchunks) {
            pl->nchunks=1;
            pl->chunks[0]=(struct exec_chunk){
                .donor_off=0,.size=texec_size,
                .out_vm=g->vmaddr,.out_fo=g->fileoff,
            };
            if(audio || camera || biometric) {
                uint64_t take=(texec_size+63)&~63ULL;
                if(take>g->size)take=g->size;
                g->vmaddr+=take;g->fileoff+=take;g->size-=take;
            } else used_te[nused_te++] = g->vmaddr;
        }
        pl->texec_vm = pl->chunks[0].out_vm;
        pl->texec_fo = pl->chunks[0].out_fo;
        printf("  __TEXT_EXEC -> %llx (%llx bytes)\n",
               (unsigned long long)pl->texec_vm, (unsigned long long)texec_size);

        /* __DATA */
        g = find_best_gap(pd_gaps, n_pd, data_size, used_pd, nused_pd);
        if (!g) { fprintf(stderr, "No gap for %s __DATA\n", kexts[i].short_name); return 1; }
        pl->data_vm = g->vmaddr;
        pl->data_fo = g->fileoff;
        if(audio || camera || biometric) {
            uint64_t take=(data_size+63)&~63ULL;
            if(take>g->size)take=g->size;
            g->vmaddr+=take;g->fileoff+=take;g->size-=take;
        } else used_pd[nused_pd++] = g->vmaddr;
        printf("  __DATA -> gap at %llx\n", (unsigned long long)pl->data_vm);

        /* Read-only pages were planned together, before reserving headers. */
        if(pl->nro) {
            pl->dconst_vm=pl->groups[0].vm;pl->dconst_fo=pl->groups[0].fo;
            printf("  Read-only payload -> %u pages in %u mappings\n",pl->nro,pl->ngroups);
        } else {
            if(pl->text_header_size)dconst_size=pl->dconst_payload_offset+pl->text_payload_size;
            g=find_best_gap(kernel_const,nkconst,dconst_size,used_kconst,nused_kconst);
            if(!g)g=find_best_gap(pdc_gaps,n_pdc,dconst_size,used_kconst,nused_kconst);
            if(!g){fprintf(stderr,"No read-only allocation\n");return 1;}
            pl->dconst_vm=g->vmaddr;pl->dconst_fo=g->fileoff;
            used_kconst[nused_kconst++]=g->vmaddr;used_pt[nused_pt++]=g->vmaddr;
        }

    }

    /* Finalize the whole batch before relocation: references can point into
     * either an earlier or a later sibling, including its fragmented RO data. */
    sibling_count = 0;
    for (int i = 0; i < kext_count; i++)
        sibling_kexts[sibling_count++] = (struct sibling){ &kexts[i].ki, &placements[i] };

    /* Discover Oscar's base-table bindings before any emitted pointer can
     * depend on a provisional instruction-window match. */
    if ((oscar || audio || camera || biometric) && !plan) {
        for (int i=0;i<kext_count;i++) {
            struct kext_info *ki=&kexts[i].ki;
            for (uint32_t r=0;r<src_kt.count;r++) {
                uint64_t slot=src_kt.prelink_text_base+src_kt.offsets[r];
                for (int j=0;j<ki->nseg;j++) {
                    struct seg_info *s=&ki->segs[j];
                    if (strcmp(s->name,"__DATA") && strcmp(s->name,"__DATA_CONST")) continue;
                    if (slot<s->vmaddr || slot-s->vmaddr>s->filesize ||
                        s->filesize-(slot-s->vmaddr)<8) continue;
                    int64_t fo=vm_to_fileoff(&src,slot);
                    uint64_t value=u64(src.data+fo),target;
                    if (!bound_slot(slot,value,&target))
                        (void)translate(&src,&dst,ki,&placements[i],value);
                }
            }
        }
    }

    for (int i = 0; i < kext_count; i++) {
        struct kext_info *ki = &kexts[i].ki;
        struct placement *pl = &placements[i];
        uint64_t text_size = 0;
        for (int s = 0; s < ki->nseg; s++)
            if (!strcmp(ki->segs[s].name,"__TEXT")) text_size = ki->segs[s].filesize;
        if(plan){copy_readonly(out,&src,pl);build_fragmented_header(out,&src,ki,pl);continue;}
        printf("\n--- Relocating %s ---\n", kexts[i].short_name);

        /* Copy segment data from source */
        for (int s = 0; s < ki->nseg; s++) {
            struct seg_info *seg = &ki->segs[s];
            uint64_t dst_fo = 0;

            if (strcmp(seg->name, "__TEXT") == 0) {
                /* Copy the kext Mach-O header from source */
                int64_t src_fo = vm_to_fileoff(&src, seg->vmaddr);
                if (src_fo >= 0 && seg->filesize > 0)
                    {
                        uint64_t size=pl->text_header_size?pl->text_header_size:seg->filesize;
                        if(!pl->slim_header)memcpy(out+pl->text_fo,src.data+src_fo,size);
                        if(pl->text_header_size && !pl->nro) {
                            pl->text_payload_vm=pl->dconst_vm+pl->dconst_payload_offset;
                            pl->text_payload_fo=pl->dconst_fo+pl->dconst_payload_offset;
                            memcpy(out+pl->text_payload_fo,src.data+src_fo+size,pl->text_payload_size);
                        }
                    }
            } else if (strcmp(seg->name, "__TEXT_EXEC") == 0) {
                dst_fo = pl->texec_fo;
                if(pl->nchunks>1) {
                    int64_t sf=vm_to_fileoff(&src,seg->vmaddr);
                    for(unsigned k=0;k<pl->nchunks;k++) {
                        struct exec_chunk *c=&pl->chunks[k];
                        memcpy(out+c->out_fo, src.data+sf+c->donor_off, c->size);
                        if(k+1<pl->nchunks) {
                            struct exec_chunk *n=&pl->chunks[k+1];
                            uint64_t vfo = c->out_fo + c->size;
                            uint64_t vvm = c->out_vm + c->size;
                            write32(out+vfo, encode_delta(0x14000000,(int64_t)n->out_vm-(int64_t)vvm,26,2,0));
                        }
                    }
                } else copy_and_fixup_segment(out, &src, seg, dst_fo, pl->texec_vm);
            } else if (strcmp(seg->name, "__DATA") == 0) {
                dst_fo = pl->data_fo;
                /* DATA filesize might be less than vmsize (bss/common) */
                int64_t src_fo = vm_to_fileoff(&src, seg->vmaddr);
                if (src_fo >= 0 && seg->filesize > 0)
                    memcpy(out + dst_fo, src.data + src_fo, seg->filesize);
            } else if (strcmp(seg->name, "__DATA_CONST") == 0) {
                dst_fo = pl->dconst_fo;
                if(!pl->nro)copy_and_fixup_segment(out, &src, seg, dst_fo, pl->dconst_vm);
            }
        }

        if(pl->nro)copy_readonly(out,&src,pl);
        fixup_instructions(out, &src, &dst, ki, pl);
        if(camera && camera_peer_mode)rebind_surface_fields(out,pl);

        /* Rewrite inner Mach-O header */
        if(pl->nro) {
            build_fragmented_header(out,&src,ki,pl);
        } else if(pl->slim_header) {
            /* Never copy the larger source header into the smaller live
             * slot, even temporarily: construct it out of line first. */
            size_t capacity=pl->text_header_size+sizeof(struct segment_command_64)+MAX_SECTS*sizeof(struct section_64);
            uint8_t *header=calloc(1,capacity);if(!header) { fprintf(stderr,"tvos.c:%d\n",__LINE__); exit(1); }
            int64_t f=vm_to_fileoff(&src,ki->load_addr);
            memcpy(header,src.data+f,pl->text_header_size);
            rewrite_kext_header(header,0,ki,pl,true);
            compact_text_header(header,pl,0);
            size_t bytes=slim_header(header,true);
            if(bytes>pl->text_header_span){fprintf(stderr,"Slim donor header exceeds reserved slot\n");exit(1);}
            memcpy(out+pl->text_fo,header,bytes);free(header);
        } else {
            rewrite_kext_header(out,pl->text_fo,ki,pl,true);
            compact_text_header(out,pl,pl->text_fo);
        }

        /* Fix up pointers */
        uint32_t *new_offsets;
        int new_count;
        int fixed = fixup_pointers(out, &src, &dst, ki, pl,
                                   &src_kt, &dst_kt, arm_delta,
                                   &new_offsets, &new_count);
        printf("  Fixed %d KASLR-tracked pointers\n", fixed);

        /* Accumulate new KASLR offsets */
        for (int j = 0; j < new_count; j++)
            all_new_kaslr[total_new_kaslr++] = new_offsets[j];
        free(new_offsets);

        if (oscar || biometric)
            for (size_t h = 0; h < sizeof(hidshift_specs)/sizeof(hidshift_specs[0]); h++)
                if (!strcmp(kexts[i].short_name,hidshift_specs[h].kext))
                    total_new_kaslr += shift_hid_vtables(&hidshift_specs[h], out, &src, &dst, ki, pl,
                                                         dst_kt.prelink_text_base,
                                                         all_new_kaslr + total_new_kaslr);

        if (t7001 && !strcmp(ki->bundle_id,AGX_DONOR_ID))
            total_new_kaslr += agx_shift(out, &src, &dst, ki, pl, dst_kt.prelink_text_base,
                                         all_new_kaslr + total_new_kaslr);

        /* Fix kmod_info */
        int64_t kmod_fo = -1;
        /* kmod_info is in __DATA, compute its file offset in the output */
        for (int s = 0; s < ki->nseg; s++) {
            if (strcmp(ki->segs[s].name, "__DATA") == 0) {
                if(ki->kmod_info_addr<ki->segs[s].vmaddr ||
                   ki->kmod_info_addr-ki->segs[s].vmaddr>ki->segs[s].filesize ||
                   ki->segs[s].filesize-(ki->kmod_info_addr-ki->segs[s].vmaddr)<196) {
                    fprintf(stderr,"Invalid donor kmod_info\n");return 1;
                }
                uint64_t kmod_inner_off = ki->kmod_info_addr - ki->segs[s].vmaddr;
                kmod_fo = (int64_t)(pl->data_fo + kmod_inner_off);
                break;
            }
        }
        if (kmod_fo >= 0) {
            fixup_kmod_info(out, kmod_fo, pl,
                            ki->segs[0].vmaddr, 0, text_size);

            uint64_t start_ptr, stop_ptr;
            memcpy(&start_ptr, out + kmod_fo + KMOD_START_OFF, 8);
            memcpy(&stop_ptr, out + kmod_fo + KMOD_STOP_OFF, 8);
            printf("  kmod_info at fo=%llx, addr=%llx start=%llx stop=%llx\n",
                   (unsigned long long)kmod_fo,
                   (unsigned long long)pl->text_vm,
                   (unsigned long long)start_ptr,
                   (unsigned long long)stop_ptr);
        }
    }

    if(audio && !plan) {
        audio_shift_check(&src,&dst);
        if(audio_shift.by) {
            struct as_kext x[16];
            for(int i=0;i<kext_count;i++)as_open(&x[i],&src,&kexts[i].ki,&placements[i]);
            /* 17.0-17.2 have the same mismatch without a known symptom; their
             * output is left as it was tested. */
            for(int i=0;i<kext_count;i++)
                if(!strcmp(kexts[i].short_name,ACCESSORY_KEXT))shift_accessory_calls(out,&src,&dst,&x[i]);
            total_new_kaslr+=shift_audio_vtables(out,&src,&dst,x,(unsigned)kext_count,te_gaps,n_te,used_te,nused_te,
                                                 dst_kt.prelink_text_base,all_new_kaslr+total_new_kaslr);
            for(int i=0;i<kext_count;i++)free(x[i].w);
        }
    }

    if(plan){if(walk_headers(&output_view)!=new_header_end)return 1;printf("Allocation and fragmented headers verified without emitting a kernel\n");return 0;}

    /* ---- Update KASLR offset table ---- */
    printf("\nUpdating KASLR table: adding %d new offsets to %u existing\n",
           total_new_kaslr, dst_kt.count);

    /* Build new offset array: existing + new, sorted */
    uint32_t new_total = dst_kt.count + total_new_kaslr;
    uint32_t *merged = malloc(new_total * 4);
    memcpy(merged, dst_kt.offsets, dst_kt.count * 4);
    memcpy(merged + dst_kt.count, all_new_kaslr, total_new_kaslr * 4);

    /* Preserve the original unsorted table; append only distinct locations. */
    new_total = dst_kt.count;
    for (int i = 0; i < total_new_kaslr; i++) {
        bool exists = false;
        for (uint32_t j = 0; j < new_total; j++)
            if (merged[j] == all_new_kaslr[i]) { exists = true; break; }
        if (!exists) merged[new_total++] = all_new_kaslr[i];
    }

    /* Encode new table */
    size_t new_table_size = 4 + new_total * 4;
    uint8_t *new_table = malloc(new_table_size);
    memcpy(new_table, &new_total, 4);
    memcpy(new_table + 4, merged, new_total * 4);

    size_t new_b64_len;
    char *new_b64 = b64_encode(new_table, new_table_size, &new_b64_len);

    /* Find and replace the base64 data in the output plist */
    uint64_t dst_pi_off, dst_pi_max;
    find_prelink_info(&dst, &dst_pi_off, &dst_pi_max);

    char *kaslr_key = strstr((char *)(out + dst_pi_off), "_PrelinkLinkKASLROffsets");
    if (!kaslr_key) { fprintf(stderr, "Cannot find KASLR key in dst plist\n"); return 1; }
    char *data_tag = strstr(kaslr_key, "<data");
    char *data_content = strchr(data_tag, '>') + 1;
    char *data_end = strstr(data_content, "</data>");

    size_t old_b64_len = data_end - data_content;
    size_t metadata_tail_growth = 0;

    /* For safety, ensure it fits. KASLR addition is small (few hundred bytes of b64) */
    if (new_b64_len <= old_b64_len) {
        memcpy(data_content, new_b64, new_b64_len);
        /* Pad remainder with spaces (valid in XML) */
        memset(data_content + new_b64_len, ' ', old_b64_len - new_b64_len);
    } else {
        /* Need to expand - shift everything after </data> forward */
        size_t expand = new_b64_len - old_b64_len;
        size_t pi_end_off = dst_pi_off + dst_pi_max;
        size_t data_end_abs = (data_end - (char *)out);
        size_t tail_len = pi_end_off - data_end_abs;

        /* Check we have space (null padding at end of __PRELINK_INFO) */
        size_t null_at_end = 0;
        for (size_t i = pi_end_off - 1; i > dst_pi_off; i--) {
            if (out[i] != 0) break;
            null_at_end++;
        }
        if (expand >= null_at_end) {
            /* Some receivers need compaction before even the relocation
             * table fits. Preserve Pongo-visible bundle identifiers here too. */
            char *compact=intern_plist_strings((char *)out+dst_pi_off);
            size_t bytes=strlen(compact);
            if(bytes>=dst_pi_max){free(compact);fprintf(stderr,"Invalid compact prelink plist\n");return 1;}
            memcpy(out+dst_pi_off,compact,bytes);memset(out+dst_pi_off+bytes,0,dst_pi_max-bytes);free(compact);
            kaslr_key=strstr((char *)out+dst_pi_off,"_PrelinkLinkKASLROffsets");
            data_tag=strstr(kaslr_key,"<data");data_content=strchr(data_tag,'>')+1;
            data_end=strstr(data_content,"</data>");
            data_end_abs=(size_t)(data_end-(char *)out);tail_len=pi_end_off-data_end_abs;
            null_at_end=dst_pi_max-bytes;
            printf("Compacted prelink strings before relocation-table expansion\n");
        }
        if (expand >= null_at_end) {
            /* Compaction was not enough. Extend the final segment, which moves
             * no existing bytes or VAs, then re-derive the moved pointers. */
            size_t growth=kc_reserve_prelink_tail(&output_view,expand+KEXTPORT_PRELINK_TAIL_MIN);
            size_t content_at=(size_t)(data_content-(char *)out),end_at=(size_t)(data_end-(char *)out);
            out=output_view.data;dst.len=output_view.len;dst_pi_max+=growth;metadata_tail_growth+=growth;
            data_content=(char *)out+content_at;data_end=(char *)out+end_at;
            tail_len+=growth;null_at_end+=growth;
        }
        if (expand >= null_at_end) {
            fprintf(stderr, "Not enough space in __PRELINK_INFO for expanded KASLR table\n");
            return 1;
        }

        memmove(data_end + expand, data_end, tail_len - expand);
        memcpy(data_content, new_b64, new_b64_len);
    }

    free(new_b64);
    free(new_table);
    free(merged);

    /* ---- Inject kext entries into PRELINK_INFO plist ---- */
    printf("\nInjecting PRELINK_INFO entries...\n");

    /* Locate the top-level kext array, allowing nested personality arrays. */
    char *pi_ptr = (char *)(out + dst_pi_off);
    size_t pi_len = 0;
    /* Find actual content length (before null padding) */
    for (size_t i = dst_pi_max - 1; i > 0; i--) {
        if (pi_ptr[i] != 0) { pi_len = i + 1; break; }
    }

    const char *array_key = strstr(pi_ptr,"<key>_PrelinkInfoDictionary</key>");
    const char *array_start = array_key ? strstr(array_key,"<array") : NULL;
    char *last_array_end = array_start ? (char *)xml_end(array_start)-8 : NULL;

    if (!last_array_end) {
        fprintf(stderr, "Cannot find </array> in dst plist\n");
        return 1;
    }

    size_t total_insert = 0;
    char *insert_text = calloc(1,1);
    for (int i = 0; i < kext_count; i++) {
        struct kext_info *ki = &kexts[i].ki;
        struct placement *pl = &placements[i];
        char *orig = extract_kext_dict(src_plist,kexts[i].bundle_id);
        if (!orig) { fprintf(stderr,"Cannot extract donor metadata\n"); return 1; }
        char *entry = expand_xml(orig,src_plist,0); free(orig);
        if (private_base) entry = private_base_metadata(entry,kexts[i].bundle_id);
        entry = set_xml_address(entry,"_PrelinkExecutableLoadAddr",pl->text_vm);
        entry = set_xml_address(entry,"_PrelinkExecutableSourceAddr",pl->text_vm);
        if(pl->text_header_size) {
            uint64_t span=(pl->text_header_size+sizeof(struct segment_command_64)+sizeof(struct section_64)+63)&~63ULL;
            entry=set_xml_address(entry,"_PrelinkExecutableSize",pl->text_header_span?pl->text_header_span:span);
        }
        uint64_t kmod = 0;
        for (int j=0;j<ki->nseg;j++)
            if (!strcmp(ki->segs[j].name,"__DATA"))
                kmod=pl->data_vm+ki->kmod_info_addr-ki->segs[j].vmaddr;
        entry = set_xml_address(entry,"_PrelinkKmodInfo",kmod);
        size_t n = strlen(entry);
        insert_text = realloc(insert_text,total_insert+n+1);
        memcpy(insert_text+total_insert,entry,n+1);
        total_insert+=n; free(entry);
    }

    /* Check space */
    size_t space_after = dst_pi_max - pi_len;
    if(total_insert>=space_after) {
        char *compact=intern_plist_strings(pi_ptr);size_t bytes=strlen(compact);
        if(bytes>=dst_pi_max){free(compact);fprintf(stderr,"Invalid compact prelink plist\n");return 1;}
        printf("Interned repeated prelink strings: %zu -> %zu bytes\n",pi_len,bytes);
        memcpy(pi_ptr,compact,bytes);memset(pi_ptr+bytes,0,dst_pi_max-bytes);free(compact);
        pi_len=bytes;space_after=dst_pi_max-pi_len;
        array_key=strstr(pi_ptr,"<key>_PrelinkInfoDictionary</key>");
        array_start=array_key?strstr(array_key,"<array"):NULL;
        last_array_end=array_start?(char *)xml_end(array_start)-8:NULL;
        if(!last_array_end){fprintf(stderr,"Lost prelink array during XML compaction\n");return 1;}
    }
    if(total_insert>=space_after) {
        /* Already-compacted metadata (every pass after the first compaction)
         * has nothing left to give. Darwin 22.2 receivers reach this in the
         * camera pass; extend the final segment instead of failing. */
        size_t growth=kc_reserve_prelink_tail(&output_view,total_insert+KEXTPORT_PRELINK_TAIL_MIN);
        size_t array_at=(size_t)(last_array_end-pi_ptr);
        out=output_view.data;dst.len=output_view.len;dst_pi_max+=growth;metadata_tail_growth+=growth;
        pi_ptr=(char *)out+dst_pi_off;last_array_end=pi_ptr+array_at;
        space_after+=growth;
    }
    if (total_insert >= space_after) {
        fprintf(stderr, "Not enough space in __PRELINK_INFO for kext entries (%zu needed, %zu available)\n",
                total_insert, space_after);
        return 1;
    }

    /* Insert before </array> */
    size_t tail_from_array = pi_len - (last_array_end - pi_ptr);
    memmove(last_array_end + total_insert, last_array_end, tail_from_array);
    memcpy(last_array_end, insert_text, total_insert);

    free(insert_text);
    free(all_new_kaslr);
    free(src_kt.offsets);
    free(dst_kt.offsets);

    printf("Injected %zu bytes of plist entries\n", total_insert);

    if(camera || biometric) {
        metadata_tail_growth+=kc_reserve_prelink_tail(&output_view,KEXTPORT_PRELINK_TAIL_MIN);
        out=output_view.data;dst.len=output_view.len;
    }
    if(biometric) { /* after grafting: talk to the 15.x SEP */
        aks_rewrap_v2(out,dst.len,&src);
        aks_older_messages(out,dst.len,&src);
        catacomb_su(out,dst.len);
        aks_class_cx(out,dst.len);
        aks_passcode_generation(out,dst.len,&src);
    }
    if(walk_headers(&output_view)!=new_header_end) {
        fprintf(stderr,"Output failed sequential header verification\n");return 1;
    }
    /* Allocation and grafting must not invalidate the refreshed retained
     * corecrypto image. Recheck its final bytes before publishing output. */
    if (usb || oscar || audio || camera || biometric || t7001) (void)kcx_fips_validate(&output_view);
    /* Write output */
    int outfd = open(argv[3], O_WRONLY|O_CREAT|O_EXCL, 0644);
    if (outfd < 0) { perror(argv[3]); return 1; }
    f = fdopen(outfd, "wb");
    if (!f) { perror(argv[3]); return 1; }
    if (fwrite(out, 1, dst.len, f) != dst.len) { perror("write output"); fclose(f); unlink(argv[3]); return 1; }
    if (fclose(f)) { perror("close output"); unlink(argv[3]); return 1; }

    if(map_path) {
        int mapfd=open(map_path,O_WRONLY|O_CREAT|O_EXCL,0644);
        if(mapfd<0){perror(map_path);unlink(argv[3]);return 1;}
        FILE *mf=fdopen(mapfd,"w");
        if(!mf){close(mapfd);unlink(map_path);unlink(argv[3]);return 1;}
        fprintf(mf,"{\"targets\":[");
        for(int i=0;i<kext_count;i++) {
            struct placement *p=&placements[i];struct kext_info *ki=&kexts[i].ki;
            fprintf(mf,"%s{\"bundle\":\"%s\",\"ranges\":[",i?",":"",ki->bundle_id);
            bool comma=false;
            for(int j=0;j<ki->nseg;j++) {
                struct seg_info *s=&ki->segs[j];uint64_t lo=s->vmaddr,hi=lo+s->vmsize,vm=0,fo=0;
                const char *kind=NULL;
                if(!strcmp(s->name,"__TEXT")){hi=lo+p->text_header_size;vm=p->text_vm;fo=p->text_fo;kind="header";}
                if(!strcmp(s->name,"__DATA")){vm=p->data_vm;fo=p->data_fo;kind="data";}
                if(!strcmp(s->name,"__TEXT_EXEC")){
                    if(p->nchunks>1) hi=lo+p->chunks[0].size;
                    vm=p->texec_vm;fo=p->texec_fo;kind="rx";
                }
                if(!kind)continue;
                fprintf(mf,"%s{\"kind\":\"%s\",\"lo\":\"0x%llx\",\"hi\":\"0x%llx\",\"vm\":\"0x%llx\",\"fo\":\"0x%llx\"}",comma?",":"",kind,(unsigned long long)lo,(unsigned long long)hi,(unsigned long long)vm,(unsigned long long)fo);comma=true;
                if(!strcmp(s->name,"__TEXT_EXEC") && p->nchunks>1) {
                    for(unsigned k=1;k<p->nchunks;k++) {
                        struct exec_chunk *c=&p->chunks[k];
                        fprintf(mf,",{\"kind\":\"rx\",\"lo\":\"0x%llx\",\"hi\":\"0x%llx\",\"vm\":\"0x%llx\",\"fo\":\"0x%llx\"}",
                            (unsigned long long)(s->vmaddr+c->donor_off),
                            (unsigned long long)(s->vmaddr+c->donor_off+c->size),
                            (unsigned long long)c->out_vm,
                            (unsigned long long)c->out_fo);
                    }
                }
            }
            for(unsigned j=0;j<p->nro;j++) {
                struct ro_page *r=&p->ro[j];
                fprintf(mf,",{\"kind\":\"ro\",\"lo\":\"0x%llx\",\"hi\":\"0x%llx\",\"vm\":\"0x%llx\",\"fo\":\"0x%llx\"}",(unsigned long long)r->lo,(unsigned long long)r->hi,(unsigned long long)(r->vm+r->lo-r->source),(unsigned long long)(r->fo+r->lo-r->source));
            }
            fprintf(mf,"]}");
        }
        fprintf(mf,"],\"bindings\":[");
        for(unsigned i=0;i<nbindings;i++)fprintf(mf,"%s[\"0x%llx\",\"0x%llx\"]",i?",":"",(unsigned long long)bindings[i].src,(unsigned long long)bindings[i].dst);
        fprintf(mf,"],\"slot_bindings\":[");
        for(unsigned i=0;i<nslot_bindings;i++)fprintf(mf,"%s[\"0x%llx\",\"0x%llx\",\"0x%llx\"]",i?",":"",(unsigned long long)slot_bindings[i].location,(unsigned long long)slot_bindings[i].expected,(unsigned long long)slot_bindings[i].target);
        fprintf(mf,"]");
        if(camera) {
            camera_reference_map(mf);
            fprintf(mf,",\"prelink_tail\":{\"growth\":%zu,\"minimum\":%u}",
                    metadata_tail_growth,KEXTPORT_PRELINK_TAIL_MIN);
        }
        fprintf(mf,"}\n");
        bool failed=ferror(mf)!=0;if(fclose(mf))failed=true;
        if(failed){fprintf(stderr,"Map write failed\n");unlink(map_path);unlink(argv[3]);return 1;}
    }

    printf("\nOutput written to %s (%zu bytes)\n", argv[3], dst.len);
    printf("\nPlacement summary:\n");
    for (int i = 0; i < kext_count; i++) {
        struct placement *pl = &placements[i];
        printf("  %s:\n", kexts[i].short_name);
        printf("    __TEXT       = %llx (fo %llx)\n", (unsigned long long)pl->text_vm, (unsigned long long)pl->text_fo);
        printf("    __TEXT_EXEC  = %llx (fo %llx)\n", (unsigned long long)pl->texec_vm, (unsigned long long)pl->texec_fo);
        printf("    __DATA       = %llx (fo %llx)\n", (unsigned long long)pl->data_vm, (unsigned long long)pl->data_fo);
        printf("    __DATA_CONST = %llx (fo %llx)\n", (unsigned long long)pl->dconst_vm, (unsigned long long)pl->dconst_fo);
    }

    free(out);
    free(dst.data);
    free(src.data);
    return 0;
}
