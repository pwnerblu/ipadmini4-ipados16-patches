/* Camera binding without a newer AppleH6CameraInterface to compare against.
 *
 * Darwin 23 donors only carry the H9 camera driver, so the "same H6 caller in
 * the reference kernel" route in kextport_camera.h has nothing to compare. Many
 * other kexts (JPEG, AVE, VXD393, display, SEP...) ship in both the donor and
 * the receiver and call the same IOSurface and corecrypto functions. A call
 * site in one of them that is found by a unique code window in both releases
 * names the function on each side. Every such site must agree.
 *
 * The camera also reads a few IOSurface fields inline instead of calling an
 * accessor. Those moved in Darwin 23, so they are rebound too: IOSurface has a
 * one-instruction accessor for each field, and the receiver's copy of that
 * accessor holds the new offset. */
struct peer_call_site { size_t word;uint64_t callee; };
struct peer_kext { char bundle[128];struct code_image code[2];struct peer_call_site *calls;size_t ncalls;uint32_t *loose[2]; };
static struct peer_kext *peers;static unsigned npeers;
static bool camera_peer_mode;
static struct kernel *peer_kernel[2];
#define PEER_MIN_SITES 2

/* Function called by the BL at code word i, through its import stub. */
static uint64_t peer_call(struct kernel *k,struct code_image *c,size_t i) {
    uint32_t w=c->raw[i];
    if((w&0xfc000000)!=0x94000000)return 0;
    return camera_stub_import(k,c->base+i*4+(uint64_t)(sx(w&0x3ffffff,26)*4));
}
/* Only the code segment matters here, so read it directly: the graft's own
 * parser rejects kexts whose other segments it could not relocate. The
 * com.apple.kpi.* symbol lists have a truncated header and are skipped. */
static bool peer_code(struct kernel *k,const char *bundle,struct code_image *out) {
    uint64_t off,max;char *plist=find_prelink_info(k,&off,&max);
    struct kext_info ki;memset(&ki,0,sizeof(ki));
    if(!plist || !find_kext_in_plist(plist,bundle,&ki.load_addr,&ki.size,&ki.source_addr,&ki.kmod_info_addr))return false;
    int64_t fo=vm_to_fileoff(k,ki.load_addr);
    if(fo<0 || k->len-(uint64_t)fo<32)return false;
    const struct mach_header_64 *mh=(const struct mach_header_64 *)(k->data+fo);
    if(mh->magic!=MH_MAGIC_64 || mh->sizeofcmds>k->len-(uint64_t)fo-32)return false;
    const uint8_t *p=k->data+fo+32,*end=p+mh->sizeofcmds;
    for(uint32_t i=0;i<mh->ncmds;i++) {
        const struct load_command *lc=(const struct load_command *)p;
        if(end-p<8 || lc->cmdsize<8 || lc->cmdsize>(size_t)(end-p))return false;
        const struct segment_command_64 *sc=(const struct segment_command_64 *)p;
        if(lc->cmd==LC_SEGMENT_64 && lc->cmdsize>=sizeof(*sc) && !strncmp(sc->segname,"__TEXT_EXEC",16)) {
            int64_t at=vm_to_fileoff(k,sc->vmaddr);
            if(sc->filesize<64 || at<0 || sc->filesize>k->len-(uint64_t)at)return false;
            struct seg_info *si=&ki.segs[0];ki.nseg=1;
            strcpy(si->name,"__TEXT_EXEC");si->vmaddr=sc->vmaddr;si->vmsize=sc->vmsize;
            si->fileoff=sc->fileoff;si->filesize=sc->filesize;
            private_code_image(k,&ki,out);return true;
        }
        p+=lc->cmdsize;
    }
    return false;
}
static void load_peers(struct kernel *src,struct kernel *dst) {
    uint64_t off,max;char *plist=find_prelink_info(dst,&off,&max);
    static const char key[]="<key>CFBundleIdentifier</key>";
    peer_kernel[0]=src;peer_kernel[1]=dst;
    for(char *q=plist;q && (q=strstr(q,key));q+=sizeof(key)-1) {
        const char *value=q+sizeof(key)-1,*end=strchr(value,'>');
        if(strncmp(value,"<string",7) || !end)continue;
        if(end[-1]!='/') {end=strstr(end,"</string>");if(!end)continue;end+=8;}
        char *raw=strndup(value,(size_t)(end+1-value)),*text=expand_xml(raw,plist,0);free(raw);
        char bundle[128]="";char *open=strchr(text,'>'),*close=open?strchr(open,'<'):NULL;
        if(close && (size_t)(close-open)<=sizeof(bundle))snprintf(bundle,sizeof(bundle),"%.*s",(int)(close-open-1),open+1);
        free(text);
        bool provider=false;
        for(size_t i=0;i<sizeof(camera_providers)/sizeof(camera_providers[0]);i++)
            if(!strcmp(camera_providers[i].bundle,bundle))provider=true;
        /* Personalities repeat the key; count each kext's callers once. */
        for(unsigned n=0;n<npeers;n++)if(!strcmp(peers[n].bundle,bundle))provider=true;
        struct code_image code[2];
        if(!bundle[0] || provider || !peer_code(src,bundle,&code[0]))continue;
        if(!peer_code(dst,bundle,&code[1])){free(code[0].raw);free(code[0].norm);continue;}
        peers=realloc(peers,(npeers+1)*sizeof(*peers));if(!peers){perror("realloc");exit(1);}
        struct peer_kext *p=&peers[npeers++];memset(p,0,sizeof(*p));
        snprintf(p->bundle,sizeof(p->bundle),"%s",bundle);
        p->code[0]=code[0];p->code[1]=code[1];
        for(size_t i=0;i<code[0].count;i++) {
            uint64_t callee=peer_call(src,&code[0],i);if(!callee)continue;
            if(!(p->ncalls&1023)) {
                p->calls=realloc(p->calls,(p->ncalls+1024)*sizeof(*p->calls));
                if(!p->calls){perror("realloc");exit(1);}
            }
            p->calls[p->ncalls++]=(struct peer_call_site){i,callee};
        }
    }
    printf("Camera reference has no H6 driver; using callers in %u kexts common to donor and receiver\n",npeers);
}
/* The caller's own objects can grow without its code changing otherwise
 * (AppleJPEGDriver in 17.4); which function it calls does not depend on its
 * field offsets, so loose_code() leaves them out. */
static uint64_t peer_sites(struct camera_provider *p,uint64_t value,bool loose,unsigned *sites) {
    static const size_t exact_sizes[]={32,24,16},loose_sizes[]={32,24,12};
    const size_t *sizes=loose?loose_sizes:exact_sizes;
    uint64_t target=0;*sites=0;
    for(unsigned n=0;n<npeers;n++) {
        struct code_image *a=&peers[n].code[0],*b=&peers[n].code[1],la,lb;
        for(size_t c=0;c<peers[n].ncalls;c++) {
            if(peers[n].calls[c].callee!=value)continue;
            if(loose) {
                for(unsigned k=0;k<2;k++)if(!peers[n].loose[k])peers[n].loose[k]=loose_code(&peers[n].code[k]);
                la=peers[n].code[0];la.norm=peers[n].loose[0];lb=peers[n].code[1];lb.norm=peers[n].loose[1];
                a=&la;b=&lb;
            }
            size_t i=peers[n].calls[c].word;
            uint64_t found=0;
            for(unsigned z=0;z<3 && !found;z++)for(size_t start=i>=sizes[z]-1?i-(sizes[z]-1):0;start<=i && start+sizes[z]<=a->count;start++) {
                size_t own=0,other=0;
                if(!camera_unique_window(a,a->norm+start,sizes[z],&own) || own!=start ||
                   !camera_unique_window(b,a->norm+start,sizes[z],&other))continue;
                uint64_t imported=peer_call(peer_kernel[1],b,other+i-start);
                if(!imported || !camera_exec_owns(&p->code.image[1],imported))continue;
                if(found && found!=imported){fprintf(stderr,"Ambiguous caller of %llx in %s\n",(unsigned long long)value,peers[n].bundle);exit(1);}
                found=imported;
            }
            if(!found)continue;
            if(target && target!=found) {
                fprintf(stderr,"Callers of %llx disagree: %llx versus %llx in %s\n",(unsigned long long)value,
                        (unsigned long long)target,(unsigned long long)found,peers[n].bundle);exit(1);
            }
            target=found;(*sites)++;
        }
    }
    return target;
}
static uint64_t peer_binding(struct camera_provider *p,uint64_t value,unsigned need,unsigned *sites) {
    uint64_t target=peer_sites(p,value,false,sites);
    if(*sites>=need)return target;
    if(need<PEER_MIN_SITES)return 0;
    /* Weaker evidence: only as a last resort, and never against the exact one. */
    uint64_t loose=peer_sites(p,value,true,sites);
    if(*sites==1 && (!target || target==loose)) {
        /* 18.0 leaves a single such call of IOSurface::prepare(). Believe it
         * only if both functions also print the same message. */
        static struct code_image a;const char *text;
        private_code_image(peer_kernel[0],&p->source,&a);
        text=same_message(peer_kernel[0],&a,value,peer_kernel[1],&p->code.code[1],loose);
        free(a.raw);free(a.norm);
        if(text) {
            printf("  One caller of %llx matches, and both versions print \"%.*s\"\n",(unsigned long long)value,(int)strcspn(text,"\n"),text);
            return loose;
        }
    }
    if(*sites<need || (target && target!=loose))return 0;
    printf("  Callers of %llx only match without their field offsets (%u call sites)\n",(unsigned long long)value,*sites);
    return loose;
}

/* ---- IOSurface fields read inline by the camera ---- */
struct surface_field { unsigned offset,size,moved;bool known; };
/* Accessors identified by their callers, as word indices on each side. */
static struct { size_t from,to; } surface_getters[128];static unsigned nsurface_getters;
#define NOT_A_BIT 8u
static struct surface_field surface_fields[128];static unsigned nsurface_fields;

/* LDR{B,H,W,X} (unsigned offset) of a general register. */
static bool field_load(uint32_t w,unsigned *offset,unsigned *size) {
    if((w&0x3f000000)!=0x39000000 || (w>>22&3)!=1)return false;
    *size=w>>30;*offset=(w>>10&4095)<<*size;return true;
}
static bool field_accessor(struct code_image *c,size_t i,unsigned *offset,unsigned *size) {
    return i && i+1<c->count && c->raw[i+1]==0xd65f03c0 && (c->raw[i]&0x3ff)==0 &&
           (leaf_boundary(c,i) || (c->raw[i-1]&0xffe0001f)==0xd4200000) && field_load(c->raw[i],offset,size);
}
static void learn_surface_fields(struct camera_provider *p) {
    struct code_image *b=&p->code.code[1];static struct code_image a;
    private_code_image(peer_kernel[0],&p->source,&a);
    for(size_t i=1;i<a.count;i++) {
        unsigned offset,size,at,width,sites;
        if(!field_accessor(&a,i,&offset,&size))continue;
        struct surface_field *f=NULL;
        for(unsigned j=0;j<nsurface_fields;j++)
            if(surface_fields[j].offset==offset && surface_fields[j].size==size)f=&surface_fields[j];
        if(!f) {
            if(nsurface_fields==sizeof(surface_fields)/sizeof(surface_fields[0])){fprintf(stderr,"Too many IOSurface accessors\n");exit(1);}
            f=&surface_fields[nsurface_fields++];*f=(struct surface_field){.offset=offset,.size=size};
        }
        uint64_t target=peer_binding(p,a.base+i*4,1,&sites); /* its shape is checked too */
        if(!target || !field_accessor(b,(target-b->base)/4,&at,&width))continue;
        if(nsurface_getters<sizeof(surface_getters)/sizeof(surface_getters[0])) {
            surface_getters[nsurface_getters].from=i;surface_getters[nsurface_getters++].to=(target-b->base)/4;
        }
        /* 17.4 made some 32-bit sizes 64-bit; the low half is still at the same
         * place, and a camera surface is far smaller than 4 GB. */
        if(width!=size && !(size==2 && width==3))continue;
        if(f->known && f->moved!=at){fprintf(stderr,"IOSurface field %x moved to both %x and %x\n",offset,f->moved,at);exit(1);}
        f->known=true;f->moved=at;
    }
    free(a.raw);free(a.norm);
}
static bool is_surface_field(unsigned offset,unsigned size) {
    for(unsigned i=0;i<nsurface_fields;i++)if(surface_fields[i].offset==offset && surface_fields[i].size==size)return true;
    return false;
}
/* 17.4 packs flags that had a byte each into bits. Nobody else calls their
 * accessors, so find one by its neighbours: IOSurface keeps its one-line methods
 * in the same order. The run around it (two before, four after) must exist once
 * on each side, and methods that end in a kernel call must call the same one
 * (17.4 also replaced IOSurface's recursive locks by plain ones). */
struct tiny { char kind;unsigned words,offset,bit;uint64_t import; };
static bool tiny_method(struct kernel *k,struct code_image *c,size_t i,struct tiny *t) {
    unsigned size;
    if(i+3>c->count || !field_load(c->raw[i],&t->offset,&size) || (c->raw[i]>>5&31))return false;
    uint32_t a=c->raw[i],b=c->raw[i+1];
    t->words=2;t->bit=NOT_A_BIT;t->import=0;
    if(!(a&31) && b==0xd65f03c0) { t->kind=(char)('0'+size);return true; }
    if(!(a&31) && size==3 && (b&0xfc000000)==0x14000000) {
        t->kind='t';t->import=camera_stub_import(k,c->base+(i+1)*4+(uint64_t)(sx(b&0x3ffffff,26)*4));return t->import!=0;
    }
    /* ldrb w8,[x0,#n]; ubfx w0,w8,#bit,#1; ret */
    if((a&31)==8 && !size && (b&0xffc003ff)==0x53000100 && (b>>16&63)==(b>>10&63) && (b>>10&63)<8 && c->raw[i+2]==0xd65f03c0) {
        t->kind='0';t->words=3;t->bit=b>>10&63;return true;
    }
    return false;
}
#define TINY_BEFORE 2
#define TINY_RUN 7
static bool tiny_run(struct kernel *k,struct code_image *c,size_t i,struct tiny run[TINY_RUN]) {
    size_t at=i;
    for(int n=TINY_BEFORE;n<TINY_RUN;n++) { if(!tiny_method(k,c,at,&run[n]))return false;at+=run[n].words; }
    at=i;
    for(int n=TINY_BEFORE-1;n>=0;n--) {
        bool found=false;
        for(unsigned words=2;words<=3 && !found;words++)
            found=at>words && tiny_method(k,c,at-words,&run[n]) && run[n].words==words;
        if(!found)return false;
        at-=run[n].words;
    }
    return true;
}
static bool same_import(struct kernel *src,uint64_t from,struct kernel *dst,uint64_t to) {
    static const char recursive[]="_IORecursiveLock";
    if(named_symbol(src,dst,from)==to)return true;
    for(uint32_t i=0;i<src->nsyms;i++) {
        const uint8_t *s=src->data+src->symoff+i*16;
        const char *a=(char *)src->data+src->stroff+u32(s);
        if(u64(s+8)!=from || strncmp(a,recursive,sizeof(recursive)-1))continue;
        for(uint32_t j=0;j<dst->nsyms;j++) {
            const uint8_t *d=dst->data+dst->symoff+j*16;
            const char *b=(char *)dst->data+dst->stroff+u32(d);
            if(u64(d+8)==to && !strncmp(b,"_IOLock",7) && !strcmp(b+7,a+sizeof(recursive)-1))return true;
        }
    }
    return false;
}
static unsigned tiny_find(struct kernel *k,struct code_image *c,const struct tiny want[TINY_RUN],bool source,struct tiny *out) {
    unsigned hits=0;
    for(size_t i=8;i<c->count;i++) {
        struct tiny run[TINY_RUN];int n=0;
        if(!tiny_run(k,c,i,run))continue;
        while(n<TINY_RUN && run[n].kind==want[n].kind && (!want[n].import ||
              (source?want[n].import==run[n].import:same_import(peer_kernel[0],want[n].import,k,run[n].import))))n++;
        if(n==TINY_RUN){*out=run[TINY_BEFORE];hits++;}
    }
    return hits;
}
static bool surface_flag_bit(struct camera_provider *p,unsigned offset,unsigned *moved,unsigned *bit) {
    static struct code_image a;struct tiny want[TINY_RUN],found;bool result=false;
    private_code_image(peer_kernel[0],&p->source,&a);
    for(size_t i=8;i<a.count && !result;i++)
        if(tiny_run(peer_kernel[0],&a,i,want) && want[TINY_BEFORE].kind=='0' && want[TINY_BEFORE].bit==NOT_A_BIT &&
           want[TINY_BEFORE].offset==offset && tiny_find(peer_kernel[0],&a,want,true,&found)==1 &&
           tiny_find(peer_kernel[1],&p->code.code[1],want,false,&found)==1) {
            *moved=found.offset;*bit=found.bit;result=true;
        }
    free(a.raw);free(a.norm);return result;
}
static bool writes_register(uint32_t w,unsigned r);
/* The register is written again before it is read, on this path. */
static bool register_dead(struct code_image *c,size_t i,unsigned r) {
    for(unsigned n=0;n<16 && i<c->count;n++,i++) {
        uint32_t w=c->raw[i];bool reads;
        if((w&0xfc000000)==0x14000000) { i+=(size_t)sx(w&0x3ffffff,26)-1;continue; }
        if((w&0xfc000000)==0x94000000)return r>8 && r<19;
        if((w&0x7c000000)==0x14000000 || (w&0xff000010)==0x54000000 || (w&0x7c000000)==0x34000000 || (w&0xfe000000)==0xd6000000)return false;
        if((w&0x1f800000)==0x12800000)reads=(w>>29&3)==3 && (w&31)==r;                       /* mov */
        else if((w&0x3b000000)==0x39000000)reads=(w>>5&31)==r || (!(w>>22&3) && (w&31)==r);  /* load, store */
        else reads=((w&31)==r && !writes_register(w,r)) || (w>>5&31)==r || (w>>10&31)==r || (w>>16&31)==r;
        if(reads)return false;
        if(writes_register(w,r))return true;
    }
    return false;
}
/* 18.0 rearranged every remaining caller of some accessors. IOSurface keeps
 * them in one unbroken list, so count from the nearest identified accessor on
 * each side: with the same distance between those two in both versions, and
 * only accessors of matching sizes in between, the one in question is at the
 * same position. */
static bool surface_list_field(struct camera_provider *p,unsigned offset,unsigned size,unsigned *moved) {
    struct code_image *b=&p->code.code[1];static struct code_image a;bool result=false,clash=false;
    private_code_image(peer_kernel[0],&p->source,&a);
    for(size_t i=1;i<a.count;i++) {
        unsigned o,w,at,width;
        if(!field_accessor(&a,i,&o,&w) || o!=offset || w!=size)continue;
        int lo=-1,hi=-1;
        for(unsigned g=0;g<nsurface_getters;g++) {
            size_t f=surface_getters[g].from;
            if(f<i && (lo<0 || f>surface_getters[lo].from))lo=(int)g;
            if(f>i && (hi<0 || f<surface_getters[hi].from))hi=(int)g;
        }
        if(lo<0 || hi<0)continue;
        size_t f=surface_getters[lo].from,t=surface_getters[lo].to,span=surface_getters[hi].from-f;
        if(surface_getters[hi].to<=t || surface_getters[hi].to-t!=span || span%2)continue;
        bool same=true;
        for(size_t n=0;n<=span && same;n+=2)
            same=field_accessor(&a,f+n,&o,&w) && field_accessor(b,t+n,&at,&width) && (width==w || (w==2 && width==3));
        if(!same)continue;
        field_accessor(b,t+(i-f),&at,&width);
        if(result && *moved!=at)clash=true;
        result=true;*moved=at;
    }
    free(a.raw);free(a.norm);
    return result && !clash;
}
/* New offset of a field. When nobody else calls its accessor, accept the shift
 * shared by the nearest known field on each side, provided the receiver has
 * exactly one accessor for the resulting offset. */
static unsigned moved_surface_field(struct camera_provider *p,unsigned offset,unsigned size,unsigned *bit) {
    unsigned moved;*bit=NOT_A_BIT;
    const struct surface_field *below=NULL,*above=NULL;
    for(unsigned i=0;i<nsurface_fields;i++) {
        const struct surface_field *f=&surface_fields[i];if(!f->known)continue;
        if(f->offset==offset && f->size==size)return f->moved;
        if(f->offset<offset && (!below || f->offset>below->offset))below=f;
        if(f->offset>offset && (!above || f->offset<above->offset))above=f;
    }
    if(below && above && below->moved-below->offset==above->moved-above->offset) {
        unsigned want=offset+below->moved-below->offset,hits=0,at,width;
        struct code_image *b=&p->code.code[1];
        for(size_t i=1;i<b->count;i++)if(field_accessor(b,i,&at,&width) && at==want && width==size)hits++;
        if(hits==1)return want;
    }
    if(!size && surface_flag_bit(p,offset,&moved,bit))return moved;
    if(surface_list_field(p,offset,size,&moved))return moved;
    fprintf(stderr,"Cannot locate IOSurface field %x (%u bytes) in the receiver\n",offset,1U<<size);exit(1);
}
static bool surface_method(uint64_t value) {
    static uint64_t yes[64];static unsigned nyes;
    for(unsigned i=0;i<nyes;i++)if(yes[i]==value)return true;
    if(!value || !camera_exec_owns(&camera_providers[0].source,value))return false;
    /* IOSurface methods use their receiver argument; the two that return a
     * surface belong to IOSurfaceRoot and are told apart by the caller. */
    if(nyes<64)yes[nyes++]=value;
    return true;
}
static bool writes_register(uint32_t w,unsigned r) {
    if((w&0xfc000000)==0x94000000 || (w&0xfffffc1f)==0xd63f0000)return r<19 || r==30;
    if((w&0x7c000000)==0x14000000 || (w&0xff000010)==0x54000000 || (w&0x7c000000)==0x34000000)return false;
    if((w&0x3a000000)==0x28000000)return (w&0x04400000)==0x00400000 && ((w&31)==r || (w>>10&31)==r);
    if((w&0x3a000000)==0x38000000 && !(w>>22&3))return false; /* store */
    if((w&0x3a000000)==0x38000000 && (w&0x04000000))return false;
    return (w&31)==r;
}
struct surface_slot { unsigned base,offset; }; /* base 31 is SP, 0 any object */
static struct surface_slot surface_slots[32];static unsigned nsurface_slots;
static bool surface_slot(unsigned base,unsigned offset) {
    for(unsigned i=0;i<nsurface_slots;i++)
        if(surface_slots[i].offset==offset && (surface_slots[i].base==31)==(base==31))return true;
    return false;
}
static void add_surface_slot(unsigned base,unsigned offset) {
    if(surface_slot(base,offset))return;
    if(nsurface_slots==32){fprintf(stderr,"Too many surface slots\n");exit(1);}
    surface_slots[nsurface_slots++]=(struct surface_slot){base==31?31:0,offset};
}
/* Nearest earlier definition of register r before word i in straight code. */
static bool definition(struct code_image *c,size_t i,unsigned r,size_t *at) {
    for(size_t n=1;n<=64 && n<=i;n++) {
        uint32_t w=c->raw[i-n];
        if(leaf_end(w))return false;
        if(writes_register(w,r)){*at=i-n;return true;}
    }
    return false;
}
static bool returns_surface(uint64_t value,const uint64_t *makers,unsigned nmakers) {
    for(unsigned i=0;i<nmakers;i++)if(makers[i]==value)return true;
    return false;
}
/* The object loaded by the instruction at `at` into register r: 64-bit LDR, or
 * either half of an LDP. */
static bool pointer_load(uint32_t w,unsigned r,unsigned *base,unsigned *offset) {
    unsigned size;
    if(field_load(w,offset,&size) && size==3 && (w&31)==r){*base=w>>5&31;return true;}
    if((w&0xffc00000)==0xa9400000) {
        int64_t first=sx(w>>15&127,7)*8;
        if((w>>10&31)==r)first+=8;else if((w&31)!=r)return false;
        if(first<0)return false;
        *base=w>>5&31;*offset=(unsigned)first;return true;
    }
    return false;
}
static bool holds_surface(struct code_image *c,size_t i,unsigned r,const uint64_t *makers,unsigned nmakers) {
    size_t at,call;unsigned base,offset;
    if(definition(c,i,r,&at)) {
        uint32_t w=c->raw[at];
        if(pointer_load(w,r,&base,&offset))return surface_slot(base,offset);
        if(!r && returns_surface(peer_call(camera_source_kernel,c,at),makers,nmakers))return true;
        if((w&0xffe0ffe0)==0xaa0003e0) {
            unsigned from=w>>16&31;
            if(!from && definition(c,at,0,&call) && returns_surface(peer_call(camera_source_kernel,c,call),makers,nmakers))return true;
        }
    }
    /* Kept in a callee-saved register that is also passed as "this" nearby. */
    if(r<19 || r>28)return false;
    for(int step=-1;step<=1;step+=2)for(size_t n=1;n<=24;n++) {
        if((step<0 && n>i) || (step>0 && i+n+3>=c->count))break;
        size_t j=step<0?i-n:i+n;uint32_t w=c->raw[j];
        if(leaf_end(w) || writes_register(w,r))break;
        if(w!=(0xaa0003e0U|r<<16))continue;
        for(size_t k=j+1;k<j+4;k++) {
            uint64_t callee=peer_call(camera_source_kernel,c,k);
            if(!callee)continue;
            if(surface_method(callee) && !returns_surface(callee,makers,nmakers))return true;
            break;
        }
    }
    return false;
}
static void rebind_surface_fields(uint8_t *out,struct placement *pl) {
    struct camera_provider *p=&camera_providers[0];struct code_image *c=&camera_callers.code[0];
    uint64_t makers[8];unsigned nmakers=0,sites=0;size_t at;
    learn_surface_fields(p);
    /* Functions whose result is then used as an IOSurface "this": the lookup
     * and create calls. */
    for(size_t i=0;i+8<c->count;i++) {
        uint64_t maker=peer_call(camera_source_kernel,c,i);
        if(!surface_method(maker) || returns_surface(maker,makers,nmakers))continue;
        for(size_t j=i+1;j<i+8;j++) {
            uint64_t next=peer_call(camera_source_kernel,c,j);
            if(!next && writes_register(c->raw[j],0))break;
            if(!next)continue;
            if(!surface_method(next) || next==maker)break;
            /* A setter returning a status is tested, never dereferenced; only a
             * pointer result is null-checked with the 64-bit form of CBZ. */
            bool pointer=false;
            for(size_t k=i+1;k<j;k++)if((c->raw[k]&0xff00001f)==0xb4000000)pointer=true;
            if(pointer && nmakers<8)makers[nmakers++]=maker;
            break;
        }
    }
    if(!nmakers){fprintf(stderr,"Cannot find the camera's IOSurface lookups\n");exit(1);}
    /* Where the driver keeps surfaces: object fields whose value is passed as
     * "this", and stack slots that receive a lookup result. */
    for(size_t i=0;i<c->count;i++) {
        uint64_t callee=peer_call(camera_source_kernel,c,i);unsigned base,offset,size=0;
        if(surface_method(callee) && !returns_surface(callee,makers,nmakers)) {
            if(definition(c,i,0,&at) && pointer_load(c->raw[at],0,&base,&offset) && base!=31)add_surface_slot(base,offset);
        } else if(returns_surface(callee,makers,nmakers))
            for(size_t j=i+1;j<i+4 && j<c->count;j++) {
                uint32_t w=c->raw[j];
                if((w&0xffc003ff)==0xf90003e0){size=(w>>10&4095)*8;add_surface_slot(31,size);}
            }
    }
    for(size_t i=0;i<c->count;i++) {
        unsigned offset,size,moved,bit;uint32_t w=c->raw[i];
        if(!field_load(w,&offset,&size) || size>2 || (w>>5&31)==31 || !is_surface_field(offset,size) ||
           !holds_surface(c,i,w>>5&31,makers,nmakers))continue;
        moved=moved_surface_field(p,offset,size,&bit);sites++;
        uint64_t delta=i*4;struct exec_chunk *chunk=pl->nchunks>1?chunk_for(pl,delta):NULL;
        uint64_t fo=chunk?chunk->out_fo+delta-chunk->donor_off:pl->texec_fo+delta;
        if(read32(out+fo)!=w || moved&((1U<<size)-1) || moved>>size>4095) {
            fprintf(stderr,"Cannot patch IOSurface field access at %llx\n",(unsigned long long)(c->base+delta));exit(1);
        }
        write32(out+fo,(w&~(4095U<<10))|(moved>>size)<<10);
        if(bit!=NOT_A_BIT) {
            /* cbz/cbnz of the byte becomes tbz/tbnz of its bit */
            uint32_t test=i+1<c->count?c->raw[i+1]:0,now=read32(out+fo+4);
            int64_t to=sx(test>>5&0x7ffff,19),d=sx(now>>5&0x7ffff,19);
            if((test&0xfe000000)!=0x34000000 || (test&31)!=(w&31) || (now&0xff00001f)!=(test&0xff00001f) ||
               (chunk && chunk_for(pl,delta+4)!=chunk) || d<-8192 || d>8191 ||
               !register_dead(c,i+2,w&31) || !register_dead(c,(size_t)((int64_t)i+1+to),w&31)) {
                fprintf(stderr,"Camera uses IOSurface flag %x in an unexpected way at %llx\n",offset,(unsigned long long)(c->base+delta));exit(1);
            }
            write32(out+fo+4,0x36000000|(test&0x0100001f)|bit<<19|((uint32_t)d&0x3fff)<<5);
            printf("  IOSurface flag +%x -> bit %u of +%x at %llx\n",offset,bit,moved,(unsigned long long)(c->base+delta));
            continue;
        }
        printf("  IOSurface field +%x -> +%x at %llx\n",offset,moved,(unsigned long long)(c->base+delta));
    }
    if(!sites){fprintf(stderr,"No inline IOSurface field access found; unexpected camera driver\n");exit(1);}
    printf("  Rebound %u inline IOSurface field reads\n",sites);
}
