/*
 * kextport_t7001gpu.h - A8X GPU driver (AGXG4G) for --t7001.
 *
 * AGXG4G and AGXFirmwareKextG4G are grafted from the Air 2 (Darwin 21) kernel.
 * The receiver's own AGXG4P is the same driver for the A8: same classes, same
 * imports, already built against the receiver's IOAcceleratorFamily2. It is
 * used as the reference for both things the graft needs:
 *
 *  bindings  The two import tables (__got) list the same symbols in the same
 *            order, and the vtables inherit the same methods in the same slots.
 *            Exported names, slots and class names all have to agree.
 *
 *  vtable    IOAccelMemoryMap gained a virtual method in Darwin 22, so the
 *            methods AGXLegacyMemoryMap adds after it moved up one slot. The
 *            inherited method is inserted and the driver's own calls to the
 *            moved slots are raised. Which calls those are is read from the
 *            same call in AGXG4P: other classes use the same slot numbers.
 *
 * AGXG4P itself stays. It defines the same class names, which the kernel would
 * refuse to load twice, but it only matches gpu,t7000 and so is never started.
 */
#define AGX_DONOR_ID     "com.apple.AGXG4G"
#define AGX_NATIVE_ID    "com.apple.AGXG4P"
#define AGX_MAXTABLES    160
/* In the 15.8.x driver. Calls without one clear counterpart in AGXG4P were
 * checked by hand; each is made on another class and stays as it is. */
#define AGX_MOVED_CALLS  7u
#define AGX_A8X_CALLS    6u   /* setObject() x3, AGXGart x3 */

struct agx_table { uint64_t vm; unsigned slots; char name[64]; };
static struct { uint64_t table,method; unsigned slots,first; } agx_grown;

static uint64_t agx_got(struct t7_image *m,unsigned *count) {
    for(int i=0;i<m->ki.nseg;i++)for(uint32_t j=0;j<m->ki.segs[i].nsects;j++)
        if(!strcmp(m->ki.segs[i].sects[j].name,"__got")) {
            *count=(unsigned)(m->ki.segs[i].sects[j].size/8);return m->ki.segs[i].sects[j].addr;
        }
    t7_fail("GPU driver has no import table",m->text);return 0;
}
static bool agx_own(struct t7_image *m,uint64_t v) {
    for(int i=0;i<m->ki.nseg;i++)if(v>=m->ki.segs[i].vmaddr && v-m->ki.segs[i].vmaddr<m->ki.segs[i].vmsize)return true;
    return false;
}
static bool agx_code(struct kernel *k,uint64_t v) {
    for(int i=0;i<k->nseg;i++)if(strstr(k->segs[i].name,"TEXT_EXEC") &&
        v>=k->segs[i].vmaddr && v-k->segs[i].vmaddr<k->segs[i].filesize)return true;
    return false;
}
static unsigned agx_tables(struct t7_image *m,struct agx_table *t) {
    unsigned n=0;
    for(uint64_t a=m->dconst;a+80<=m->dconst_end;a+=8) {
        if(u64(t7_at(m->k,a,8)) || u64(t7_at(m->k,a+8,8)))continue;
        unsigned s=0;
        while(a+24+s*8ULL<=m->dconst_end && agx_code(m->k,t7_slot(m,a+16,s)))s++;
        if(s<8)continue;
        if(n==AGX_MAXTABLES)t7_fail("too many GPU driver classes",a);
        t[n++]=(struct agx_table){a+16,s,{0}};
        a+=8+s*8ULL;
    }
    /* Classes are in a different order in each driver. Slot 7, getMetaClass(),
     * returns the metaclass, which is registered under the class's name; the
     * GPU in it (G4G_A0, G4P_B0) is cut to G4. Other tables stay unnamed. */
    struct code_image c={.base=m->text,.count=(m->text_end-m->text)/4};
    c.raw=malloc(c.count*4);if(!c.raw){perror("malloc");exit(1);}
    memcpy(c.raw,t7_at(m->k,m->text,c.count*4),c.count*4);
    for(unsigned i=0;i<n;i++) {
        uint64_t f=t7_slot(m,t[i].vm,7),second;const char *name=NULL;
        if(!t7_intext(m,f) || !t7_is_adrp(t7_word(m->k,f)) || (t7_word(m->k,f)&31))continue;
        uint64_t meta=t7_pageref(m->k,f,f+12,&second);
        if(!meta || !metaclass_scan(m->k,&c,NULL,meta,&name) || !name)continue;
        const char *g=strstr(name,"G4");size_t z=g?(size_t)(g-name)+2:strlen(name);
        if(z>=sizeof(t[i].name))t7_fail("unexpected GPU class name",f);
        memcpy(t[i].name,name,z);
        for(unsigned j=0;j<i;j++)if(!strcmp(t[j].name,t[i].name))t7_fail("two GPU classes with one name",f);
    }
    free(c.raw);
    return n;
}
static const char *agx_name(struct kernel *k,uint64_t v) {
    for(uint32_t i=0;i<k->nsyms;i++) {
        const uint8_t *s=k->data+k->symoff+i*16;
        if(u64(s+8)==v)return (char *)k->data+k->stroff+u32(s);
    }
    return NULL;
}
/* Record src -> dst once all the evidence there is for it agrees. */
static void agx_bind(struct kernel *src,struct kernel *dst,uint64_t a,uint64_t b) {
    for(unsigned i=0;i<nbindings;i++)if(bindings[i].src==a) {
        if(bindings[i].dst!=b)t7_fail("GPU drivers disagree on an import",a);
        return;
    }
    if(agx_name(src,a)) {
        uint64_t named=named_symbol(src,dst,a);
        if(named!=b)t7_fail("GPU drivers import different symbols",a);
    } else {
        struct dependency *dep=dependency_for(a);const char *x=NULL,*y=NULL;
        if(dep && !agx_code(src,a)) {
            (void)metaclass_scan(src,&dep->code[0],NULL,a,&x);
            (void)metaclass_scan(dst,&dep->code[1],NULL,b,&y);
            if((x || y) && (!x || !y || strcmp(x,y)))t7_fail("GPU drivers use different classes",a);
        }
        if(agx_name(dst,b) || agx_code(src,a)!=agx_code(dst,b))t7_fail("GPU drivers import different symbols",a);
    }
    if(nbindings==4096)t7_fail("too many bindings",a);
    bindings[nbindings].src=a;bindings[nbindings++].dst=b;
}
static void agx_learn(struct kernel *src,struct kernel *dst) {
    static struct agx_table t[AGX_MAXTABLES],u[AGX_MAXTABLES];
    struct t7_image s,d;unsigned ns,nd,before=nbindings;
    t7_open(&s,src,AGX_DONOR_ID);t7_open(&d,dst,AGX_NATIVE_ID);
    printf("\n--- Learning AGXG4G's bindings from the receiver's AGXG4P ---\n");
    uint64_t a=agx_got(&s,&ns),b=agx_got(&d,&nd);
    if(ns!=nd)t7_fail("GPU drivers have different import tables",b);
    for(unsigned i=0;i<ns;i++)agx_bind(src,dst,t7_slot(&s,a,i),t7_slot(&d,b,i));
    unsigned nt=agx_tables(&s,t),nu=agx_tables(&d,u),methods=0,classes=0;
    if(nt!=nu)t7_fail("GPU drivers have different classes",s.dconst);
    for(unsigned i=0;i<nt;i++) {
        if(!*t[i].name)continue;
        unsigned n=t[i].slots,j=0,by=0,q=0;
        while(q<nu && strcmp(t[i].name,u[q].name))q++;
        if(q==nu || (u[q].slots!=n && u[q].slots!=n+1))t7_fail("GPU class layout differs",t[i].vm);
        for(;j<n;j++) {
            uint64_t x=t7_slot(&s,t[i].vm,j),y=t7_slot(&d,u[q].vm,j+by);
            if(!by && u[q].slots==n+1 && agx_own(&s,x) && !agx_own(&d,y)) {
                /* The base class ends one method later: everything after it
                 * has to be the driver's own. */
                if(agx_grown.table)t7_fail("more than one GPU base class grew",t[i].vm);
                agx_grown.table=t[i].vm;agx_grown.slots=n;agx_grown.first=j;agx_grown.method=y;
                by=1;y=t7_slot(&d,u[q].vm,j+by);
            }
            if(agx_own(&s,x)!=agx_own(&d,y) || (by && !agx_own(&s,x)))t7_fail("GPU class layout differs",t[i].vm+j*8ULL);
            if(!agx_own(&s,x)){agx_bind(src,dst,x,y);methods++;}
        }
        if(u[q].slots!=n+by)t7_fail("GPU class layout differs",t[i].vm);
        classes++;
    }
    /* No other class may derive from the one that grew. */
    for(unsigned i=0;i<nt && agx_grown.table;i++)
        if(t[i].vm!=agx_grown.table && t[i].slots>=agx_grown.first &&
           t7_slot(&s,t[i].vm,agx_grown.first-1)==t7_slot(&s,agx_grown.table,agx_grown.first-1))
            t7_fail("another GPU class has the base that grew",t[i].vm);
    printf("  %u imports and %u inherited methods in %u classes agree; %u bindings\n",ns,methods,classes,nbindings-before);
}

/* How far the same load's offset moved in the receiver's driver; -1 if it has
 * no clear counterpart there. */
static int agx_counterpart(const uint32_t *x,size_t nx,size_t i,const uint32_t *y,const uint32_t *yraw,size_t ny,uint32_t imm) {
    unsigned best=0;int by=-1;bool split=false;
    for(size_t k=0;k<ny;k++) {
        if(y[k]!=x[i])continue;
        unsigned score=0;
        for(int z=-24;z<=24;z++)
            if((z>=0 || (i>=(size_t)-z && k>=(size_t)-z)) && i+z<nx && k+z<ny && x[i+z]==y[k+z])score++;
        uint32_t now=yraw[k]>>10&0xfff;int delta=now==imm?0:now==imm+1?1:-1;
        if(score>best){best=score;by=delta;split=false;}
        else if(score==best && delta!=by)split=true;
    }
    return best<24 || split?-1:by;
}
/* Returns the number of KASLR offsets written to new_offsets. */
static int agx_shift(uint8_t *out,struct kernel *src,struct kernel *dst,struct kext_info *ki,
                     struct placement *pl,uint64_t kaslr_base,uint32_t *new_offsets) {
    if(!agx_grown.table){printf("  GPU vtables: receiver base layout unchanged, no shift\n");return 0;}
    struct t7_image s,d;t7_open(&s,src,AGX_DONOR_ID);t7_open(&d,dst,AGX_NATIVE_ID);
    if(s.ki.load_addr!=0 && ki->load_addr!=s.ki.load_addr)t7_fail("wrong kext",ki->load_addr);
    if(pl->nchunks!=1)t7_fail("GPU driver code was split",s.text);
    size_t ns=(s.text_end-s.text)/4,nd=(d.text_end-d.text)/4;
    uint32_t *x=malloc(ns*4),*y=malloc(nd*4),*yraw=malloc(nd*4);
    if(!x || !y || !yraw){perror("malloc");exit(1);}
    for(size_t i=0;i<ns;i++)x[i]=t7_shape(t7_word(src,s.text+i*4));
    for(size_t i=0;i<nd;i++){yraw[i]=t7_word(dst,d.text+i*4);y[i]=t7_shape(yraw[i]);}
    unsigned moved=0,same=0,alone=0;
    for(size_t i=0;i<ns;i++) {
        uint32_t w=t7_word(src,s.text+i*4),imm=w>>10&0xfff,rn=w>>5&31,rt=w&31;
        if(!t7_is_ldrx(w) || rn==31 || imm<agx_grown.first || imm>=agx_grown.slots+2)continue;
        /* Only virtual calls: the loaded value is branched to. */
        bool call=false;
        for(size_t j=i+1;j<ns && j<i+24 && !call;j++) {
            uint32_t v=t7_word(src,s.text+j*4);
            if(v==(0xd63f0000|rt<<5) || v==(0xd61f0000|rt<<5))call=true;
            else if((v&0xfc000000)==0x94000000 || (v&0xfffffc1f)==0xd63f0000 || leaf_end(v))break;
        }
        if(!call)continue;
        int by=agx_counterpart(x,ns,i,y,yraw,nd,imm);
        if(by<0){alone++;printf("  no A8 counterpart: call at %llx, slot %u\n",(unsigned long long)(s.text+i*4),imm);continue;}
        if(!by){same++;continue;}
        if(imm>=agx_grown.slots)t7_fail("moved call past the end of the class",s.text+i*4);
        uint8_t *at=out+pl->texec_fo+i*4;
        if(read32(at)!=w)t7_fail("GPU driver call was already changed",s.text+i*4);
        write32(at,w+(1U<<10));moved++;
    }
    free(x);free(y);free(yraw);
    if(moved!=AGX_MOVED_CALLS || alone!=AGX_A8X_CALLS) {
        fprintf(stderr,"--t7001: GPU driver has %u moved and %u unmatched calls, expected %u and %u; refusing output\n",
                moved,alone,AGX_MOVED_CALLS,AGX_A8X_CALLS);exit(1);
    }
    /* The null entry after the table becomes its last slot. */
    uint64_t vm=0,fo=0,end=agx_grown.table+agx_grown.slots*8ULL;
    if(u64(t7_at(src,end,8)) || u64(t7_at(src,end+8,8)) || !ro_location(pl,agx_grown.table,(agx_grown.slots+1)*8ULL,&vm,&fo) ||
       u64(out+fo+agx_grown.slots*8ULL))t7_fail("no free slot after a GPU vtable",end);
    memmove(out+fo+(agx_grown.first+1)*8ULL,out+fo+agx_grown.first*8ULL,(agx_grown.slots-agx_grown.first)*8ULL);
    memcpy(out+fo+agx_grown.first*8ULL,&agx_grown.method,8);
    new_offsets[0]=(uint32_t)(vm+agx_grown.slots*8ULL-kaslr_base);
    printf("  GPU vtables: inherited method inserted at slot %u of %u; %u calls raised, %u unchanged, %u without a counterpart\n",
           agx_grown.first,agx_grown.slots+1,moved,same,alone);
    return 1;
}
