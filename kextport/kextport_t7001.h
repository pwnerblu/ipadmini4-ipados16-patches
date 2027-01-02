/*
 * kextport_t7001.h - A8X (T7001, iPad Air 2) platform support, --t7001 only.
 *
 * The tvOS A8 kernel has no driver for "arm-io,t7001" or "pmgr1,t7001". Every
 * on-SoC device is a child of arm-io (interrupt controller, timers, UARTs,
 * watchdog...), so nothing below it attaches and the boot stops there.
 *
 *  arm-io  AppleT7001 is grafted from the Air 2 (Darwin 21) kernel by the
 *          normal code path: its AppleARMIO base class did not change size.
 *
 *  pmgr    AppleT7001PMGR must NOT be grafted. Its base class ApplePMGR grew
 *          in Darwin 22 (0x34e98 -> 0x368a0 in 16.1) and gained virtual
 *          methods, so donor code would write over unrelated fields. But
 *          AppleT7001PMGR is a small subclass of AppleT7000PMGR, which the
 *          receiver has natively. The methods T7001 overrides are ported into
 *          the receiver's AppleT7000PMGR: code goes in the padding after the
 *          kext, its vtable slots point there, the object grows by the T7001
 *          fields, and IONameMatch becomes pmgr1,t7001.
 *
 * Nothing is matched by hardcoded address. AppleT7000PMGR exists in both
 * kernels; its paired methods supply the slot, call and data mappings. Any
 * instruction that cannot be accounted for stops the run without output.
 * The result is for T7001 only: it no longer matches pmgr1,t7000.
 */
#define T7001_IO_ID    "com.apple.driver.AppleT7001"
/* Grafted kexts. The A8X GPU is "gpu,t7001"; tvOS only has the A8's AGXG4P. */
static const char *const t7001_ids[]={
    T7001_IO_ID,"com.apple.AGXFirmwareKextG4G","com.apple.AGXG4G"};
#define T7001_COUNT (sizeof(t7001_ids)/sizeof(t7001_ids[0]))
#define T7001_PMGR_ID  "com.apple.driver.AppleT7001PMGR"
#define T7000_PMGR_ID  "com.apple.driver.AppleT7000PMGR"
#define T7001_MAXSLOT  512
#define T7001_ASSERT_BRK 0xd42e0020u /* brk #0x7001: donor assertion failed */

struct t7_image {
    struct kernel *k; struct kext_info ki;
    uint64_t text,text_end,dconst,dconst_end;
};
struct t7_map { uint64_t src,dst; };
static struct t7_map t7_calls[256],t7_data[256];
static unsigned t7_ncalls,t7_ndata;

static void t7_fail(const char *why,uint64_t at) {
    fprintf(stderr,"--t7001: %s (%llx); refusing output\n",why,(unsigned long long)at);exit(1);
}
static uint8_t *t7_at(struct kernel *k,uint64_t vm,uint64_t size) {
    int64_t fo=vm_to_fileoff(k,vm);
    if(fo<0 || (uint64_t)fo>k->len || k->len-(uint64_t)fo<size)t7_fail("address outside the kernel",vm);
    return k->data+fo;
}
static uint32_t t7_word(struct kernel *k,uint64_t vm) { return read32(t7_at(k,vm,4)); }

static void t7_open(struct t7_image *m,struct kernel *k,const char *bid) {
    uint64_t po,ps,sz,sa,km;memset(m,0,sizeof(*m));m->k=k;
    char *xml=find_prelink_info(k,&po,&ps);uint64_t load=0;
    if(!xml || !find_kext_in_plist(xml,bid,&load,&sz,&sa,&km) || !load) {
        fprintf(stderr,"--t7001: %s is missing\n",bid);exit(1);
    }
    parse_kext_segs(k,load,&m->ki);
    for(int i=0;i<m->ki.nseg;i++) {
        struct seg_info *s=&m->ki.segs[i];
        if(!strcmp(s->name,"__TEXT_EXEC")){m->text=s->vmaddr;m->text_end=s->vmaddr+s->filesize;}
        if(!strcmp(s->name,"__DATA_CONST")){m->dconst=s->vmaddr;m->dconst_end=s->vmaddr+s->filesize;}
    }
    if(!m->text || !m->dconst)t7_fail("unsupported kext layout",load);
}
static bool t7_intext(struct t7_image *m,uint64_t vm) { return vm>=m->text && vm<m->text_end && !(vm&3); }

static uint64_t t7_branch(uint32_t w,uint64_t pc) { return pc+(uint64_t)(sx(w&0x3ffffff,26)*4); }
static uint64_t t7_adrp(uint32_t w,uint64_t pc) {
    return (pc&~0xfffULL)+(uint64_t)(sx(((w>>5&0x7ffff)<<2)|(w>>29&3),21)*4096);
}
static bool t7_is_adrp(uint32_t w) { return (w&0x9f000000)==0x90000000; }
static bool t7_is_add(uint32_t w)  { return (w&0xffc00000)==0x91000000; }
static bool t7_is_ldrx(uint32_t w) { return (w&0xffc00000)==0xf9400000; }
/* movz wN,#lo ; movk wN,#hi,lsl #16 */
static bool t7_is_const(uint32_t a,uint32_t b) {
    return (a&0xffe00000)==0x52800000 && (b&0xffe00000)==0x72a00000 && (a&31)==(b&31);
}
static uint32_t t7_const(uint32_t a,uint32_t b) { return (a>>5&0xffff)|(b>>5&0xffff)<<16; }
/* Instruction shape, without the fields a rebuild changes. */
static uint32_t t7_shape(uint32_t w) {
    if((w&0x1f000000)==0x10000000)return w&0x9f00001f;
    if((w&0x7c000000)==0x14000000)return w&0xfc000000;
    if((w&0xff000010)==0x54000000 || (w&0x7e000000)==0x34000000)return w&~0xffffe0U;
    if((w&0x3b000000)==0x39000000)return w&~0x3ffc00U;      /* load/store, unsigned offset */
    if((w&0x7f800000)==0x11000000)return w&~0x3ffc00U;      /* add immediate */
    if((w&0x7f800000)==0x52800000)return w&~0x1fffe0U;      /* movz */
    return w;
}

static unsigned t7_vtable(struct t7_image *m,uint64_t *from,uint64_t *vt) {
    /* Next primary vtable: two zero words, then a run of more than 100 slots. */
    for(uint64_t a=*from;a+24<=m->dconst_end;a+=8) {
        if(u64(t7_at(m->k,a,8)) || u64(t7_at(m->k,a+8,8)) || !u64(t7_at(m->k,a+16,8)))continue;
        unsigned n=0;
        while(a+16+(n+1ULL)*8<=m->dconst_end && u64(t7_at(m->k,a+16+n*8ULL,8)))n++;
        *from=a+16+n*8ULL;
        if(n>100 && n<T7001_MAXSLOT){*vt=a+16;return n;}
        a=*from-8;
    }
    return 0;
}
static uint64_t t7_slot(struct t7_image *m,uint64_t vt,unsigned i) { return u64(t7_at(m->k,vt+i*8ULL,8)); }

/* End of the function at f: the next entry any of the kext's tables refers to. */
static uint64_t t7_end(struct t7_image *m,uint64_t f) {
    uint64_t end=m->text_end;
    for(uint64_t a=m->dconst;a+8<=m->dconst_end;a+=8) {
        uint64_t v=u64(t7_at(m->k,a,8));
        if(t7_intext(m,v) && v>f && v<end)end=v;
    }
    return end;
}
static bool t7_same(struct t7_image *a,uint64_t x,struct t7_image *b,uint64_t y) {
    uint64_t n=t7_end(a,x)-x;
    if(y+n>b->text_end)return false;
    for(uint64_t i=0;i<n;i+=4)if(t7_shape(t7_word(a->k,x+i))!=t7_shape(t7_word(b->k,y+i)))return false;
    return true;
}
/* Slot of the receiver method with the same body; -1 unless it is unique. */
static int t7_pair(struct t7_image *s,uint64_t f,struct t7_image *d,uint64_t dvt,unsigned dn) {
    int hit=-1;
    if(t7_end(s,f)-f<16)return -1;
    for(unsigned j=0;j<dn;j++) {
        uint64_t g=t7_slot(d,dvt,j);
        if(!t7_intext(d,g) || !t7_same(s,f,d,g))continue;
        if(hit>=0)return -1;
        hit=(int)j;
    }
    return hit;
}

static void t7_learn(struct t7_map *map,unsigned *n,uint64_t src,uint64_t dst) {
    for(unsigned i=0;i<*n;i++)if(map[i].src==src) {
        if(map[i].dst!=dst)t7_fail("paired methods disagree",src);
        return;
    }
    if(*n==256)t7_fail("too many references",src);
    map[(*n)++]=(struct t7_map){src,dst};
}
static uint64_t t7_known(struct t7_map *map,unsigned n,uint64_t src) {
    for(unsigned i=0;i<n;i++)if(map[i].src==src)return map[i].dst;
    return 0;
}
/* Address formed by the ADRP at pc and the ADD/LDR that completes it. */
static uint64_t t7_pageref(struct kernel *k,uint64_t pc,uint64_t end,uint64_t *second) {
    uint32_t w=t7_word(k,pc);
    for(uint64_t t=pc+4;t<end && t<pc+20;t+=4) {
        uint32_t v=t7_word(k,t);
        if((v>>5&31)!=(w&31))continue;
        uint64_t page=t7_adrp(w,pc),imm=v>>10&0xfff;
        *second=t;
        if(t7_is_add(v))return page+imm;
        if(t7_is_ldrx(v))return page+imm*8;
        return 0;
    }
    return 0;
}
/* Learn mappings from a method both kernels have; check the field shift too. */
static void t7_study(struct t7_image *s,uint64_t f,struct t7_image *d,uint64_t g,
                     uint32_t lo,uint32_t hi,uint32_t shift) {
    uint64_t n=t7_end(s,f)-f;
    for(uint64_t i=0;i<n;i+=4) {
        uint32_t a=t7_word(s->k,f+i),b=t7_word(d->k,g+i);
        if((a&0x7c000000)==0x14000000) {
            uint64_t x=t7_branch(a,f+i),y=t7_branch(b,g+i);
            if(x<f || x>=f+n)t7_learn(t7_calls,&t7_ncalls,x,y);
        } else if(t7_is_adrp(a)) {
            uint64_t p,q,x=t7_pageref(s->k,f+i,f+n,&p),y=t7_pageref(d->k,g+i,g+n,&q);
            if(x && y && p-f==q-g)t7_learn(t7_data,&t7_ndata,x,y);
        } else if(i+4<n && t7_is_const(a,t7_word(s->k,f+i+4))) {
            uint32_t x=t7_const(a,t7_word(s->k,f+i+4)),y=t7_const(b,t7_word(d->k,g+i+4));
            if(x>=lo && x<hi && y!=x+shift)t7_fail("object fields moved unevenly",f+i);
        }
    }
}

/* Instance size an image registers for a class (OSMetaClass constructor). */
static uint32_t t7_class_size(struct t7_image *m,const char *name) {
    uint32_t size=0;
    for(uint64_t pc=m->text;pc+32<=m->text_end;pc+=4) {
        uint32_t w=t7_word(m->k,pc);uint64_t second;
        if(!t7_is_adrp(w) || (w&31)!=1)continue;
        uint64_t at=t7_pageref(m->k,pc,m->text_end,&second);
        int64_t fo=at?vm_to_fileoff(m->k,at):-1;
        if(fo<0 || strncmp((char *)m->k->data+fo,name,strlen(name)+1))continue;
        for(uint64_t t=second+4;t<second+24 && t+8<=m->text_end;t+=4) {
            uint32_t a=t7_word(m->k,t),b=t7_word(m->k,t+4);
            if(!t7_is_const(a,b) || (a&31)!=3)continue;
            if(size && size!=t7_const(a,b))t7_fail("conflicting class sizes",pc);
            size=t7_const(a,b);break;
        }
    }
    if(!size){fprintf(stderr,"--t7001: cannot find the size of %s\n",name);exit(1);}
    return size;
}

static uint32_t t7_enc_adrp(unsigned rd,uint64_t pc,uint64_t to) {
    int64_t d=(int64_t)((to&~0xfffULL)-(pc&~0xfffULL))>>12;
    if(d<-(1LL<<20) || d>=1LL<<20)t7_fail("page out of range",to);
    return 0x90000000U|(uint32_t)(d&3)<<29|(uint32_t)(d>>2&0x7ffff)<<5|rd;
}
/* The load within reach of an address in register r that goes through it. */
static uint64_t t7_method_load(struct kernel *k,uint64_t from,uint64_t end,unsigned r) {
    for(uint64_t t=from;t<end && t<from+12;t+=4) {
        uint32_t w=t7_word(k,t);
        if(t7_is_ldrx(w) && (w>>5&31)==r)return (w>>10&0xfff)<2?0:t;
    }
    return 0;
}
static uint32_t t7_enc_mov(unsigned rd,unsigned rn) { return 0xaa0003e0U|rn<<16|rd; }
static uint32_t t7_enc_branch(uint32_t op,uint64_t pc,uint64_t to) {
    int64_t d=((int64_t)to-(int64_t)pc)>>2;
    if(d<-(1LL<<25) || d>=1LL<<25)t7_fail("branch out of range",to);
    return (op&0xfc000000)|((uint32_t)d&0x3ffffff);
}

static void port_t7001_pmgr(struct kernel *src,struct kernel *dst) {
    static struct t7_image s,d,sb,db;
    t7_open(&s,src,T7001_PMGR_ID);t7_open(&d,dst,T7000_PMGR_ID);
    t7_open(&sb,src,"com.apple.driver.ApplePMGR");t7_open(&db,dst,"com.apple.driver.ApplePMGR");
    printf("\n--- Porting AppleT7001PMGR methods into the receiver's AppleT7000PMGR ---\n");

    uint32_t s_base=t7_class_size(&sb,"ApplePMGR"),d_base=t7_class_size(&db,"ApplePMGR");
    uint32_t s_7000=t7_class_size(&s,"AppleT7000PMGR"),d_7000=t7_class_size(&d,"AppleT7000PMGR");
    uint32_t s_7001=t7_class_size(&s,"AppleT7001PMGR");
    uint32_t shift=d_base-s_base,extra=s_7001-s_7000;
    if(d_base<s_base || d_7000-s_7000!=shift || s_7001<=s_7000 || extra>0x100)
        t7_fail("unexpected PMGR class sizes",d_7000);
    printf("  ApplePMGR %x -> %x; T7001 adds %x bytes\n",s_base,d_base,extra);

    /* The donor kext holds both classes, the receiver only AppleT7000PMGR. */
    uint64_t svt[2]={0},dvt=0,none=0,at=s.dconst;unsigned sn[2],dn;
    sn[0]=t7_vtable(&s,&at,&svt[0]);sn[1]=t7_vtable(&s,&at,&svt[1]);
    if(!sn[0] || sn[0]!=sn[1] || t7_vtable(&s,&at,&none))t7_fail("unexpected donor vtables",s.dconst);
    at=d.dconst;dn=t7_vtable(&d,&at,&dvt);
    if(!dn || t7_vtable(&d,&at,&none))t7_fail("unexpected receiver vtables",d.dconst);
    unsigned votes[2]={0};
    for(int v=0;v<2;v++)for(unsigned i=0;i<sn[v];i++) {
        uint64_t f=t7_slot(&s,svt[v],i);
        if(t7_intext(&s,f) && t7_pair(&s,f,&d,dvt,dn)>=0)votes[v]++;
    }
    int base=votes[0]>votes[1]?0:1;
    if(votes[base]<12 || votes[0]==votes[1])t7_fail("cannot tell the donor classes apart",svt[0]);
    uint64_t v0=svt[base],v1=svt[!base];unsigned n=sn[0];

    int slotmap[T7001_MAXSLOT],last=-1;unsigned paired=0;
    t7_ncalls=t7_ndata=0;
    for(unsigned i=0;i<n;i++) {
        uint64_t f=t7_slot(&s,v0,i);
        slotmap[i]=t7_intext(&s,f)?t7_pair(&s,f,&d,dvt,dn):-1;
        if(slotmap[i]<0)continue;
        if(slotmap[i]<=last)t7_fail("virtual methods were reordered",f);
        last=slotmap[i];paired++;
        t7_study(&s,f,&d,t7_slot(&d,dvt,(unsigned)slotmap[i]),s_base,s_7000,shift);
    }
    printf("  %u AppleT7000PMGR methods paired, %u call and %u data references learned\n",paired,t7_ncalls,t7_ndata);

    /* Real overrides: skip destructors, getMetaClass and the inline methods
     * the compiler emitted again, unchanged, for the subclass. */
    unsigned over[64],nover=0;uint64_t lo=~0ULL,hi=0;
    for(unsigned i=2;i<n;i++) {
        uint64_t f=t7_slot(&s,v1,i),g=t7_slot(&s,v0,i);
        if(f==g || i==7)continue;
        if(!t7_intext(&s,f))t7_fail("override outside the donor kext",f);
        if(t7_intext(&s,g) && t7_end(&s,f)-f==t7_end(&s,g)-g && t7_same(&s,f,&s,g) &&
           t7_end(&s,f)-f<=0x30)continue;
        if(slotmap[i]<0)t7_fail("cannot place override",f);
        if(nover==64)t7_fail("too many overrides",f);
        over[nover++]=i;
        if(f<lo)lo=f;
        if(t7_end(&s,f)>hi)hi=t7_end(&s,f);
    }
    if(!nover || hi-lo>0x2000)t7_fail("unexpected override layout",lo);

    /* Code then strings, in the zero padding behind the receiver kext. */
    uint64_t cave=(d.text_end+15)&~15ULL,len=hi-lo,str=cave+len,room=0;
    while(room<0x4000 && vm_to_fileoff(dst,cave+room)>=0 && !*t7_at(dst,cave+room,1))room++;
    uint32_t *code=malloc(len);if(!code)exit(1);
    memcpy(code,t7_at(src,lo,len),len);
    char pool[256];size_t npool=0;unsigned direct=0,asserts=0,supers=0;
    for(uint64_t i=0;i<len;i+=4) {
        uint64_t pc=lo+i,out=cave+i;uint32_t w=read32((uint8_t *)code+i);
        #define PUT(o,v) write32((uint8_t *)code+(o),(v))
        if((w&0x7c000000)==0x14000000) {
            uint64_t to=t7_branch(w,pc),now=0;
            if(to>=lo && to<hi)continue;
            now=t7_known(t7_calls,t7_ncalls,to);
            if(!now && t7_intext(&s,to)) {
                uint32_t a=t7_word(src,to),b=t7_word(src,to+4),c=t7_word(src,to+8);
                if(t7_is_adrp(a) && t7_is_ldrx(b) && c==0xd61f0200) { /* stub: br x16 */
                    uint64_t real=u64(t7_at(src,t7_adrp(a,to)+(b>>10&0xfff)*8ULL,8));
                    now=named_symbol(src,dst,real);
                    if(!now)now=resolve_private(src,dst,real,0);
                    if(!now)t7_fail("unresolved call",real);
                    printf("  call %llx -> %llx\n",(unsigned long long)real,(unsigned long long)now);direct++;
                } else if((w>>31) && (a&0xff8003ff)==0xd10003ff && to>=hi) {
                    /* Cold block: builds a panic message and does not return. */
                    PUT(i,T7001_ASSERT_BRK);asserts++;continue;
                }
            }
            if(!now)t7_fail("unresolved branch",pc);
            PUT(i,t7_enc_branch(w,out,now));
        } else if(t7_is_adrp(w)) {
            uint64_t second=0,to=t7_pageref(src,pc,hi,&second),now=0;
            if(!to)t7_fail("unpaired page reference",pc);
            uint32_t v=t7_word(src,second);bool table=false;
            if(t7_is_add(v) && to==v0-16) {
                /* super::method(). Its slot is about to point at this very
                 * override, so take the original method's address instead. */
                uint64_t t=t7_method_load(src,second+4,hi,v&31);
                uint32_t l=t?t7_word(src,t):0;unsigned old=(l>>10&0xfff)-2;
                if(!t || old>=n || slotmap[old]<0)t7_fail("unknown superclass method",pc);
                now=t7_slot(&d,dvt,(unsigned)slotmap[old]);
                PUT(t-lo,t7_enc_mov(l&31,v&31));supers++;
            } else if(t7_is_add(v)) {
                int64_t fo=vm_to_fileoff(src,to);size_t z=fo<0?0:strnlen((char *)src->data+fo,64);
                if(!z || z==64 || npool+z+1>sizeof(pool))t7_fail("unexpected data reference",to);
                for(size_t q=0;q<z;q++)if(src->data[fo+q]<32 || src->data[fo+q]>126)t7_fail("unexpected data reference",to);
                memcpy(pool+npool,src->data+fo,z+1);now=str+npool;npool+=z+1;
            } else { /* import slot: only the superclass vtable is used here */
                now=t7_known(t7_data,t7_ndata,to);table=true;
                if(!now)t7_fail("unresolved import",to);
            }
            PUT(i,t7_enc_adrp(w&31,out,now));
            uint64_t so=second-lo;uint32_t imm=(uint32_t)(now&0xfff);
            if(t7_is_ldrx(v)){if(imm&7)t7_fail("misaligned import",now);imm/=8;}
            PUT(so,(v&~0x3ffc00U)|imm<<10);
            if(table) { /* the next load through it selects a virtual method */
                uint64_t t=t7_method_load(src,second+4,hi,v&31);
                if(!t)t7_fail("unexpected vtable use",pc);
                uint32_t l=t7_word(src,t);
                unsigned old=(l>>10&0xfff)-2;
                if(old>=n || slotmap[old]<0)t7_fail("unknown virtual method",t);
                PUT(t-lo,(l&~0x3ffc00U)|(uint32_t)(slotmap[old]+2)<<10);
            }
        } else if(i+4<len && t7_is_const(w,t7_word(src,pc+4))) {
            uint32_t v=t7_const(w,t7_word(src,pc+4));
            if(v>=s_base && v<s_7001) {
                v+=shift;
                PUT(i,(w&~0x1fffe0U)|(v&0xffff)<<5);
                PUT(i+4,(t7_word(src,pc+4)&~0x1fffe0U)|(v>>16)<<5);
            } else if(v>=0x30000 && v<s_base)t7_fail("uses a base-class field",pc);
        } else if((w&0x1f000000)==0x10000000 || (w&0x3b000000)==0x18000000)
            t7_fail("unsupported PC-relative instruction",pc);
        #undef PUT
    }
    if(room<len+npool)t7_fail("no room behind AppleT7000PMGR",cave);
    memcpy(t7_at(dst,cave,len),code,len);free(code);
    memcpy(t7_at(dst,str,npool),pool,npool);

    /* AppleT7000PMGR code that names its own class's method explicitly also
     * loads it from this table. It must keep reaching the original too. */
    unsigned kept=0;
    for(uint64_t pc=d.text;pc<d.text_end;pc+=4) {
        uint64_t second=0;uint32_t a=t7_word(dst,pc);
        if(!t7_is_adrp(a) || t7_pageref(dst,pc,d.text_end,&second)!=dvt-16)continue;
        uint32_t v=t7_word(dst,second);
        uint64_t t=t7_is_add(v)?t7_method_load(dst,second+4,d.text_end,v&31):0;
        if(!t)t7_fail("unexpected receiver vtable use",pc);
        uint32_t l=t7_word(dst,t);unsigned slot=(l>>10&0xfff)-2;
        for(unsigned i=0;i<nover;i++)if((unsigned)slotmap[over[i]]==slot) {
            uint64_t f=t7_slot(&d,dvt,slot);
            write32(t7_at(dst,pc,4),t7_enc_adrp(a&31,pc,f));
            write32(t7_at(dst,second,4),(v&~0x3ffc00U)|(uint32_t)(f&0xfff)<<10);
            write32(t7_at(dst,t,4),t7_enc_mov(l&31,v&31));kept++;break;
        }
    }

    /* These slots already hold pointers, so they are already in the KASLR table. */
    for(unsigned i=0;i<nover;i++) {
        uint64_t f=t7_slot(&s,v1,over[i])-lo+cave,slot=dvt+(unsigned)slotmap[over[i]]*8ULL;
        printf("  vtable +%x: %llx -> %llx\n",(unsigned)slotmap[over[i]]*8,
               (unsigned long long)u64(t7_at(dst,slot,8)),(unsigned long long)f);
        memcpy(t7_at(dst,slot,8),&f,8);
    }

    /* Grow every record of the instance size: constructors, new, delete... */
    unsigned grown=0,views=0;
    for(uint64_t pc=d.text;pc+8<=d.text_end;pc+=4) {
        uint32_t a=t7_word(dst,pc),b=t7_word(dst,pc+4);
        if(!t7_is_const(a,b) || t7_const(a,b)!=d_7000)continue;
        uint32_t v=d_7000+extra;
        write32(t7_at(dst,pc,4),(a&~0x1fffe0U)|(v&0xffff)<<5);
        write32(t7_at(dst,pc+4,4),(b&~0x1fffe0U)|(v>>16)<<5);grown++;
    }
    /* ...and its kalloc_type view: { ..., signature, u32 flags, u32 size, ... } */
    for(uint64_t a=d.dconst;a+4<=d.dconst_end;a+=4)
        if(read32(t7_at(dst,a,4))==d_7000){write32(t7_at(dst,a,4),d_7000+extra);views++;}
    if(grown<3 || views!=1)t7_fail("unexpected instance size records",d.text);

    uint64_t po,ps;char *xml=find_prelink_info(dst,&po,&ps);
    char *match=xml?strstr(xml,">pmgr1,t7000<"):NULL;
    if(!match || strstr(match+1,">pmgr1,t7000<"))t7_fail("unexpected PMGR personality",po);
    memcpy(match,">pmgr1,t7001<",13);
    printf("  %u methods, %llu bytes at %llx (%u resolved calls, %u super calls, %u assertions); %u receiver self-calls kept; instance %x -> %x\n",
           nover,(unsigned long long)(len+npool),(unsigned long long)cave,direct,supers,asserts,kept,d_7000,d_7000+extra);
}
