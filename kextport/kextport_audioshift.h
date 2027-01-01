/*
 * Audio vtable shift (IOAudio2Device of Darwin 23.4).
 *
 * 17.4 inserted three virtual methods in the middle of IOAudio2Device.  The
 * mini 4's codec, amp and bus classes derive from it, so with their donor
 * layout IOAudio2Family calls the wrong methods on them.  As for the HID
 * classes (kextport_hidshift.h) their tables have to follow the receiver, but
 * these drivers also make hundreds of virtual calls on other classes that use
 * the same slot numbers, so a call cannot be renumbered by its offset alone.
 *
 * Instead each shifted table says so itself: the RTTI word in its header
 * (vtable-8; always zero, kernel code is built without RTTI) holds the shift in
 * bytes.  Every virtual call of the donor kexts that uses one of the moved slot
 * numbers loads its method through a stub that adds this word:
 *
 *      ldr  xT,[xV,#slot]   ->   b    stub
 *                                stub: ldur x17,[xV,#-8]
 *                                      add  x17,xV,x17
 *                                      ldr  xT,[x17,#slot]
 *                                      b    back
 *
 * x17 may be overwritten because a call follows; that it holds nothing still
 * needed is checked at each site.  Calls through a table known at build time (super calls) are
 * renumbered in place.
 *
 * The insertion is only known after the first kext was relocated, and the
 * tables need room, so the pass is then repeated once with AUDIOSHIFT_ENV set:
 * plan_readonly() keeps room after each table and check_vtable() compares the
 * moved methods at their new index.  When the receiver has the donor's layout
 * nothing is repeated or changed.
 *
 * Included by kextport-tvos.c after kextport_hidshift.h.
 */
#ifndef KEXTPORT_AUDIOSHIFT_H
#define KEXTPORT_AUDIOSHIFT_H

static _Noreturn void as_fail(const char *what,uint64_t at) {
    fprintf(stderr,"Audio shift: %s (%llx)\n",what,(unsigned long long)at);exit(1);
}
static uint64_t as_src(struct kernel *k,uint64_t vm) {
    int64_t f=vm_to_fileoff(k,vm);
    if(f<0 || k->len-(uint64_t)f<8)as_fail("address not in the kernel",vm);
    return u64(k->data+f);
}
/* Donor tables in [lo,hi) that derive from the shifted base: at least three of
 * the base's moved methods are inherited at their index.  Those are private to
 * the base's kext, so any other table has none. */
static unsigned audio_shift_tables(struct kernel *src,uint64_t lo,uint64_t hi,struct audio_table *t) {
    unsigned nt=0,ins=audio_shift.first,slots=audio_shift.slots;
    for(uint64_t a=lo;a+(slots+3)*8ULL<=hi;a+=8) {
        if(as_src(src,a) || as_src(src,a+8) || !as_src(src,a+16))continue;
        unsigned n=0,same=0;
        while(a+(n+3)*8ULL<=hi && as_src(src,a+(n+2)*8ULL))n++;
        if(n<slots)continue;
        for(unsigned s=ins;s<slots;s++)
            if(as_src(src,a+(s+2)*8ULL)==as_src(src,audio_shift.src+(s+2)*8ULL))same++;
        if(!same)continue;
        if(same<3)as_fail("unclear whether this vtable is an IOAudio2Device",a);
        if(nt==AUDIOSHIFT_TABLES)as_fail("too many vtables",a);
        t[nt++]=(struct audio_table){a+16,n};
    }
    return nt;
}

static unsigned as_length(struct kernel *k,uint64_t fn) {
    int64_t f=vm_to_fileoff(k,fn);unsigned n=0;
    if(f<0)as_fail("method not in the kernel",fn);
    while(n<4096 && (uint64_t)f+(n+1)*4ULL<=k->len && u32(k->data+f+n*4)!=0xd65f03c0)n++;
    return n;
}
/* Class name of a donor vtable, through its getMetaClass method. */
static const char *as_class(struct kernel *src,uint64_t table) {
    struct dependency *dep=dependency_for(table);
    uint64_t get=as_src(src,table+(2+7)*8);
    if(!dep)return NULL;
    struct code_image *c=&dep->code[0];
    if(get<c->base || get-c->base>=c->count*4)return NULL;
    size_t i=(get-c->base)/4;const char *name=NULL;
    if(i+2>=c->count || !pagepair(c->raw[i],c->raw[i+1]) || c->raw[i+2]!=0xd65f03c0)return NULL;
    metaclass_scan(src,c,NULL,pair_target(c,i),&name);
    return name;
}
/* Where the receiver's IOAudio2Device grew.  A slot whose method was matched
 * independently decides which side of the insertion it is on; between the last
 * unmoved and the first moved one, the methods' lengths must leave exactly one
 * possible position. */
static bool audio_shift_find(struct kernel *src,struct kernel *dst,struct audio_shift *r) {
    for(unsigned i=0;i<nvtable_growth;i++) {
        const struct vtable_growth *g=&vtable_growth[i];const char *name=as_class(src,g->src);
        if(!name || strcmp(name,"IOAudio2Device"))continue;
        unsigned n=g->slots,by=0,lo=0,hi=n;
        while(as_src(dst,g->dst+(n+by+2)*8ULL))by++;
        for(unsigned s=0;s<n;s++) {
            uint64_t v=as_src(src,g->src+(s+2)*8ULL),m=named_symbol(src,dst,v);
            if(!m)m=match_code(v);
            if(!m)continue;
            bool here=m==as_src(dst,g->dst+(s+2)*8ULL),moved=m==as_src(dst,g->dst+(s+by+2)*8ULL);
            if(here==moved)continue; /* matched to something else, or no evidence */
            if(here)lo=s+1;
            if(moved && hi==n)hi=s;
        }
        if(lo>hi)as_fail("IOAudio2Device changed in an unknown way",g->src);
        unsigned found=0,at=0;
        for(unsigned p=lo;p<=hi;p++) {
            bool fits=true;
            for(unsigned s=lo;s<hi && fits;s++)
                fits=as_length(src,as_src(src,g->src+(s+2)*8ULL))==as_length(dst,as_src(dst,g->dst+(s+(s>=p?by:0)+2)*8ULL));
            if(fits){found++;at=p;}
        }
        if(found!=1)as_fail("cannot tell where IOAudio2Device's new methods are",g->src);
        if(!by || by>AUDIOSHIFT_BY)as_fail("unsupported number of new IOAudio2Device methods",by);
        *r=(struct audio_shift){g->src,g->dst,at,by,n};
        return true;
    }
    return false;
}
static void audio_shift_load(void) {
    const char *s=getenv(AUDIOSHIFT_ENV);unsigned long long a,b;unsigned f,by,n;
    if(!s)return;
    if(sscanf(s,"%llx,%llx,%u,%u,%u",&a,&b,&f,&by,&n)!=5 || !by || by>AUDIOSHIFT_BY || f>=n)as_fail("bad " AUDIOSHIFT_ENV,0);
    audio_shift=(struct audio_shift){a,b,f,by,n};
}
/* After every kext was relocated without a shift: repeat the pass if one is due. */
static void audio_shift_check(struct kernel *src,struct kernel *dst) {
    struct audio_shift r;char value[96];
    if(audio_shift.by || !audio_shift_find(src,dst,&r))return;
    printf("\nIOAudio2Device has %u new methods at slot %u of %u: repeating this pass with shifted audio classes\n",r.by,r.first,r.slots);
    fflush(stdout);
    snprintf(value,sizeof(value),"%llx,%llx,%u,%u,%u",(unsigned long long)r.src,(unsigned long long)r.dst,r.first,r.by,r.slots);
    if(!setenv(AUDIOSHIFT_ENV,value,1))execv(pass_argv[0],pass_argv);
    perror("repeat pass");exit(1);
}

struct as_kext { struct kernel *src;struct kext_info *ki;struct placement *pl;struct seg_info *te,*dc;uint32_t *w;size_t n; };
static void as_open(struct as_kext *x,struct kernel *src,struct kext_info *ki,struct placement *pl) {
    *x=(struct as_kext){.src=src,.ki=ki,.pl=pl};
    for(int i=0;i<ki->nseg;i++) {
        if(!strcmp(ki->segs[i].name,"__TEXT_EXEC"))x->te=&ki->segs[i];
        if(!strcmp(ki->segs[i].name,"__DATA_CONST"))x->dc=&ki->segs[i];
    }
    if(!x->te || !x->dc)as_fail("unsupported kext layout",ki->load_addr);
    int64_t f=vm_to_fileoff(src,x->te->vmaddr);
    if(f<0 || x->te->filesize>src->len-(uint64_t)f)as_fail("truncated kext",x->te->vmaddr);
    x->n=x->te->filesize/4;x->w=malloc(x->n*4+4);
    if(!x->w){perror("malloc");exit(1);}
    memcpy(x->w,src->data+f,x->n*4);
}
/* The donor instruction at index i, in the output. */
static uint8_t *as_code(uint8_t *out,struct as_kext *x,size_t i,uint64_t *vm) {
    uint64_t f=x->pl->texec_fo+i*4;*vm=x->pl->texec_vm+i*4;
    if(x->pl->nchunks>1) {
        struct exec_chunk *c=chunk_for(x->pl,i*4);
        if(!c)as_fail("instruction was not placed",x->te->vmaddr+i*4);
        f=c->out_fo+i*4-c->donor_off;*vm=c->out_vm+i*4-c->donor_off;
    }
    if(u32(out+f)!=x->w[i])as_fail("call was already changed",x->te->vmaddr+i*4);
    return out+f;
}
/* What the base register of "ldr xT,[xV,#slot]" at i is.  With *table: a
 * vtable header known at build time. */
enum as_base { AS_UNKNOWN, AS_GLOBAL, AS_OBJECT, AS_TABLE };
static bool as_define(struct as_kext *x,size_t i,unsigned r,size_t *at) {
    for(size_t b=1;b<=24 && b<=i;b++)if(writes_register(x->w[i-b],r)){*at=i-b;return true;}
    return false;
}
static uint64_t as_page(struct as_kext *x,size_t i) {
    uint32_t a=x->w[i];
    return ((x->te->vmaddr+i*4)&~4095ULL)+(uint64_t)(sx(((a>>5&0x7ffff)<<2)|(a>>29&3),21)*4096);
}
static enum as_base as_classify(struct as_kext *x,size_t i,uint64_t *table) {
    size_t d,e;uint32_t p;
    if(!as_define(x,i,x->w[i]>>5&31,&d)) {
        /* The object may also be stepped over: ldr xV,[obj],#size. */
        for(size_t b=1;b<=4 && b<=i;b++)
            if((x->w[i-b]&0xffe00c1f)==(0xf8400400|(x->w[i]>>5&31)))return AS_OBJECT;
        return AS_UNKNOWN;
    }
    p=x->w[d];
    if((p&0x9f000000)==0x90000000)return AS_GLOBAL;               /* global or import slot */
    if((p&0xffe00c00)==0xf8400400)return AS_OBJECT;               /* ldr xV,[obj],#size */
    bool add=(p&0xffc00000)==0x91000000,load=(p&0xffc00000)==0xf9400000;
    if(!add && !load)return AS_UNKNOWN;
    uint64_t im=p>>10&0xfff;
    if(as_define(x,d,p>>5&31,&e) && (x->w[e]&0x9f000000)==0x90000000) {
        uint64_t at=as_page(x,e)+(add?im:im*8);
        *table=add?at:as_src(x->src,at);
        return AS_TABLE;
    }
    return load && !im?AS_OBJECT:AS_UNKNOWN;
}
static bool as_reads(uint32_t w,unsigned r) {
    bool d=(w&31)==r,n=(w>>5&31)==r,a=(w>>10&31)==r,m=(w>>16&31)==r;
    switch(w>>25&15) {
    case 8: case 9:                                               /* immediate operand */
        if((w&0x1f000000)==0x10000000)return false;               /* adr, adrp */
        if((w&0x1f800000)==0x12800000)return (w>>29&3)==3 && d;   /* movz, movn; movk */
        return n || ((w&0x1f800000)==0x13000000 && (w>>29&3)==1 && d) || ((w&0x1f800000)==0x13800000 && m);
    case 4: case 6: case 12: case 14: {                           /* load, store */
        bool simd=w&0x04000000;
        if((w&0x3b000000)==0x18000000)return false;               /* literal */
        if((w&0x3a000000)==0x28000000)return n || (!simd && !(w&0x00400000) && (d || a));
        if((w&0x3f000000)==0x08000000)return n || d || a || m;    /* exclusive */
        if((w&0x3b200c00)==0x38200800 && m)return true;           /* register offset */
        if((w&0x3b200c00)==0x38200000 && m)return true;           /* atomic */
        return n || (!simd && !(w>>22&3) && d);
    }
    case 5: case 13:                                              /* register operands */
        return n || m || ((w&0x1f000000)==0x1b000000 && a);
    case 7: case 15: return n;                                    /* fp, simd */
    default: return n || d;                                       /* system */
    }
}
/* Nothing reads r from i on before it is written or a call discards it. */
static bool as_dead(struct as_kext *x,size_t i,unsigned r,unsigned *budget) {
    for(;i<x->n && *budget;i++) {
        uint32_t w=x->w[i];int64_t to=0;--*budget;
        if((w&0xfc000000)==0x94000000 || w==0xd65f03c0)return true;                    /* bl, ret */
        if((w&0xffdffc1f)==0xd61f0000)return (w>>5&31)!=r;                             /* br, blr */
        if((w&0xfc000000)==0x14000000){i=(size_t)((int64_t)i+sx(w&0x3ffffff,26))-1;continue;}
        if((w&0xff000010)==0x54000000)to=sx(w>>5&0x7ffff,19);
        else if((w&0x7e000000)==0x34000000){if((w&31)==r)return false;to=sx(w>>5&0x7ffff,19);}
        else if((w&0x7e000000)==0x36000000){if((w&31)==r)return false;to=sx(w>>5&0x3fff,14);}
        if(to){if(!as_dead(x,(size_t)((int64_t)i+to),r,budget))return false;continue;}
        if(as_reads(w,r))return false;
        if(writes_register(w,r))return true;
    }
    return false;
}
/* Output address of a slot; slot -1 is the RTTI word. */
static uint8_t *as_slot(uint8_t *out,struct as_kext *x,const struct audio_table *t,int s,uint64_t *vm) {
    struct placement *pl=x->pl;uint64_t v=pl->dconst_vm+(t->vm-x->dc->vmaddr),f=pl->dconst_fo+(t->vm-x->dc->vmaddr);
    const struct ro_page *r=NULL;
    for(unsigned i=0;i<pl->nro && !r;i++)if(t->vm-16>=pl->ro[i].lo && t->vm<pl->ro[i].hi)r=&pl->ro[i];
    if(!r || t->vm+(uint64_t)(s+1)*8>r->hi+r->room || !ro_location(pl,t->vm,8,&v,&f))as_fail("no room for a vtable slot",t->vm);
    *vm=v+(uint64_t)((int64_t)s*8);return out+f+(int64_t)s*8;
}
static void as_branch(uint8_t *at,uint64_t from,uint64_t to) {
    int64_t d=(int64_t)(to-from);
    if(d<-(1LL<<27) || d>=(1LL<<27) || (d&3))as_fail("stub out of branch range",from);
    write32(at,0x14000000|((uint32_t)(d>>2)&0x3ffffff));
}

/* Returns the number of KASLR offsets written to new_offsets. */
static int shift_audio_vtables(uint8_t *out,struct kernel *src,struct kernel *dst,struct as_kext *x,unsigned nx,
                               struct gap *te_gaps,int n_te,uint64_t *used,int nused,uint64_t kaslr_base,uint32_t *new_offsets) {
    unsigned ins=audio_shift.first,by=audio_shift.by,nt=0,most=audio_shift.slots,owner[AUDIOSHIFT_TABLES];
    struct audio_table t[AUDIOSHIFT_TABLES];
    /* The receiver's base must be what the pass was planned for. */
    for(unsigned s=0;s<audio_shift.slots+by;s++)
        if(!as_src(dst,audio_shift.dst+(s+2)*8ULL))as_fail("IOAudio2Device is not as planned",audio_shift.dst);
    if(as_src(dst,audio_shift.dst+(audio_shift.slots+by+2)*8ULL))as_fail("IOAudio2Device is not as planned",audio_shift.dst);
    for(unsigned k=0;k<nx;k++) {
        struct audio_table found[AUDIOSHIFT_TABLES];
        unsigned n=audio_shift_tables(src,x[k].dc->vmaddr,x[k].dc->vmaddr+x[k].dc->filesize,found);
        for(unsigned i=0;i<n;i++) {
            if(nt==AUDIOSHIFT_TABLES)as_fail("too many vtables",found[i].vm);
            owner[nt]=k;t[nt++]=found[i];
            if(found[i].slots>most)most=found[i].slots;
        }
    }
    if(!nt)as_fail("no IOAudio2Device classes found",audio_shift.src);

    /* 1. Calls.  Count first, so that the stubs get one block. */
    unsigned calls=0,supers=0;struct gap *g=NULL;uint64_t vm;
    for(int write=0;write<2;write++) {
        unsigned at=0;
        for(unsigned k=0;k<nx;k++)for(size_t i=0;i<x[k].n;i++) {
            uint32_t w=x[k].w[i];uint64_t pc=x[k].te->vmaddr+i*4,table=0;
            if((w&0xffc00000)!=0xf9400000 || (w>>5&31)==31)continue;
            unsigned off=(w>>10&0xfff)*8;
            if(off<ins*8 || off>=(most+2)*8)continue;
            enum as_base kind=as_classify(&x[k],i,&table);
            if(kind==AS_GLOBAL)continue;
            if(kind==AS_UNKNOWN)as_fail("cannot tell what this load reads",pc);
            if(kind==AS_TABLE) {
                bool ours=table==audio_shift.src;unsigned slots=audio_shift.slots;
                for(unsigned j=0;j<nt && !ours;j++)if(table==t[j].vm-16){ours=true;slots=t[j].slots;}
                if(!ours || off<(ins+2)*8)continue;
                if(off>=(slots+2)*8)as_fail("super call past the end of its vtable",pc);
                if(write){uint8_t *p=as_code(out,&x[k],i,&vm);write32(p,w+(by<<10));supers++;}
                continue;
            }
            if(off>=most*8)continue;
            unsigned budget=256;
            if(!write && !as_dead(&x[k],i+1,17,&budget))as_fail("x17 may be in use",pc);
            if(write) {
                uint64_t s=g->vmaddr+at*16ULL;uint8_t *p=as_code(out,&x[k],i,&vm),*q=out+g->fileoff+at*16ULL;
                for(unsigned b=0;b<16;b++)if(q[b])as_fail("stub space is in use",s);
                write32(q,0xf85f8011|(w&0x3e0));
                write32(q+4,0x8b110011|(w&0x3e0));
                write32(q+8,(w&~0x3e0u)|17<<5);
                as_branch(q+12,s+12,vm+4);
                as_branch(p,vm,s);
            }
            at++;
        }
        if(write)break;
        calls=at;
        g=find_best_gap(te_gaps,n_te,calls*16ULL+16,used,nused);
        if(!g)as_fail("no executable space for the call stubs",calls*16ULL);
    }

    /* 2. Tables. */
    int added=0;
    for(unsigned i=0;i<nt;i++) {
        struct as_kext *k=&x[owner[i]];unsigned n=t[i].slots;
        for(unsigned s=n;s<n+by+1;s++)
            if(u64(as_slot(out,k,&t[i],(int)s,&vm)))as_fail("no free slot after the vtable",t[i].vm);
        for(unsigned s=n+by;s-->ins+by;) {
            uint64_t v=u64(as_slot(out,k,&t[i],(int)(s-by),&vm)),base=0;
            if(s-by<audio_shift.slots && as_src(src,t[i].vm+(s-by)*8ULL)==as_src(src,audio_shift.src+(s-by+2)*8ULL))
                base=as_src(dst,audio_shift.dst+(s+2)*8ULL);
            if(base && base!=v)as_fail("inherited method was bound to another one",t[i].vm+(s-by)*8ULL);
            memcpy(as_slot(out,k,&t[i],(int)s,&vm),&v,8);
            if(s>=n)new_offsets[added++]=(uint32_t)(vm-kaslr_base);
        }
        for(unsigned s=ins;s<ins+by;s++) {
            uint64_t v=as_src(dst,audio_shift.dst+(s+2)*8ULL);
            memcpy(as_slot(out,k,&t[i],(int)s,&vm),&v,8);
        }
        uint8_t *tag=as_slot(out,k,&t[i],-1,&vm);uint64_t shift=by*8ULL;
        if(u64(tag))as_fail("vtable header is in use",t[i].vm);
        memcpy(tag,&shift,8);
    }
    printf("\nAudio vtables: %u tables shifted at slot %u (+%x) by %u, %u calls through stubs at %llx, %u super calls adjusted\n",
           nt,ins,ins*8,by,calls,(unsigned long long)g->vmaddr,supers);
    return added;
}

#endif
