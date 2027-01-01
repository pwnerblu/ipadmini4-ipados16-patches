/* Touch ID needs the iPadOS 15 SEP, but AppleSEPKeyStore in Darwin 22 and later
 * sends SEP command 15 (rewrap a file key, i.e. change its protection class) in
 * message version 3. The 15.x SEP only knows versions up to 2 and answers -13
 * (e007c00d, message cannot be decoded). --biometric therefore makes the
 * receiver's own command 15 sender build the version 2 message. The receiver's
 * encoder still supports version 2, so only the sender changes.
 *
 * Message layouts, as offsets in the sender's stack structure:
 *   field            v3       v2
 *   version          50       50
 *   operation        58       58
 *   extra blob 1     60,68    -
 *   other inputs     70..bc   60..ac
 *   extra blob 2     c0,c8    -
 *   last input       d0,d8    b0,b8
 *   outputs          e0..ec   c0..cc
 * Both layouts are checked against the encoders before anything is changed.
 * Only the cross-volume rewrap that is new in version 3 (operation 0x400) fills
 * the extra blobs. The old SEP has no such operation, so the sender returns
 * "unsupported" for it instead of sending it with those blobs missing. */
#define AKS_KEXT "com.apple.driver.AppleSEPKeyStore"
#define AKS_REWRAP 15u
#define AKS_VERSION 0x50u
#define AKS_INPUTS_V2 0xc0u  /* end of the version 2 inputs */
#define AKS_SIZE_V2 0xd0u
#define AKS_SIZE_V3 0xf0u
#define AKS_UNSUPPORTED 12u  /* -12: kIOReturnUnsupportedMode in the kext's error table */
#define AKS_NOP 0xd503201fu

struct aks_side {
    struct kext_info ki;
    struct code_image code;
    uint32_t size,version;      /* command 15 descriptor */
    uint64_t encoder;
    size_t first,store,call,end; /* sender: start, version store, blr, end */
    uint32_t frame;             /* sp offset of the message */
};

static void aks_fail(const char *what) {
    fprintf(stderr,"AppleSEPKeyStore rewrap protocol: %s\n",what);exit(1);
}
static bool aks_function_start(uint32_t w) {
    return (w&0xffc003ff)==0xd10003ff || (w&0xffc07fff)==0xa9807bfd || w==0xd503237f;
}
/* The command table is an array of {number, size, newest version, encoder, ...}
 * in command order; its stride differs between releases. */
static void aks_descriptor(struct kernel *k,struct aks_side *a) {
    unsigned found=0;
    for(int s=0;s<a->ki.nseg;s++) {
        const struct seg_info *seg=&a->ki.segs[s];
        if(!strncmp(seg->name,"__TEXT",6) || !strcmp(seg->name,"__LINKEDIT"))continue;
        int64_t fo=vm_to_fileoff(k,seg->vmaddr);
        if(fo<0 || seg->filesize>k->len-(uint64_t)fo)continue;
        const uint8_t *d=k->data+fo;
        for(size_t stride=72;stride<=80;stride+=8)
            for(size_t o=0;o+stride*50<=seg->filesize;o+=8) {
                unsigned n=0;
                while(n<50 && u32(d+o+n*stride)==n)n++;
                if(n<50)continue;
                const uint8_t *e=d+o+AKS_REWRAP*stride;
                a->size=u32(e+4);a->version=u32(e+8);a->encoder=u64(e+16);found++;
            }
    }
    if(found!=1)aks_fail("command table not found exactly once");
    if(a->encoder<a->code.base || a->encoder-a->code.base>=a->code.count*4 || a->encoder&3)
        aks_fail("encoder is outside the driver");
}
/* The encoder handles one field per "add x4,msg,#field" (plus x5 for a length).
 * Count how often a list of fields appears there in one run. */
static unsigned aks_layout(const struct aks_side *a,const uint16_t *want,unsigned n) {
    uint16_t have[128];unsigned count=0,hits=0;
    size_t i=(a->encoder-a->code.base)/4;
    do {
        uint32_t w=a->code.raw[i];
        if((w&0xffc00000)==0x91000000 && ((w&31)==4 || (w&31)==5) && (w>>5&31)!=31) {
            if(count==128)aks_fail("encoder is too long");
            have[count++]=(uint16_t)((w>>10&4095)|((w&31)==5?0x8000:0));
        }
    } while(++i<a->code.count && !aks_function_start(a->code.raw[i]));
    for(unsigned j=0;j+n<=count;j++)hits+=!memcmp(have+j,want,n*sizeof(*want));
    return hits;
}
/* Sender: "add x2,sp,#msg ... mov w1,#15 ... blr", after "mov wN,#version;
 * str wN,[sp,#msg+0x50]". */
static void aks_sender(struct aks_side *a) {
    const uint32_t *w=a->code.raw;unsigned found=0;
    for(size_t i=8;i+1<a->code.count;i++) {
        if(w[i]!=(0x52800001|AKS_REWRAP<<5))continue;
        size_t call=0,msg=0;
        for(size_t j=i+1;j<=i+3 && j<a->code.count;j++)if((w[j]&0xfffffc1f)==0xd63f0000){call=j;break;}
        for(size_t j=i-1;j+4>=i;j--)if((w[j]&0xffc003ff)==0x910003e2){msg=j;break;}
        if(!call || !msg)continue;
        uint32_t frame=w[msg]>>10&4095;
        size_t first=msg,store=0,end=call;
        while(first && !aks_function_start(w[first]))first--;
        while(++end<a->code.count && !aks_function_start(w[end])){}
        for(size_t j=first+1;j<msg;j++) {
            uint32_t s=w[j],r=s&31;
            if((s&0xffc003e0)!=0xb90003e0 || (s>>10&4095)*4!=frame+AKS_VERSION ||
               w[j-1]!=(0x52800000|a->version<<5|r))continue;
            if(store)aks_fail("sender stores its version twice");
            store=j;
        }
        if(!store)continue;
        a->first=first;a->store=store;a->call=call;a->end=end;a->frame=frame;found++;
    }
    if(found!=1)aks_fail("sender not found exactly once");
}
static void aks_side_init(struct kernel *k,struct aks_side *a) {
    if(!load_kext_image(k,AKS_KEXT,&a->ki))aks_fail("driver not found");
    private_code_image(k,&a->ki,&a->code);
    aks_descriptor(k,a);
}
/* sp-relative load or store: offset, bytes per register, registers. */
static bool aks_sp_access(uint32_t w,uint32_t *off,uint32_t *width,unsigned *regs) {
    if((w>>5&31)!=31)return false;
    if((w&0x3b000000)==0x39000000) {
        unsigned scale=w>>30;
        if(w&1u<<26 && w&1u<<23)scale=4;
        *width=1u<<scale;*off=(w>>10&4095)<<scale;*regs=1;return true;
    }
    if((w&0x3b800000)==0x29000000) { /* pair, signed offset */
        unsigned scale=w&1u<<26?2+(w>>30):w>>31?3:2;
        int64_t o=sx(w>>15&127,7)*(1<<scale);
        if(o<0)return false;
        *width=1u<<scale;*off=(uint32_t)o;*regs=2;return true;
    }
    return false;
}
/* Version 3 field to version 2 field; 0 if version 2 does not have it. */
static uint32_t aks_v2_field(uint32_t f,uint32_t width) {
    static const struct { uint8_t lo,hi,down; } parts[]={{0x58,0x60,0},{0x70,0xc0,0x10},{0xd0,0xf0,0x20}};
    for(unsigned i=0;i<3;i++)if(f>=parts[i].lo && f+width<=parts[i].hi)return f-parts[i].down;
    if((f==0x60 || f==0xc0) && width==8)return 0;
    if((f==0x68 || f==0xc8) && width==4)return 0;
    aks_fail("sender uses an unknown field");return 0;
}
/* Input fields the sender fills between the version store and the call, as
 * width by offset. */
static void aks_inputs(const struct aks_side *a,const uint32_t *raw,uint8_t map[AKS_INPUTS_V2]) {
    memset(map,0,AKS_INPUTS_V2);
    for(size_t i=a->store;i<a->call;i++) {
        uint32_t off,width;unsigned regs;
        if(!aks_sp_access(raw[i],&off,&width,&regs) || raw[i]&1u<<22)continue;
        for(unsigned r=0;r<regs;r++,off+=width)
            if(off>=a->frame && off-a->frame<AKS_INPUTS_V2)map[off-a->frame]=(uint8_t)width;
    }
}
static void aks_rewrap_v2(uint8_t *out,size_t len,struct kernel *donor) {
    enum { L=0x8000 };
    static const uint16_t v2_in[]={0x58,0x60,L|0x68,0x6c,0x70,0x74,0x78,0x80,L|0x88,0x90,L|0x98,0xa0,L|0xa8,0xac,0xb0,L|0xb8};
    static const uint16_t v2_out[]={0xc0,L|0xc8,0xcc};
    static const uint16_t v3_in[]={0x58,0x60,L|0x68,0x70,L|0x78,0x7c,0x80,0x84,0x88,0x90,L|0x98,0xa0,L|0xa8,0xb0,L|0xb8,0xbc,0xc0,L|0xc8,0xd0,L|0xd8};
    static const uint16_t v3_out[]={0xe0,L|0xe8,0xec};
#define AKS_LAYOUT(side,list) aks_layout(side,list,sizeof(list)/sizeof(*(list)))
    static struct aks_side from,to;
    static struct kernel receiver;
    receiver.data=out;receiver.len=len;parse_kernel(&receiver);
    aks_side_init(donor,&from);aks_side_init(&receiver,&to);
    if(from.version!=2 || from.size!=AKS_SIZE_V2 || AKS_LAYOUT(&from,v2_in)!=1 || AKS_LAYOUT(&from,v2_out)!=1)
        aks_fail("the iPad mini 4 kernel does not use the expected version 2 message");
    if(to.version==2 && to.size==AKS_SIZE_V2) {
        printf("\nAppleSEPKeyStore already sends rewrap requests in version 2; nothing to align\n");return;
    }
    if(to.version!=3 || to.size!=AKS_SIZE_V3 || AKS_LAYOUT(&to,v3_in)!=1 || AKS_LAYOUT(&to,v3_out)!=1)
        aks_fail("this kernel does not use the expected version 3 message");
    if(AKS_LAYOUT(&to,v2_in)!=1 || AKS_LAYOUT(&to,v2_out)!=1)
        aks_fail("this kernel's encoder no longer supports version 2");
    aks_sender(&from);aks_sender(&to);
    printf("\n=== SEP protocol: iPadOS 15.x SEP is needed for Touch ID ===\n"
           "Aligning AppleSEPKeyStore command %u (rewrap key / change protection class) from v%u to v%u at %llx\n",
           AKS_REWRAP,to.version,from.version,(unsigned long long)(to.code.base+to.first*4));

    size_t n=to.end-to.first;
    uint32_t *code=malloc(n*4),*all=to.code.raw;
    if(!code)aks_fail("out of memory");
    memcpy(code,all+to.first,n*4);
#define AKS_AT(i) code[(i)-to.first]
    AKS_AT(to.store-1)=(AKS_AT(to.store-1)&~(0xffffu<<5))|2u<<5;
    size_t extra1=0,drop[2]={0,0};unsigned drops1=0,drops2=0,moved=0;
    for(size_t i=to.store+1;i<to.end;i++) {
        uint32_t w=all[i],off,width;unsigned regs;
        /* A field address: "add xN,sp,#msg" then "add xM,xN,#field". */
        if((w&0xffc003e0)==0x910003e0) {
            uint32_t at=w>>10&4095;
            if(at>to.frame && at<to.frame+AKS_SIZE_V3)aks_fail("sender takes an unexpected field address");
            if(at!=to.frame)continue;
            unsigned base=w&31;
            for(size_t j=i+1;j<=i+2 && j<to.end;j++) {
                uint32_t x=all[j];
                if((x&0xffc00000)!=0x91000000 || (x>>5&31)!=base)break;
                uint32_t field=x>>10&4095,now=aks_v2_field(field,field==0xe0?8:4);
                if(!now)aks_fail("sender takes the address of a version 3 field");
                AKS_AT(j)=(x&~(4095u<<10))|now<<10;moved++;
                if((x&31)==base)break;
            }
            continue;
        }
        if(!aks_sp_access(w,&off,&width,&regs))continue;
        if(off+width*regs<=to.frame+AKS_VERSION+4 || off>=to.frame+AKS_SIZE_V3)continue;
        if(off<to.frame+0x58 || width>8)aks_fail("sender uses the message in an unexpected way");
        uint32_t f=off-to.frame;bool load=w&1u<<22;
        if(regs==2 && f==0x58 && width==8 && !load) {
            /* operation and extra blob 1 are stored together: keep the first */
            if(extra1)aks_fail("extra blob 1 is stored twice");
            extra1=i;AKS_AT(i)=0xf90003e0|off/8<<10|(w&31);drops1++;moved++;
            continue;
        }
        uint32_t now=aks_v2_field(f,width);
        if(regs==2 && (!now || aks_v2_field(f+width,width)!=now+width))aks_fail("sender splits a register pair");
        if(!now) {
            if(load || i>=to.call)aks_fail("sender reads a version 3 field");
            if(f<0xc0)drops1++;
            else { if(drops2==2)aks_fail("extra blob 2 is stored twice"); drop[drops2++]=i; }
            AKS_AT(i)=AKS_NOP;continue;
        }
        uint32_t to_off=to.frame+now;
        if(regs==2)w=(w&~(127u<<15))|(to_off/width&127)<<15;
        else w=(w&~(4095u<<10))|(to_off/width)<<10;
        AKS_AT(i)=w;moved++;
    }
    /* Extra blob 2 took "ldr xA,[sp]; str xA; ldr wB,[sp]; str wB". Reuse those four
     * instructions to refuse a request that does have extra blob 1. */
    if(!extra1 || drops1!=2 || drops2!=2 || drop[1]!=drop[0]+2 || drop[0]<extra1+2 || drop[1]>=to.call)
        aks_fail("extra blobs are not stored as expected");
    uint32_t load1=all[extra1-1],blob1=all[extra1]>>10&31,load2=all[drop[0]-1],len2=all[drop[1]-1];
    if((load1&0xffc003e0)!=0xf94003e0 || (load1&31)!=blob1 ||
       (load2&0xffc003e0)!=0xf94003e0 || (load2&31)!=(all[drop[0]]&31) ||
       (len2&0xffc003e0)!=0xb94003e0 || (len2&31)!=(all[drop[1]]&31) || (load1>>10&4095)*8>=to.frame)
        aks_fail("extra blobs are not loaded as expected");
    uint32_t scratch=load2&31;
    for(size_t i=to.first;i<to.end;i++) {
        uint64_t target;bool always;
        if(a64_branch_target(all[i],i*4,&target,&always) && target/4>=drop[0] && target/4<=drop[1])
            aks_fail("sender jumps into extra blob 2");
    }
    if((all[drop[1]+1]&31)!=scratch && all[drop[1]+1]!=(0xa9007fff|((to.frame+0xe0)/8&127)<<15))
        aks_fail("scratch register may still be in use");
    if((all[to.call+1]&0xffffffe0)!=0xaa0003e0 || (all[to.call+2]&0xff00001f)!=0x35000000)
        aks_fail("sender does not check the result as expected");
    AKS_AT(drop[0]-1)=(load1&~31u)|scratch;               /* ldr xA,[sp,#extra blob 1] */
    AKS_AT(drop[0])=0xb4000000|3u<<5|scratch;              /* cbz xA, continue */
    AKS_AT(drop[1]-1)=0x12800000|(AKS_UNSUPPORTED-1)<<5;   /* mov w0,#-12 */
    AKS_AT(drop[1])=0x14000000|(uint32_t)(to.call+1-drop[1]); /* b to the result check */

    /* The sender must now fill the same inputs as the mini 4 kernel's own. */
    uint8_t ours[AKS_INPUTS_V2],theirs[AKS_INPUTS_V2];
    aks_inputs(&from,from.code.raw,theirs);
    memcpy(all+to.first,code,n*4);
    aks_inputs(&to,all,ours);
    if(memcmp(ours,theirs,sizeof(ours)))aks_fail("rewritten message differs from the iPad mini 4 kernel's");
    int64_t fo=vm_to_fileoff(&receiver,to.code.base+to.first*4);
    if(fo<0 || n*4>len-(uint64_t)fo)aks_fail("sender has no file backing");
    memcpy(out+fo,code,n*4);free(code);
    printf("  %u message accesses moved to the v2 layout; same inputs as the iPad mini 4 15.x kernel\n"
           "  Cross-volume rewrap (new in v3, unknown to the 15.x SEP) now returns unsupported\n",moved);
#undef AKS_AT
#undef AKS_LAYOUT
}
