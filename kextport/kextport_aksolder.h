/* iPadOS 18 raised two more AppleSEPKeyStore messages from version 0 to version
 * 1, and the 15.x SEP only knows version 0 of both:
 *   command 2    save a keybag (used whenever keybagd writes the system keybag)
 *   command 70   the request behind user client selector 83
 * iPadOS 17 still sent version 0 for the same calls. The receiver's encoders
 * still support version 0, so --biometric makes the senders build that version.
 * Included after kextport_aksproto.h; does nothing where version 0 is newest.
 *
 * Message layouts, as offsets in the sender's stack structure:
 *   field            command 2 v1  v0       command 70 v1  v0
 *   version          50            50       50             50
 *   inputs           58,60         58,60    58,60          58,60
 *   extra input      68,70         -        -              -
 *   outputs          78,80         68,70    68,70          -
 * Command 70's new outputs start as zero, which its caller takes as "nothing
 * returned". Command 2's extra input is optional. A caller that does pass one
 * gets "unsupported", because version 0 cannot carry it. */
#define AKO_SAVE 2u
#define AKO_BAG70 70u
#define AKO_SAVE_SIZE_V1 0x88u

struct ako_side {
    struct kext_info ki;
    struct code_image code;
    uint32_t size,version;
    uint64_t encoder;
    size_t first,store,call,last,end; /* version store, first and last blr */
    uint32_t frame;
};

static void ako_fail(unsigned cmd,const char *what) {
    fprintf(stderr,"AppleSEPKeyStore command %u protocol: %s\n",cmd,what);exit(1);
}
static void ako_descriptor(struct kernel *k,struct ako_side *a,unsigned cmd) {
    unsigned found=0;
    if(!load_kext_image(k,AKS_KEXT,&a->ki))ako_fail(cmd,"driver not found");
    private_code_image(k,&a->ki,&a->code);
    for(int s=0;s<a->ki.nseg;s++) {
        const struct seg_info *seg=&a->ki.segs[s];
        if(!strncmp(seg->name,"__TEXT",6) || !strcmp(seg->name,"__LINKEDIT"))continue;
        int64_t fo=vm_to_fileoff(k,seg->vmaddr);
        if(fo<0 || seg->filesize>k->len-(uint64_t)fo)continue;
        const uint8_t *d=k->data+fo;
        for(size_t stride=72;stride<=80;stride+=8)
            for(size_t o=0;o+stride*(AKO_BAG70+1)<=seg->filesize;o+=8) {
                unsigned n=0;
                while(n<=AKO_BAG70 && u32(d+o+n*stride)==n)n++;
                if(n<=AKO_BAG70)continue;
                const uint8_t *e=d+o+cmd*stride;
                a->size=u32(e+4);a->version=u32(e+8);a->encoder=u64(e+16);found++;
            }
    }
    if(found!=1)ako_fail(cmd,"command table not found exactly once");
    if(a->encoder<a->code.base || a->encoder-a->code.base>=a->code.count*4 || a->encoder&3)
        ako_fail(cmd,"encoder is outside the driver");
}
/* All fields the encoder handles, in code order, as in aks_layout(), but the
 * whole list has to match. */
static bool ako_layout(const struct ako_side *a,const uint16_t *want,unsigned n) {
    unsigned count=0;size_t i=(a->encoder-a->code.base)/4;
    do {
        uint32_t w=a->code.raw[i],f=w>>10&4095;
        if((w&0xffc00000)!=0x91000000 || ((w&31)!=4 && (w&31)!=5) || (w>>5&31)==31 || f<=AKS_VERSION)continue;
        if(count==n || want[count]!=((w&31)==5?0x8000|f:f))return false;
        count++;
    } while(++i<a->code.count && !aks_function_start(a->code.raw[i]));
    return count==n;
}
/* "add xM,msg,#0x50 ... ldr wN,[xM]; cmp wN,#1; b.eq v1; cbnz wN,fail": version
 * 0 goes on, so the encoder still has it. */
static bool ako_takes_v0(const struct ako_side *a) {
    unsigned hits=0;const uint32_t *w=a->code.raw;
    size_t first=(a->encoder-a->code.base)/4;
    for(size_t i=first+1;i+3<a->code.count && !aks_function_start(w[i]);i++) {
        if((w[i]&0xfffffc00)!=0xb9400000)continue;
        unsigned base=w[i]>>5&31,r=w[i]&31;bool field=false;
        for(size_t j=i;j-->first;)
            if((w[j]&31)==base && (w[j]&0xffc00000)==0x91000000){field=(w[j]>>10&4095)==AKS_VERSION;break;}
        hits+=field && w[i+1]==(0x7100041f|r<<5) && (w[i+2]&0xff00001f)==0x54000000 &&
              (w[i+3]&0xff00001f)==(0x35000000|r);
    }
    return hits==1;
}
/* The one function that sends this command in its newest version. It may hold
 * more than one call, all with the same message. */
static void ako_sender(struct ako_side *a,unsigned cmd) {
    const uint32_t *w=a->code.raw;unsigned found=0;
    for(size_t i=8;i+4<a->code.count;i++) {
        if(w[i]!=(0x52800001|cmd<<5))continue;
        size_t call=0,msg=0;
        for(size_t j=i+1;j<=i+3;j++)if((w[j]&0xfffffc1f)==0xd63f0000){call=j;break;}
        for(size_t j=i-1;j+4>=i;j--)if((w[j]&0xffc003ff)==0x910003e2){msg=j;break;}
        if(!call || !msg)continue;
        uint32_t frame=w[msg]>>10&4095;size_t first=msg,end=call,store=0;
        while(first && !aks_function_start(w[first]))first--;
        while(++end<a->code.count && !aks_function_start(w[end])){}
        if(found && first==a->first) {
            if(frame!=a->frame)ako_fail(cmd,"sender uses two messages");
            a->last=call;continue;
        }
        for(size_t j=first+1;j<msg;j++) {
            uint32_t s=w[j],r=s&31;
            if((s&0xffc003e0)!=0xb90003e0 || (s>>10&4095)*4!=frame+AKS_VERSION ||
               w[j-1]!=(0x52800000|a->version<<5|r))continue;
            if(store)ako_fail(cmd,"sender stores its version twice");
            store=j;
        }
        if(!store)continue;
        a->first=first;a->store=store;a->call=a->last=call;a->end=end;a->frame=frame;found++;
    }
    if(found!=1)ako_fail(cmd,"sender not found exactly once");
}
static uint32_t ako_str(unsigned width,unsigned reg,uint32_t off) {
    return (width==8?0xf90003e0u:0xb90003e0u)|off/width<<10|reg;
}
static bool ako_is_str(uint32_t w,unsigned width,uint32_t off) {
    return (w&~31u)==ako_str(width,0,off);
}
static void ako_save(struct ako_side *a,uint32_t *w) {
    const uint32_t m=a->frame;const size_t s=a->store;
    /* inputs, extra input, zeroed outputs: one store each, in this order */
    if(!ako_is_str(w[s+1],8,m+0x58) || !ako_is_str(w[s+2],4,m+0x60) ||
       !ako_is_str(w[s+3],8,m+0x68) || !ako_is_str(w[s+4],4,m+0x70) ||
       w[s+5]!=ako_str(8,31,m+0x78) || w[s+6]!=ako_str(4,31,m+0x80) || (w[s+4]&31)==31)
        ako_fail(AKO_SAVE,"sender fills the message in an unexpected way");
    /* after each call: a result check that leads to the clean-up */
    size_t check=a->call+1;
    if((w[check]&0xffffffe0)!=0xaa0003e0 || (w[check+1]&0xff00001f)!=0x35000000)
        ako_fail(AKO_SAVE,"sender does not check the result as expected");
    for(size_t i=a->first;i<a->end;i++) {
        uint64_t target;bool always;
        if(a64_branch_target(w[i],i*4,&target,&always) && target/4>=s && target/4<=s+6)
            ako_fail(AKO_SAVE,"sender jumps into the code that fills the message");
    }
    unsigned reads=0;
    for(size_t i=s+7;i<a->end;i++) {
        uint32_t off,width,f;unsigned regs;
        if((w[i]&0xffc003e0)==0x910003e0) {
            uint32_t at=w[i]>>10&4095;
            if(at>m && at<m+AKO_SAVE_SIZE_V1)ako_fail(AKO_SAVE,"sender takes an unexpected field address");
            continue;
        }
        if(!aks_sp_access(w[i],&off,&width,&regs) || off+width*regs<=m || off>=m+AKO_SAVE_SIZE_V1)continue;
        f=off-m;
        if(regs!=1 || off<m || !((f==0x78 && width==8) || (f==0x80 && width==4)))
            ako_fail(AKO_SAVE,"sender uses the message in an unexpected way");
        w[i]=(w[i]&~(4095u<<10))|(off-0x10)/width<<10;reads+=(w[i]>>22&1);
    }
    if(!reads)ako_fail(AKO_SAVE,"sender does not read the outputs");
    unsigned len=w[s+4]&31;
    w[s]=ako_str(4,31,m+AKS_VERSION);
    w[s+3]=0x12800000|(AKS_UNSUPPORTED-1)<<5;                     /* mov w0,#-12 */
    w[s+4]=0x35000000|(uint32_t)(check-(s+4))<<5|len;             /* cbnz wLen, result check */
    w[s+5]=ako_str(8,31,m+0x68);w[s+6]=ako_str(4,31,m+0x70);
}
static void ako_bag70(struct ako_side *a,uint32_t *w) {
    const uint32_t m=a->frame;const size_t s=a->store;
    if(a->last!=a->call)ako_fail(AKO_BAG70,"sender calls the SEP twice");
    if(!ako_is_str(w[s+1],8,m+0x58) || !ako_is_str(w[s+2],4,m+0x60) ||
       w[s+3]!=(0xa9007fff|((m+0x68)/8&127)<<15))
        ako_fail(AKO_BAG70,"sender fills the message in an unexpected way");
    w[s]=ako_str(4,31,m+AKS_VERSION);
}
static void aks_older_messages(uint8_t *out,size_t len,struct kernel *donor) {
    enum { L=0x8000 };
    static const uint16_t save_v0[]={0x58,0x60,0x68,L|0x70},
                          save_v1[]={0x58,0x60,0x58,0x60,0x68,L|0x70,0x78,L|0x80},
                          bag_v0[]={0x58,0x60},bag_v1[]={0x58,0x60,0x68,0x70};
    static const struct {
        unsigned cmd;const char *what;uint32_t v0_size,v1_size;
        const uint16_t *v0,*v1;unsigned nv0,nv1;
    } list[]={{AKO_SAVE,"save keybag",0x78,AKO_SAVE_SIZE_V1,save_v0,save_v1,4,8},
              {AKO_BAG70,"selector 83 request",0x68,0x78,bag_v0,bag_v1,2,4}};
    static struct kernel receiver;
    static struct ako_side from,to;
    receiver.data=out;receiver.len=len;parse_kernel(&receiver);
    for(unsigned i=0;i<sizeof(list)/sizeof(*list);i++) {
        unsigned cmd=list[i].cmd;
        memset(&from,0,sizeof(from));memset(&to,0,sizeof(to));
        ako_descriptor(&receiver,&to,cmd);
        if(to.version==0)continue;
        ako_descriptor(donor,&from,cmd);
        if(from.version!=0 || from.size!=list[i].v0_size || !ako_layout(&from,list[i].v0,list[i].nv0))
            ako_fail(cmd,"the iPad mini 4 kernel does not use the expected version 0 message");
        if(to.version!=1 || to.size!=list[i].v1_size || !ako_layout(&to,list[i].v1,list[i].nv1))
            ako_fail(cmd,"this kernel does not use the expected version 1 message");
        if(!ako_takes_v0(&to))ako_fail(cmd,"this kernel's encoder no longer supports version 0");
        ako_sender(&to,cmd);
        if(cmd==AKO_SAVE)ako_save(&to,to.code.raw);
        else ako_bag70(&to,to.code.raw);
        uint64_t va=to.code.base+to.first*4;size_t n=(to.end-to.first)*4;
        int64_t fo=vm_to_fileoff(&receiver,va);
        if(fo<0 || n>len-(uint64_t)fo)ako_fail(cmd,"sender has no file backing");
        memcpy(out+fo,to.code.raw+to.first,n);
        printf("Aligning AppleSEPKeyStore command %u (%s) from v1 to v0 at %llx\n",
               cmd,list[i].what,(unsigned long long)va);
    }
}
