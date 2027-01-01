/* Part 3 of the iPadOS 15.x SEP protocol, iPadOS 17 (Darwin 23) only: file
 * protection class 7, "complete when user inactive".
 *
 * APFS sends it to AppleSEPKeyStore as key class 17. The message formats are the
 * same as in 16.x, but the 15.x SEP has no class 17 and refuses the request:
 *   apfs_new_key: AKS new_key failed for class = 7, error = e00002c2
 *
 * --biometric makes AppleSEPKeyStore ask the SEP for class 1 (complete
 * protection) instead. Class 1 is the only class of the old SEP that is not weaker:
 * its keys go away as soon as the device locks, those of class 17 somewhat later.
 *   new key          17 -> 1, and a returned 1 -> 17 (APFS compares the two)
 *   unwrap           17 -> 1
 *   rewrap           17 -> 1, for the old and for the new class
 *   check class      17 -> 1
 * APFS still knows such a file as class 7, and only drops its key when the SEP
 * says that the class has expired. The old SEP never says so. The driver
 * therefore reports the expiry itself, right after each "locked" notification.
 *
 * The code replaces two "unsupported request" log messages in the functions that
 * are changed; those requests still return the same error. */
#define CX_CLASS 17u
#define CX_SEP_CLASS 1u     /* 17 without bit 4 */
#define CX_EXPIRED 3u       /* notification to the volumes */
#define CX_MAX 32u

static void cx_fail(const char *what) {
    fprintf(stderr,"AppleSEPKeyStore class 17 protocol: %s\n",what);exit(1);
}
struct cx_room { size_t at,end; };   /* free instructions */
struct cx_code {
    uint32_t *w;size_t count;
    uint32_t stub[CX_MAX];unsigned n;
};
/* The only place where these instructions follow each other. */
static size_t cx_find(const struct cx_code *c,const uint32_t *want,unsigned n,const char *what) {
    size_t at=0;unsigned found=0;
    for(size_t i=0;i+n<=c->count;i++)if(!memcmp(c->w+i,want,n*4)){at=i;found++;}
    if(found!=1)cx_fail(what);
    return at;
}
static size_t cx_start(const struct cx_code *c,size_t i) {
    while(i && !aks_function_start(c->w[i]))i--;
    return i;
}
static size_t cx_bl(const struct cx_code *c,size_t i) {
    if((c->w[i]&0xfc000000)!=0x94000000)return SIZE_MAX;
    int64_t t=(int64_t)i+sx(c->w[i]&0x3ffffff,26);
    return t<0 || (uint64_t)t>=c->count?SIZE_MAX:(size_t)t;
}
/* The lock notification: cmp wS,#0; cset w2,eq; mov x0,xD; mov x1,xB; mov x3,xF; bl.
 * Which registers hold state, driver, keybag and flags differs between versions. */
struct cx_lock { uint32_t state,driver,bag,flags; };
static size_t cx_find_lock(const struct cx_code *c,struct cx_lock *r) {
    size_t at=0;unsigned found=0;
    for(size_t i=0;i+6<=c->count;i++) {
        const uint32_t *w=c->w+i;
        if((w[0]&0xfffffc1f)!=0x7100001f || w[1]!=0x1a9f17e2 || (w[2]&0xffe0ffff)!=0xaa0003e0 ||
           (w[3]&0xffe0ffff)!=0xaa0003e1 || (w[4]&0xffe0ffff)!=0xaa0003e3 || (w[5]&0xfc000000)!=0x94000000)continue;
        struct cx_lock l={w[0]>>5&31,w[2]>>16&31,w[3]>>16&31,w[4]>>16&31};
        if(l.state<19 || l.state>28 || l.driver<19 || l.driver>28 || l.bag<19 || l.bag>28 || l.flags<19 || l.flags>28)continue;
        *r=l;at=i;found++;
    }
    if(found!=1)cx_fail("lock notification not found exactly once");
    return at;
}
/* Does the first function called after i send this SEP command? */
static bool cx_sends(const struct cx_code *c,size_t i,unsigned command) {
    size_t f=SIZE_MAX;
    for(size_t j=i;j<i+48 && j<c->count && f==SIZE_MAX;j++)f=cx_bl(c,j);
    if(f==SIZE_MAX || !aks_function_start(c->w[f]))return false;
    for(size_t j=f+1;j+3<c->count && !aks_function_start(c->w[j]);j++)
        if(c->w[j]==(0x52800001|command<<5))
            for(size_t b=j+1;b<=j+3;b++)if((c->w[b]&0xfffffc1f)==0xd63f0000)return true;
    return false;
}
/* The log message in this function, up to "add wN,wN,#x", which turns the error
 * into "unsupported". */
static struct cx_room cx_log(struct kernel *k,uint64_t base,struct cx_code *c,size_t f,uint32_t reg) {
    static const char text[]="unsupported request %d%s\n";
    size_t end=f+1,use=0,at=0;unsigned uses=0,ends=0,ins=0;
    while(end<c->count && !aks_function_start(c->w[end]))end++;
    for(size_t i=f;i+1<end;i++) {
        if((c->w[i]&0x9f00001f)!=0x90000000 || (c->w[i+1]&0xffc003ff)!=0x91000000)continue;
        int64_t page=sx((c->w[i]>>5&0x7ffff)<<2|(c->w[i]>>29&3),21);
        int64_t fo=vm_to_fileoff(k,((base+i*4)&~0xfffull)+(uint64_t)(page*4096)+(c->w[i+1]>>10&4095));
        if(fo<0 || (uint64_t)fo+128>k->len)continue;
        const char *s=(const char*)k->data+fo;size_t n=strnlen(s,128);
        if(n<128 && n>=sizeof(text)-1 && !strcmp(s+n-(sizeof(text)-1),text)){use=i;uses++;}
    }
    if(uses!=1)cx_fail("log message not found exactly once");
    struct cx_room r={0,0};
    for(size_t i=use;i<use+8 && i<end;i++)if((c->w[i]&0xffc003ff)==(0x11000000|reg<<5|reg)){r.end=i;ends++;}
    if(ends!=1)cx_fail("log message does not end as expected");
    /* It starts after an unconditional branch, and is only entered there. */
    at=use;
    while(at>f && (c->w[at-1]&0xfc000000)!=0x14000000)at--;
    if(at==f || r.end-at<16 || r.end-at>40)cx_fail("log message does not start as expected");
    for(size_t i=0;i<c->count;i++) {
        uint64_t t;bool always;
        if((c->w[i]&0xfc000000)==0x94000000 && i>=at && i<r.end)continue; /* its own calls */
        if(!a64_branch_target(c->w[i],i*4,&t,&always))continue;
        if(i>=at && i<r.end)cx_fail("log message has an unexpected branch");
        t/=4;
        if(t<at || t>r.end)continue;
        if(t!=at)cx_fail("log message is entered in the middle");
        ins++;
    }
    if(ins!=1)cx_fail("log message is not entered as expected");
    c->w[at]=0x14000000|(uint32_t)(r.end-at); /* no message, same error */
    for(size_t i=at+1;i<r.end;i++)c->w[i]=AKS_NOP;
    r.at=at+1;return r;
}
static void cx_put(struct cx_code *c,uint32_t w) {
    if(c->n==CX_MAX)cx_fail("translation is too long");
    c->stub[c->n++]=w;
}
/* class 17 -> 1 in wR; uses w17 and the flags */
static void cx_convert(struct cx_code *c,unsigned r) {
    cx_put(c,0x12001011|r<<5);              /* and w17,wR,#0x1f */
    cx_put(c,0x7100023f|CX_CLASS<<10);      /* cmp w17,#17 */
    cx_put(c,0x54000041);                   /* b.ne .+8 */
    cx_put(c,0x121b7800|r<<5|r);            /* and wR,wR,#~0x10 */
}
/* Run the collected instructions in place of the one at site. */
static void cx_place(struct cx_code *c,struct cx_room *room,size_t site) {
    if(room->end-room->at<c->n+1)cx_fail("not enough room");
    size_t to=room->at;
    memcpy(c->w+to,c->stub,c->n*4);
    c->w[to+c->n]=0x14000000|((uint32_t)(site+1-(to+c->n))&0x3ffffff);
    c->w[site]=0x14000000|((uint32_t)(to-site)&0x3ffffff);
    room->at=to+c->n+1;c->n=0;
}
static void aks_class_cx(uint8_t *out,size_t len) {
    /* class check: and w8,w0,#0x1f; cmp w8,#19; csinv w8,w8,wzr,ls; cmp w8,#18;
     * cset w9,lo; mov w10,#0x2e03e; lsr w8,w10,w8; and w0,w9,w8 */
    static const uint32_t classes[]={0x12001008,0x71004d1f,0x5a9f9108,0x7100491f,0x1a9f27e9,0x529c07ca,0x72a0004a,0x1ac82548,0x0a080120};
    /* new key: the class is kept at [x29,#-0x64], the returned one at -0x60 */
    static const uint32_t save[]={0x29331fa5};                       /* stp w5,w7,[x29,#-0x68] */
    static const uint32_t new_in[]={0xf85903a4,0x29731ba5};          /* ldur x4,[x29,#-0x70]; ldp w5,w6,[x29,#-0x68] */
    static const uint32_t new_out[]={0xf9401ba8,0xb85a03a9,0xb9000369}; /* ldr x8,..; ldur w9,[x29,#-0x60]; str w9,[x27] */
    static const uint32_t unwrap[]={0xb94013a8,0x293123a6};          /* ldr w8,..; stp w6,w8,[x29,#-0x78] */
    static const uint32_t rewrap[]={0xf9000beb,0x2900bff0,0xb90003e2}; /* str x11,..; stp w16,w15,[sp,#4]; str w2,[sp] */
    static const uint32_t check[]={0xaa1603e5,0xaa1403e6,0x52800007}; /* mov x5,x22; mov x6,x20; mov w7,#0 */
    static struct kernel k;
    static struct kext_info ki;
    static struct code_image image;
    static struct cx_code c;
    k.data=out;k.len=len;parse_kernel(&k);
    if(!load_kext_image(&k,AKS_KEXT,&ki))cx_fail("driver not found");
    private_code_image(&k,&ki,&image);
    c.w=image.raw;c.count=image.count;
    /* Only iPadOS 17 has the class and its expiry. */
    bool knows=false,expires=false;
    for(size_t i=0;i+9<=c.count && !knows;i++)knows=!memcmp(c.w+i,classes,sizeof(classes));
    for(int s=0;s<ki.nseg && !expires;s++) {
        if(strncmp(ki.segs[s].name,"__TEXT",6))continue;
        int64_t fo=vm_to_fileoff(&k,ki.segs[s].vmaddr);
        if(fo>=0 && ki.segs[s].filesize<=len-(uint64_t)fo)
            expires=memmem(out+fo,ki.segs[s].filesize,"cx expired",sizeof("cx expired"))!=NULL;
    }
    if(!knows && !expires)return;
    if(!knows || !expires)cx_fail("this kernel handles class 17 in an unknown way");

#define CX_FIND(list,what) cx_find(&c,list,sizeof(list)/4,what)
    size_t in=CX_FIND(new_in,"new key request not found exactly once")+1;
    size_t back=CX_FIND(new_out,"new key result not found exactly once")+1;
    size_t un=CX_FIND(unwrap,"unwrap request not found exactly once")+1;
    size_t re=CX_FIND(rewrap,"rewrap request not found exactly once")+1;
    size_t ch=CX_FIND(check,"class check request not found exactly once")+1;
    struct cx_lock reg;
    size_t lk=cx_find_lock(&c,&reg)+5;
    const uint32_t expired[]={0xaa0003e0|reg.driver<<16,0xaa0003e1|reg.bag<<16,0x52800002|CX_EXPIRED<<5}; /* mov x0,xD; mov x1,xB; mov w2,#3 */
    size_t ex=CX_FIND(expired,"expiry notification not found exactly once")+3;
#undef CX_FIND
    size_t newf=cx_start(&c,in),unf=cx_start(&c,un);
    unsigned saves=0;
    for(size_t i=newf;i<in;i++)saves+=c.w[i]==save[0];
    if(saves!=1 || cx_start(&c,back)!=newf || back<in)cx_fail("new key function is not laid out as expected");
    if(!cx_sends(&c,in,16) || !cx_sends(&c,re,15) || !cx_sends(&c,ch,16))cx_fail("a request does not reach its SEP command");
    bool sends=false;
    for(size_t i=un;i<c.count && !aks_function_start(c.w[i]) && !sends;i++)sends=cx_bl(&c,i)!=SIZE_MAX && cx_sends(&c,i,9);
    if(!sends)cx_fail("unwrap does not reach its SEP command");
    size_t notify=lk<c.count?cx_bl(&c,lk):SIZE_MAX;bool same=false;
    if(notify==SIZE_MAX)cx_fail("lock notification is not sent as expected");
    for(size_t i=ex;i<ex+16 && i<c.count && !aks_function_start(c.w[i]);i++) {
        uint64_t t;bool always;
        if((c.w[i]&0x7c000000)==0x14000000 && a64_branch_target(c.w[i],i*4,&t,&always))same|=t/4==notify;
        same|=cx_bl(&c,i)==notify;
    }
    if(!same)cx_fail("lock and expiry are not sent the same way");
    struct cx_room one=cx_log(&k,image.base,&c,newf,19),two=cx_log(&k,image.base,&c,unf,26);

    printf("\nSEP protocol (part 3): Translate protection class 7 (complete when user inactive) to old protocol\n");
    cx_put(&c,c.w[in]);cx_convert(&c,6);cx_place(&c,&one,in);
    cx_put(&c,c.w[back]);                   /* ldur w9,[x29,#-0x60]: returned class */
    cx_put(&c,0xb859c3aa);                  /* ldur w10,[x29,#-0x64]: requested class */
    cx_put(&c,0x1200114a);                  /* and w10,w10,#0x1f */
    cx_put(&c,0x7100015f|CX_CLASS<<10);     /* cmp w10,#17 */
    cx_put(&c,0x540000a1);                  /* b.ne done */
    cx_put(&c,0x1200112a);                  /* and w10,w9,#0x1f */
    cx_put(&c,0x7100015f|CX_SEP_CLASS<<10); /* cmp w10,#1 */
    cx_put(&c,0x54000041);                  /* b.ne done */
    cx_put(&c,0x321c0129);                  /* orr w9,w9,#0x10 */
    cx_place(&c,&one,back);
    cx_put(&c,c.w[ch]);cx_convert(&c,6);cx_place(&c,&one,ch);
    cx_convert(&c,6);cx_put(&c,c.w[un]);cx_place(&c,&two,un);
    cx_convert(&c,16);cx_convert(&c,15);cx_put(&c,c.w[re]);cx_place(&c,&two,re);
    /* the registers survive calls; state 0 is unlocked */
    for(unsigned i=0;i<7;i++) {
        /* bl; cbz wS,done; mov x0,xD; mov x1,xB; mov w2,#3; mov x3,xF; bl */
        const uint32_t again[]={0,0x340000c0|reg.state,expired[0],expired[1],expired[2],0xaa0003e3|reg.flags<<16,0};
        uint32_t w=again[i];
        cx_put(&c,w?w:0x94000000|((uint32_t)(notify-(two.at+i))&0x3ffffff));
    }
    cx_place(&c,&two,lk);

    int64_t fo=vm_to_fileoff(&k,image.base);
    if(fo<0 || c.count*4>len-(uint64_t)fo)cx_fail("driver has no file backing");
    memcpy(out+fo,c.w,c.count*4);
    printf("  Key class 17 is sent to the 15.x SEP as class 1 (complete protection); its keys are dropped on lock\n");
}
