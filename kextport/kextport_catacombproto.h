/* Part 2 of the iPadOS 15.x SEP protocol: saving fingerprints.
 *
 * The enrolled templates are stored as an encrypted "catacomb". The A8 SEP has
 * one catacomb for the whole device, handled by the driver's "SU" commands.
 * biometrickitd in iPadOS 16 and later only uses the newer commands, with one
 * catacomb per component: one for each user, and a master (user -1). The SEP
 * answers those with 22, so nothing is saved and the fingerprints are gone after
 * a reboot.
 *
 * AppleMesaSEPDriver from the iPad mini 4 still has the SU commands, so
 * --biometric makes it translate:
 *   new command                old command
 *   49 NoCatacomb              49, once for the device (the master's)
 *   60 GetCatacombState        no old form: answered from the driver's own flag
 *   61 PrepareSaveCatacomb     6  PrepareSaveCatacombSU
 *   62 CompleteSaveCatacomb    7  CompleteSaveCatacombSU
 *   63 ConfirmSaveCatacomb     28 ConfirmSaveCatacombSU
 *   64 LoadCatacomb            5  ReadCatacombSU
 * The device's catacomb is the master component: biometrickitd saves the master
 * last and loads it first. A user component has no data in the old SEP. Its file
 * still lists that user's fingerprints, and gets its own 24-byte component
 * description as data, which never reaches the SEP.
 *
 * The code goes where commands 21-23 were. biometrickitd no longer has them. */
#define CAT_KEXT "com.apple.driver.AppleMesaSEPDriver"
#define CAT_COMMANDS 87u
#define CAT_COMPONENT 24u        /* size of a component description */
#define CAT_USER 501u            /* the only user; the driver's own SU load uses it too */
#define CAT_CORRUPTED 0x192u     /* what biometrickitd takes as "discard this catacomb" */
#define CAT_CORRUPTED_OLD 0x8002u /* 0x8002 and 0x8003 meant the same to the 15.x one */
#define CAT_MAX 96u

static void cat_fail(const char *what) {
    fprintf(stderr,"AppleMesaSEPDriver catacomb protocol: %s\n",what);exit(1);
}
struct cat_code {
    uint32_t *w;size_t count;    /* the driver */
    size_t arm[CAT_COMMANDS+1];  /* by command number; 0 is the "unknown command" arm */
    uint32_t stub[CAT_MAX];size_t at,n;
};
static size_t cat_target(const struct cat_code *c,size_t i,const char *what) {
    uint64_t t=0;bool always;
    if(i>=c->count || !a64_branch_target(c->w[i],i*4,&t,&always) || t/4>=c->count)cat_fail(what);
    return (size_t)(t/4);
}
/* Position of the only match in w[from..from+n). */
static size_t cat_find(const struct cat_code *c,size_t from,size_t n,uint32_t mask,uint32_t value,const char *what) {
    size_t at=0;unsigned found=0;
    for(size_t i=from;i<from+n && i<c->count;i++)if((c->w[i]&mask)==value){at=i;found++;}
    if(found!=1)cat_fail(what);
    return at;
}
static void cat_put(struct cat_code *c,uint32_t w) {
    if(c->n==CAT_MAX)cat_fail("translation is too long");
    c->stub[c->n++]=w;
}
static uint32_t cat_rel(const struct cat_code *c,size_t to,unsigned bits) {
    return (uint32_t)((int64_t)to-(int64_t)(c->at+c->n))&((1u<<bits)-1);
}
static void cat_b(struct cat_code *c,size_t to) { cat_put(c,0x14000000|cat_rel(c,to,26)); }
static void cat_bl(struct cat_code *c,size_t to) { cat_put(c,0x94000000|cat_rel(c,to,26)); }
static void cat_bcond(struct cat_code *c,unsigned cond,size_t to) { cat_put(c,0x54000000|cat_rel(c,to,19)<<5|cond); }
enum { CAT_EQ=0,CAT_NE=1,CAT_LS=9 };
/* Send anything but a component description to the original arm, and the master
 * component to the old command; fall through for a user component. */
static void cat_split(struct cat_code *c,unsigned command,size_t old) {
    cat_put(c,0xf100001f|CAT_COMPONENT<<10|24<<5); /* cmp x24,#24 */
    cat_bcond(c,CAT_NE,c->arm[command]);
    cat_put(c,0xb94002e8);                         /* ldr w8,[x23]: user */
    cat_put(c,0x3100051f);                         /* cmn w8,#1 */
    cat_bcond(c,CAT_EQ,old);
}
/* The SU arm for a command, after its version check. */
static size_t cat_old_arm(const struct cat_code *c,unsigned command) {
    size_t a=c->arm[command];
    if(a+3>=c->count || c->w[a]!=0x79400a68 || c->w[a+1]!=0x7100051f || (c->w[a+2]&0xff00001f)!=0x54000001)
        cat_fail("an old catacomb command does not start as expected"); /* ldrh w8,[x19,#4]; cmp w8,#1; b.ne */
    return a+3;
}
static void catacomb_su(uint8_t *out,size_t len) {
    static struct kernel k;
    static struct kext_info ki;
    static struct code_image image;
    static struct cat_code c;
    k.data=out;k.len=len;parse_kernel(&k);
    if(!load_kext_image(&k,CAT_KEXT,&ki))cat_fail("driver not found");
    private_code_image(&k,&ki,&image);
    c.w=image.raw;c.count=image.count;
    const uint32_t *w=c.w;

    /* The command switch: ldrh w8,[x19,#2]; sub w8,w8,#1; cmp w8,#86; b.hi */
    size_t sw=0;unsigned found=0;
    for(size_t i=0;i+16<c.count;i++)
        if(w[i]==0x79400668 && w[i+1]==0x51000508 && w[i+2]==(0x7100011f|(CAT_COMMANDS-1)<<10) && (w[i+3]&0xff00001f)==0x54000008){sw=i;found++;}
    if(found!=1)cat_fail("command switch not found exactly once");
    c.arm[0]=cat_target(&c,sw+3,"command switch has no default");
    /* mov w9,#flags; .. ; add x26,x20,x9; .. ; add x28,x19,#6; adrp/add x9,table;
     * adr x10,.; ldrsw x11,[x9,x8,lsl #2]; add x10,x10,x11; br x10 */
    if((w[sw+4]&0xffe0001f)!=0x52800009 || w[sw+6]!=0x8b09029a || w[sw+8]!=0x91001a7c ||
       (w[sw+9]&0x9f00001f)!=0x90000009 || (w[sw+10]&0xffc003ff)!=0x91000129 || w[sw+11]!=0x1000000a ||
       w[sw+12]!=0xb8a8792b || w[sw+13]!=0x8b0b014a || w[sw+14]!=0xd61f0140)
        cat_fail("command switch is not laid out as expected");
    uint64_t pc=image.base+(sw+9)*4;
    int64_t page=sx((w[sw+9]>>5&0x7ffff)<<2|(w[sw+9]>>29&3),21);
    uint64_t table=(pc&~0xfffull)+(uint64_t)(page*4096)+(w[sw+10]>>10&4095);
    if(table<image.base || table&3 || table-image.base+CAT_COMMANDS*4>c.count*4)cat_fail("command table is outside the driver");
    size_t tab=(size_t)(table-image.base)/4;
    for(unsigned i=0;i<CAT_COMMANDS;i++) {
        int64_t o=(int32_t)w[tab+i];
        if(o&3 || (int64_t)(sw+11)+o/4<0 || (uint64_t)((int64_t)(sw+11)+o/4)>=c.count)cat_fail("command table entry is outside the driver");
        c.arm[i+1]=(size_t)((int64_t)(sw+11)+o/4);
    }
    /* Arguments: x20 driver, x19 command, x23/x24 input, x22/x21 output */
    static const uint32_t args[]={0xaa0503f5,0xaa0403f6,0xaa0303f8,0xaa0203f7,0xaa0103f3,0xaa0003f4};
    size_t start=sw;
    while(start && (w[start]&0xffc003ff)!=0xd10003ff)start--;
    for(unsigned i=0;i<6;i++)(void)cat_find(&c,start,16,~0u,args[i],"command arguments are not where expected");

    /* 5 ReadCatacombSU: SEP operation 0x55, then "loaded" is set to w21 */
    size_t a5=cat_old_arm(&c,5);
    size_t call5=cat_find(&c,a5,24,~0u,0xd63f0120,"load does not call the SEP as expected"); /* blr x9 */
    size_t vt=cat_find(&c,a5,8,0xffc003ff,0xf9400129,"load has no SEP call slot");            /* ldr x9,[x9,#slot] */
    (void)cat_find(&c,a5,24,~0u,0x5280000a|0x55u<<5,"load does not use SEP operation 0x55");
    (void)cat_find(&c,a5,24,~0u,0x52800035,"load does not set the loaded flag as expected");  /* mov w21,#1 */
    if(w[vt-1]!=0xf9400289 || w[call5+1]!=0xaa0003f3 || w[call5+2]!=0x79400388 || (w[call5+3]&0xff00001f)!=0x35000008 ||
       (w[call5+4]&0xffc003ff)!=0x39000355)cat_fail("load does not finish as expected");
    uint32_t flag=w[call5+4]>>10&4095;
    /* 6 PrepareSaveCatacombSU: operation 0x56, then the size as 4 bytes via the stack */
    size_t a6=cat_old_arm(&c,6);
    (void)cat_find(&c,a6,24,~0u,0x52800008|0x56u<<5,"save does not use SEP operation 0x56");
    size_t slot=cat_find(&c,a6,40,0xffc003ff,0xb90003e8,"save does not return its size as expected"); /* str w8,[sp,#] */
    uint32_t scratch=(w[slot]>>10&4095)*4;
    if(w[slot+1]!=(0x910003e1|scratch<<10) || w[slot+2]!=0xaa1603e0 || w[slot+3]!=0x52800082 || w[slot+4]!=0xaa1503e3 ||
       (w[slot+5]&0xfc000000)!=0x94000000)cat_fail("save does not return its size as expected");
    size_t copy=cat_target(&c,slot+5,"copy-out function is outside the driver");
    /* 7 CompleteSaveCatacombSU returns the data with the same function */
    size_t a7=cat_old_arm(&c,7),copy7=a7;
    while(copy7<a7+12 && (w[copy7]&0xfc000000)!=0x94000000)copy7++;
    if(cat_target(&c,copy7,"save does not return its data as expected")!=copy)cat_fail("save does not return its data as expected");
    /* 28 ConfirmSaveCatacombSU: operation 0xd */
    size_t a28=cat_old_arm(&c,28);
    (void)cat_find(&c,a28,12,~0u,0x52800001|0xdu<<5,"confirm does not use SEP operation 0xd");
    /* 49 NoCatacomb: operation 0x2d, sets the same flag, and ends without output */
    size_t a49=cat_old_arm(&c,49);
    (void)cat_find(&c,a49,20,~0u,0x52800001|0x2du<<5,"NoCatacomb does not use SEP operation 0x2d");
    size_t set=cat_find(&c,a49,20,~0u,w[call5+4],"NoCatacomb does not set the loaded flag");
    size_t done=cat_target(&c,set+1,"NoCatacomb does not finish as expected");
    if((w[done]&0x9f00001f)!=0x9000001a || (w[done+1]&0xfc000000)!=0x14000000)cat_fail("NoCatacomb does not finish as expected");
    /* The 16 bytes for command 60 must fit in the scratch space: command 40
     * (GetBiometrickitdInfo) already uses 16 bytes there. */
    (void)cat_find(&c,cat_old_arm(&c,40),8,~0u,0x3d8003e0|scratch/16<<10,"scratch space is not as expected"); /* str q0,[sp,#] */
    if(scratch&15)cat_fail("scratch space is not as expected");

    /* Commands 21-23 must be one block that nothing else enters. */
    size_t end=c.count;c.at=c.arm[21];
    for(unsigned i=0;i<=CAT_COMMANDS;i++) {
        if(i>=21 && i<=23)continue;
        if(c.arm[i]>c.at && c.arm[i]<end)end=c.arm[i];
        if(c.arm[i]==c.at)cat_fail("commands 21-23 share their code");
    }
    if(c.arm[22]<=c.at || c.arm[23]<=c.arm[22] || c.arm[23]>=end || end-c.at>CAT_MAX || (w[end-1]&0xfc000000)!=0x14000000)
        cat_fail("commands 21-23 are not one block");
    for(size_t i=0;i<c.count;i++) {
        uint64_t t=0;bool always;
        if((i<c.at || i>=end) && a64_branch_target(w[i],i*4,&t,&always) && t/4>=c.at && t/4<end)
            cat_fail("commands 21-23 are still used");
    }

    size_t entry[65]={0};
#define CAT_ENTRY(cmd) entry[cmd]=c.at+c.n
    size_t ok=c.at+c.n;
    cat_put(&c,0x52800013);                         /* mov w19,#0 */
    cat_b(&c,done);
    CAT_ENTRY(61);
    cat_split(&c,61,a6);
    cat_put(&c,0xb90003f8|scratch/4<<10);           /* str w24,[sp,#scratch]: 24 */
    cat_put(&c,0x910003e1|scratch<<10);             /* add x1,sp,#scratch */
    cat_put(&c,0x52800082);                         /* mov w2,#4 */
    size_t give=c.at+c.n;
    cat_put(&c,0xaa1603e0);                         /* mov x0,x22 */
    cat_put(&c,0xaa1503e3);                         /* mov x3,x21 */
    cat_bl(&c,copy);
    cat_put(&c,0x2a0003f3);                         /* mov w19,w0 */
    cat_b(&c,done);
    CAT_ENTRY(62);
    cat_split(&c,62,a7);
    cat_put(&c,0xaa1703e1);                         /* mov x1,x23 */
    cat_put(&c,0x52800002|CAT_COMPONENT<<5);        /* mov w2,#24 */
    cat_b(&c,give);
    CAT_ENTRY(63);
    cat_split(&c,63,a28);
    cat_b(&c,ok);
    CAT_ENTRY(49);
    cat_put(&c,0xf1000f1f);                         /* cmp x24,#3 */
    cat_bcond(&c,CAT_LS,c.arm[49]);
    cat_put(&c,0xb94002e8);                         /* ldr w8,[x23]: user */
    cat_put(&c,0x3100051f);                         /* cmn w8,#1 */
    cat_bcond(&c,CAT_EQ,c.arm[49]);
    cat_b(&c,ok);
    /* State bits: 0 exists, 1 loaded in the SEP, 2 has changes to save. The old
     * protocol does not report changes and the 15.x daemon saved each time it was
     * told to, so bit 2 follows bit 1. Before the load neither is set, so an
     * existing catacomb cannot be replaced by an empty one. */
    CAT_ENTRY(60);
    cat_put(&c,0x39400348|flag<<10);                /* ldrb w8,[x26,#flag] */
    cat_put(&c,0x7100011f);                         /* cmp w8,#0 */
    cat_put(&c,0x528000e8);                         /* mov w8,#7 */
    cat_put(&c,0x1a9f1508);                         /* csinc w8,w8,wzr,ne */
    cat_put(&c,0x52800009|CAT_USER<<5);             /* mov w9,#501 */
    cat_put(&c,0x290023e9|scratch/4<<15);           /* stp w9,w8,[sp,#scratch] */
    cat_put(&c,0x12800009);                         /* mov w9,#-1 */
    cat_put(&c,0x290023e9|(scratch/4+2)<<15);       /* stp w9,w8,[sp,#scratch+8] */
    cat_put(&c,0x910003e1|scratch<<10);             /* add x1,sp,#scratch */
    cat_put(&c,0x52800202);                         /* mov w2,#16 */
    cat_b(&c,give);
    CAT_ENTRY(64);
    cat_put(&c,0xf100001f|CAT_COMPONENT<<10|24<<5); /* cmp x24,#24 */
    cat_bcond(&c,CAT_EQ,ok);
    cat_put(&c,0xf9400289);                         /* ldr x9,[x20] */
    cat_put(&c,w[vt]);                              /* ldr x9,[x9,#slot] */
    cat_put(&c,0xaa1403e0);                         /* mov x0,x20 */
    cat_put(&c,0x52800aa1);                         /* mov w1,#0x55 */
    cat_put(&c,0xaa1703e2);                         /* mov x2,x23 */
    cat_put(&c,0xaa1803e3);                         /* mov x3,x24 */
    cat_put(&c,0xd2800004);                         /* mov x4,#0 */
    cat_put(&c,0xd2800005);                         /* mov x5,#0 */
    cat_put(&c,0x52800026);                         /* mov w6,#1 */
    cat_put(&c,0x52800007);                         /* mov w7,#0 */
    cat_put(&c,0x52800035);                         /* mov w21,#1 */
    cat_put(&c,0xd63f0120);                         /* blr x9 */
    cat_put(&c,0x34000000|cat_rel(&c,call5+1,19)<<5); /* cbz w0, rest of command 5 */
    cat_put(&c,0x52800008|CAT_CORRUPTED_OLD<<5);    /* mov w8,#0x8002 */
    cat_put(&c,0x4b080008);                         /* sub w8,w0,w8 */
    cat_put(&c,0x7100051f);                         /* cmp w8,#1 */
    cat_put(&c,0x52800013|CAT_CORRUPTED<<5);        /* mov w19,#0x192 */
    cat_put(&c,0x1a809273);                         /* csel w19,w19,w0,ls */
    cat_b(&c,done);
#undef CAT_ENTRY
    if(c.at+c.n>end)cat_fail("translation does not fit in commands 21-23");
    while(c.at+c.n<end)cat_put(&c,0xd4200000);      /* brk */

    int64_t to=vm_to_fileoff(&k,image.base+c.at*4),tables=vm_to_fileoff(&k,table);
    if(to<0 || tables<0 || c.n*4>len-(uint64_t)to || CAT_COMMANDS*4>len-(uint64_t)tables)cat_fail("driver has no file backing");
    printf("\nSEP protocol (part 2): Translate catacomb save to old protocol\n"
           "  AppleMesaSEPDriver: save 61/62/63 -> 6/7/28, load 64 -> 5, state 60 and user part of 49 answered in the driver at %llx\n",
           (unsigned long long)(image.base+c.at*4));
    memcpy(out+to,c.stub,c.n*4);
    for(unsigned i=1;i<=CAT_COMMANDS;i++) {
        size_t now=i>=21 && i<=23?c.arm[0]:i<65?entry[i]:0;
        if(!now)continue;
        int32_t o=(int32_t)(((int64_t)now-(int64_t)(sw+11))*4);
        memcpy(out+tables+(i-1)*4,&o,4);
    }
}
