/* Part 4 of the iPadOS 15.x SEP protocol, iPadOS 17 and later: passcode
 * generation.
 *
 * iPadOS 17 stores the type of a passcode (4 digits, 6 digits, numeric,
 * alphanumeric) under the generation of that passcode: a number the SEP returns
 * as "cpg" in the keybag configuration, one higher after each passcode change.
 * The 15.x SEP does not return it. Nothing is found then, and the lock screen
 * always asks for an alphanumeric passcode.
 *
 * profiled reads generation g, stores the new type under g+1, has the passcode
 * changed, reads the generation again and only keeps the type stored under it. So
 * the number must go up if, and only if, the passcode did change. --biometric
 * makes AppleSEPKeyStore count, in the NVRAM variable com.apple.System.aks.cpg:
 *   configuration (selector 31)   "cpg" is added if the SEP did not send it
 *   change passcode (15)          the variable is set to 0 before keybagd saves
 *                                 the new keybag; a one-step change counts now
 *   activate keybag (5)           counts, if it is the keybag of that change
 * The new number is written 3 seconds later. If the device stops before that, or
 * the variable is lost, the next number is random: no type is found and the
 * lock screen is alphanumeric until the next passcode change. It must never show
 * a number pad for an alphanumeric passcode.
 *
 * NVRAM is used the way AppleSEPManager does it, from a kernel thread.
 *
 * The code replaces the encoders of the last three SEP commands that are sent.
 * The 15.x driver and SEP do not have them. Their senders now return the error the
 * SEP returned (-13, e007c00d) without asking it. */
#define AP_NEW 3u           /* commands whose encoders are replaced */
#define AP_STATE 32u        /* bytes: NVRAM, thread call, number, pending keybag, gave up, number in NVRAM */
#define AP_NO_COMMAND 0x12800180u /* mov w0,#-13 */

static void ap_fail(const char *what) {
    fprintf(stderr,"AppleSEPKeyStore passcode generation: %s\n",what);exit(1);
}
/* Assembled code. 0x01-0x33 are not instructions but places to fill in. */
static const uint32_t ap_code[]={
    /* worker */
    0xa9bc7bfd, /* stp x29,x30,[sp,#-0x40]! */
    0x910003fd, /* mov x29,sp */
    0xa90153f3, /* stp x19,x20,[sp,#0x10] */
    0xa9025bf5, /* stp x21,x22,[sp,#0x20] */
    0x00000020, /* adrp x19,state */
    0x00000021, /* add x19,x19,state */
    0xf9400274, /* ldr x20,[x19] */
    0xb5000154, /* cbnz x20,_worker+0x44 */
    0x10002180, /* adr x0,_service */
    0xd2800001, /* mov x1,#0x0 */
    0x00000001, /* bl serviceMatching */
    0xb40007c0, /* cbz x0,_worker+0x124 */
    0xd2800001, /* mov x1,#0x0 */
    0x00000002, /* bl waitForMatchingService */
    0xb4000760, /* cbz x0,_worker+0x124 */
    0xf9000260, /* str x0,[x19] */
    0xaa0003f4, /* mov x20,x0 */
    0xb9401268, /* ldr w8,[x19,#0x10] */
    0x35000348, /* cbnz w8,_worker+0xb0 */
    0xf9400288, /* ldr x8,[x20] */
    0xf9408d08, /* ldr x8,[x8,#0x118] */
    0xaa1403e0, /* mov x0,x20 */
    0x10002021, /* adr x1,_name */
    0xd63f0100, /* blr x8 */
    0x00000022, /* adrp x1,OSData::metaClass */
    0x00000023, /* ldr x1,[x1,OSData::metaClass] */
    0x00000003, /* bl safeMetaCast */
    0xb4000160, /* cbz x0,_worker+0x98 */
    0xaa0003f5, /* mov x21,x0 */
    0x00000004, /* bl OSData::getLength */
    0x7100101f, /* cmp w0,#0x4 */
    0x540000e1, /* b.ne _worker+0x98 */
    0xaa1503e0, /* mov x0,x21 */
    0x00000005, /* bl OSData::getBytesNoCopy */
    0xb9400016, /* ldr w22,[x0] */
    0x53187ec8, /* lsr w8,w22,#24 */
    0x7100051f, /* cmp w8,#0x1 */
    0x54000080, /* b.eq _worker+0xa4 */
    0xd53be048, /* mrs x8,CNTVCT_EL0 */
    0x12005508, /* and w8,w8,#0x3fffff */
    0x32080116, /* orr w22,w8,#0x1000000 */
    0xb9001e76, /* str w22,[x19,#0x1c] */
    0xb9001276, /* str w22,[x19,#0x10] */
    0x1400001e, /* b _worker+0x124 */
    0x52800015, /* mov w21,#0x0 */
    0xb9401668, /* ldr w8,[x19,#0x14] */
    0xb9401269, /* ldr w9,[x19,#0x10] */
    0x7100011f, /* cmp w8,#0x0 */
    0x1a8913f6, /* csel w22,wzr,w9,ne */
    0xb9401e68, /* ldr w8,[x19,#0x1c] */
    0x6b16011f, /* cmp w8,w22 */
    0x540002c0, /* b.eq _worker+0x124 */
    0x340000d6, /* cbz w22,_worker+0xe8 */
    0x350000b5, /* cbnz w21,_worker+0xe8 */
    0x52800035, /* mov w21,#0x1 */
    0x52817700, /* mov w0,#0xbb8 */
    0x00000008, /* bl IOSleep */
    0x17fffff4, /* b _worker+0xb4 */
    0xb90033b6, /* str w22,[x29,#0x30] */
    0xf9400288, /* ldr x8,[x20] */
    0xf9407508, /* ldr x8,[x8,#0xe8] */
    0xaa1403e0, /* mov x0,x20 */
    0x10001b21, /* adr x1,_name */
    0x9100c3a2, /* add x2,x29,#0x30 */
    0x52800083, /* mov w3,#0x4 */
    0xd63f0100, /* blr x8 */
    0xf9400288, /* ldr x8,[x20] */
    0xf9406908, /* ldr x8,[x8,#0xd0] */
    0xaa1403e0, /* mov x0,x20 */
    0x10001b21, /* adr x1,_sync */
    0xaa0103e2, /* mov x2,x1 */
    0xd63f0100, /* blr x8 */
    0xb9001e76, /* str w22,[x19,#0x1c] */
    0xa9425bf5, /* ldp x21,x22,[sp,#0x20] */
    0xa94153f3, /* ldp x19,x20,[sp,#0x10] */
    0xa8c47bfd, /* ldp x29,x30,[sp],#0x40 */
    0xd65f03c0, /* ret */
    /* kick */
    0xa9bf7bfd, /* stp x29,x30,[sp,#-0x10]! */
    0x910003fd, /* mov x29,sp */
    0xf9400660, /* ldr x0,[x19,#0x8] */
    0xb50000c0, /* cbnz x0,_kick+0x24 */
    0x10fff5e0, /* adr x0,_worker */
    0xd2800001, /* mov x1,#0x0 */
    0x00000006, /* bl thread_call_allocate */
    0xb4000060, /* cbz x0,_kick+0x28 */
    0xf9000660, /* str x0,[x19,#0x8] */
    0x00000007, /* bl thread_call_enter */
    0xa8c17bfd, /* ldp x29,x30,[sp],#0x10 */
    0xd65f03c0, /* ret */
    /* load */
    0xa9be7bfd, /* stp x29,x30,[sp,#-0x20]! */
    0x910003fd, /* mov x29,sp */
    0xa90153f3, /* stp x19,x20,[sp,#0x10] */
    0x00000020, /* adrp x19,state */
    0x00000021, /* add x19,x19,state */
    0xb9401260, /* ldr w0,[x19,#0x10] */
    0x350001a0, /* cbnz w0,_load+0x4c */
    0xb9401a68, /* ldr w8,[x19,#0x18] */
    0x35000168, /* cbnz w8,_load+0x4c */
    0x97ffffeb, /* bl _kick */
    0x52801914, /* mov w20,#0xc8 */
    0x52800140, /* mov w0,#0xa */
    0x00000008, /* bl IOSleep */
    0xb9401260, /* ldr w0,[x19,#0x10] */
    0x350000a0, /* cbnz w0,_load+0x4c */
    0x71000694, /* subs w20,w20,#0x1 */
    0x54ffff61, /* b.ne _load+0x2c */
    0x52800028, /* mov w8,#0x1 */
    0xb9001a68, /* str w8,[x19,#0x18] */
    0xa94153f3, /* ldp x19,x20,[sp,#0x10] */
    0xa8c27bfd, /* ldp x29,x30,[sp],#0x20 */
    0xd65f03c0, /* ret */
    /* begin */
    0xa9be7bfd, /* stp x29,x30,[sp,#-0x20]! */
    0x910003fd, /* mov x29,sp */
    0xa90153f3, /* stp x19,x20,[sp,#0x10] */
    0x00000020, /* adrp x19,state */
    0x00000021, /* add x19,x19,state */
    0x2a0003f4, /* mov w20,w0 */
    0x97ffffe4, /* bl _load */
    0x34000140, /* cbz w0,_begin+0x44 */
    0xb9001674, /* str w20,[x19,#0x14] */
    0x97ffffd5, /* bl _kick */
    0x52803e94, /* mov w20,#0x1f4 */
    0xb9401e68, /* ldr w8,[x19,#0x1c] */
    0x340000a8, /* cbz w8,_begin+0x44 */
    0x52800140, /* mov w0,#0xa */
    0x00000008, /* bl IOSleep */
    0x71000694, /* subs w20,w20,#0x1 */
    0x54ffff61, /* b.ne _begin+0x2c */
    0xa94153f3, /* ldp x19,x20,[sp,#0x10] */
    0xa8c27bfd, /* ldp x29,x30,[sp],#0x20 */
    0xd65f03c0, /* ret */
    /* commit */
    0xa9be7bfd, /* stp x29,x30,[sp,#-0x20]! */
    0x910003fd, /* mov x29,sp */
    0xf9000bf3, /* str x19,[sp,#0x10] */
    0x00000020, /* adrp x19,state */
    0x00000021, /* add x19,x19,state */
    0x97ffffd1, /* bl _load */
    0x340000a0, /* cbz w0,_commit+0x2c */
    0x11000400, /* add w0,w0,#0x1 */
    0xb9001260, /* str w0,[x19,#0x10] */
    0xb900167f, /* str wzr,[x19,#0x14] */
    0x97ffffc0, /* bl _kick */
    0xf9400bf3, /* ldr x19,[sp,#0x10] */
    0xa8c27bfd, /* ldp x29,x30,[sp],#0x20 */
    0xd65f03c0, /* ret */
    /* inject */
    0xa9bb7bfd, /* stp x29,x30,[sp,#-0x50]! */
    0x910003fd, /* mov x29,sp */
    0xa90153f3, /* stp x19,x20,[sp,#0x10] */
    0xa9025bf5, /* stp x21,x22,[sp,#0x20] */
    0xaa0003f3, /* mov x19,x0 */
    0x2a0103f4, /* mov w20,w1 */
    0xb4000b00, /* cbz x0,_inject+0x178 */
    0x7100129f, /* cmp w20,#0x4 */
    0x54000ac3, /* b.lo _inject+0x178 */
    0x52806189, /* mov w9,#0x30c */
    0x72ae0c69, /* movk w9,#0x7063,lsl #16 */
    0x5280000a, /* mov w10,#0x0 */
    0x5100128c, /* sub w12,w20,#0x4 */
    0x6b0c015f, /* cmp w10,w12 */
    0x54000142, /* b.hs _inject+0x60 */
    0x8b0a026b, /* add x11,x19,x10 */
    0xb9400168, /* ldr w8,[x11] */
    0x6b09011f, /* cmp w8,w9 */
    0x54000081, /* b.ne _inject+0x58 */
    0x39401168, /* ldrb w8,[x11,#0x4] */
    0x71019d1f, /* cmp w8,#0x67 */
    0x54000920, /* b.eq _inject+0x178 */
    0x1100054a, /* add w10,w10,#0x1 */
    0x17fffff6, /* b _inject+0x34 */
    0x39400268, /* ldrb w8,[x19] */
    0x7100c51f, /* cmp w8,#0x31 */
    0x54000881, /* b.ne _inject+0x178 */
    0x52800055, /* mov w21,#0x2 */
    0x39400676, /* ldrb w22,[x19,#0x1] */
    0x36380176, /* tbz w22,#0x7,_inject+0xa0 */
    0x52800075, /* mov w21,#0x3 */
    0x710206df, /* cmp w22,#0x81 */
    0x39400a76, /* ldrb w22,[x19,#0x2] */
    0x540000e0, /* b.eq _inject+0xa0 */
    0x52800095, /* mov w21,#0x4 */
    0x39400668, /* ldrb w8,[x19,#0x1] */
    0x7102091f, /* cmp w8,#0x82 */
    0x54000721, /* b.ne _inject+0x178 */
    0x39400e68, /* ldrb w8,[x19,#0x3] */
    0x2a162116, /* orr w22,w8,w22,lsl #8 */
    0x4b150288, /* sub w8,w20,w21 */
    0x6b0802df, /* cmp w22,w8 */
    0x54000688, /* b.hi _inject+0x178 */
    0x528e0008, /* mov w8,#0x7000 */
    0x6b0802df, /* cmp w22,w8 */
    0x54000628, /* b.hi _inject+0x178 */
    0x97ffff9a, /* bl _load */
    0x340005e0, /* cbz w0,_inject+0x178 */
    0x52816608, /* mov w8,#0xb30 */
    0x72a06188, /* movk w8,#0x30c,lsl #16 */
    0x528e0c69, /* mov w9,#0x7063 */
    0x72a04ce9, /* movk w9,#0x267,lsl #16 */
    0x290727a8, /* stp w8,w9,[x29,#0x38] */
    0x52800088, /* mov w8,#0x4 */
    0x390103a8, /* strb w8,[x29,#0x40] */
    0x5ac00800, /* rev w0,w0 */
    0xb80413a0, /* stur w0,[x29,#0x41] */
    0x110036c9, /* add w9,w22,#0xd */
    0x52800628, /* mov w8,#0x31 */
    0x3900c3a8, /* strb w8,[x29,#0x30] */
    0x52800041, /* mov w1,#0x2 */
    0x2a0903e8, /* mov w8,w9 */
    0x7102013f, /* cmp w9,#0x80 */
    0x54000163, /* b.lo _inject+0x128 */
    0x52800061, /* mov w1,#0x3 */
    0x52801028, /* mov w8,#0x81 */
    0x3900cba9, /* strb w9,[x29,#0x32] */
    0x7104013f, /* cmp w9,#0x100 */
    0x540000c3, /* b.lo _inject+0x128 */
    0x52800081, /* mov w1,#0x4 */
    0x52801048, /* mov w8,#0x82 */
    0x3900cfa9, /* strb w9,[x29,#0x33] */
    0x53087d29, /* lsr w9,w9,#8 */
    0x3900cba9, /* strb w9,[x29,#0x32] */
    0x3900c7a8, /* strb w8,[x29,#0x31] */
    0x9100c3a0, /* add x0,x29,#0x30 */
    0x00000009, /* bl OSData::withBytes */
    0xb4000220, /* cbz x0,_inject+0x178 */
    0x8b150261, /* add x1,x19,x21 */
    0x2a1603e2, /* mov w2,w22 */
    0xaa0003f3, /* mov x19,x0 */
    0x0000000a, /* bl OSData::appendBytes */
    0x36000100, /* tbz w0,#0x0,_inject+0x168 */
    0xaa1303e0, /* mov x0,x19 */
    0x9100e3a1, /* add x1,x29,#0x38 */
    0x528001a2, /* mov w2,#0xd */
    0x0000000a, /* bl OSData::appendBytes */
    0x36000060, /* tbz w0,#0x0,_inject+0x168 */
    0xaa1303e0, /* mov x0,x19 */
    0x14000006, /* b _inject+0x17c */
    0xf9400268, /* ldr x8,[x19] */
    0xf9401508, /* ldr x8,[x8,#0x28] */
    0xaa1303e0, /* mov x0,x19 */
    0xd63f0100, /* blr x8 */
    0xd2800000, /* mov x0,#0x0 */
    0xa9425bf5, /* ldp x21,x22,[sp,#0x20] */
    0xa94153f3, /* ldp x19,x20,[sp,#0x10] */
    0xa8c57bfd, /* ldp x29,x30,[sp],#0x50 */
    0xd65f03c0, /* ret */
    /* changed */
    0x350001d5, /* cbnz w21,_changed+0x38 */
    0xf9401288, /* ldr x8,[x20,#0x20] */
    0xb9400108, /* ldr w8,[x8] */
    0x35000168, /* cbnz w8,_changed+0x38 */
    0xb940a3e9, /* ldr w9,[sp,#0xa0] */
    0xb940c3e0, /* ldr w0,[sp,#0xc0] */
    0x340000a9, /* cbz w9,_changed+0x2c */
    0x7100041f, /* cmp w0,#0x1 */
    0x540000cb, /* b.lt _changed+0x38 */
    0x97ffff72, /* bl _begin */
    0x14000004, /* b _changed+0x38 */
    0x52800020, /* mov w0,#0x1 */
    0x97ffff6f, /* bl _begin */
    0x97ffff82, /* bl _commit */
    0x710002bf, /* cmp w21,#0x0 */
    0x00000030, /* b back */
    /* active */
    0xaa0003f3, /* mov x19,x0 */
    0x350000e0, /* cbnz w0,_active+0x20 */
    0x00000024, /* adrp x8,state */
    0x00000025, /* ldr w8,[x8,pending] */
    0x34000088, /* cbz w8,_active+0x20 */
    0x6b17011f, /* cmp w8,w23 */
    0x54000041, /* b.ne _active+0x20 */
    0x97ffff78, /* bl _commit */
    0x00000031, /* b back */
    /* reply */
    0x350000a0, /* cbnz w0,_reply+0x14 */
    0xf94073e0, /* ldr x0,[sp,#0xe0] */
    0xb940b3e1, /* ldr w1,[sp,#0xb0] */
    0x97ffff81, /* bl _inject */
    0xb5000040, /* cbnz x0,_reply+0x18 */
    0x00000032, /* b original */
    0x00000033, /* b copy out */
    /* "IODTNVRAM" */
    0x54444f49,0x4152564e,0x0000004d,
    /* "com.apple.System.aks.cpg" */
    0x2e6d6f63,0x6c707061,0x79532e65,0x6d657473,0x736b612e,0x6770632e,0x00000000,
    /* "IONVRAM-FORCESYNCNOW-PROPERTY" */
    0x564e4f49,0x2d4d4152,0x43524f46,0x4e595345,0x574f4e43,0x4f52502d,0x54524550,0x00000059,
};
enum { AP_WORDS=sizeof(ap_code)/4,AP_TEXT=276,AP_CHANGED=244,AP_ACTIVE=260,AP_ROOM=AP_WORDS+2,AP_REPLY=269 };

struct ap_table { uint64_t encoder[128];size_t at[128];unsigned count; }; /* at: file offset of the pointer */
static void ap_commands(struct kernel *k,const struct kext_info *ki,struct ap_table *t) {
    unsigned found=0;
    for(int s=0;s<ki->nseg;s++) {
        const struct seg_info *seg=&ki->segs[s];
        if(!strncmp(seg->name,"__TEXT",6) || !strcmp(seg->name,"__LINKEDIT"))continue;
        int64_t fo=vm_to_fileoff(k,seg->vmaddr);
        if(fo<0 || seg->filesize>k->len-(uint64_t)fo)continue;
        const uint8_t *d=k->data+fo;
        for(size_t stride=72;stride<=80;stride+=8)
            for(size_t o=0;o+stride*50<=seg->filesize;o+=8) {
                unsigned n=0;
                while(n<128 && o+(n+1)*stride<=seg->filesize && u32(d+o+n*stride)==n && (!n || u64(d+o+n*stride+16)))n++;
                if(n<50)continue;
                if(n==128)ap_fail("command table is too long");
                for(unsigned i=0;i<n;i++){ t->encoder[i]=u64(d+o+i*stride+16);t->at[i]=(size_t)fo+o+i*stride+16; }
                t->count=n;found++;
            }
    }
    if(found!=1)ap_fail("command table not found exactly once");
}
static uint64_t ap_symbol(struct kernel *k,const char *name) {
    uint64_t result=0;
    for(uint32_t i=0;i<k->nsyms;i++) {
        const uint8_t *s=k->data+k->symoff+i*16;
        if(!u64(s+8) || strcmp(name,(char *)k->data+k->stroff+u32(s)))continue;
        if(result && result!=u64(s+8))ap_fail("a kernel symbol is ambiguous");
        result=u64(s+8);
    }
    if(!result) { fprintf(stderr,"AppleSEPKeyStore passcode generation: kernel has no %s\n",name);exit(1); }
    return result;
}
/* The IORegistryEntry methods that the code calls by position. */
static void ap_methods(struct kernel *k) {
    static const struct { uint32_t slot;const char *name; } want[]={
        {0x28,"__ZNK8OSObject7releaseEv"},{0xd0,"__ZN15IORegistryEntry11setPropertyEPKcS1_"},
        {0xe8,"__ZN15IORegistryEntry11setPropertyEPKcPvj"},{0x118,"__ZNK15IORegistryEntry11getPropertyEPKc"}};
    int64_t fo=vm_to_fileoff(k,ap_symbol(k,"__ZTV15IORegistryEntry"));
    if(fo<0 || k->len-(uint64_t)fo<0x130)ap_fail("IORegistryEntry has no method table");
    for(unsigned i=0;i<4;i++)
        if(u64(k->data+fo+16+want[i].slot)!=ap_symbol(k,want[i].name))ap_fail("IORegistryEntry methods have moved");
}
/* The only place with these instructions; mask 0 matches a call or branch. */
static size_t ap_find(const struct cx_code *c,const uint32_t *want,unsigned n,const char *what) {
    size_t at=0;unsigned found=0;
    for(size_t i=0;i+n<=c->count;i++) {
        unsigned j=0;
        while(j<n && (want[j]==0x94000000 || want[j]==0x14000000?(c->w[i+j]&0xfc000000)==want[j]:c->w[i+j]==want[j]))j++;
        if(j==n){at=i;found++;}
    }
    if(found!=1)ap_fail(what);
    return at;
}
/* Start of the one function that sends this command, from one or more places.
 * With refuse, it no longer sends but returns the SEP's error. */
static size_t ap_senders(const struct cx_code *c,unsigned command,bool refuse) {
    size_t f=SIZE_MAX;
    for(size_t i=0;i+3<c->count;i++) {
        if(c->w[i]!=(0x52800001|command<<5))continue;
        for(size_t j=i+1;j<=i+3;j++) {
            if((c->w[j]&0xfffffc1f)!=0xd63f0000)continue;
            size_t start=cx_start(c,i);
            if(f!=SIZE_MAX && f!=start)ap_fail("command is sent by more than one function");
            f=start;
            if(refuse)c->w[j]=AP_NO_COMMAND;
            break;
        }
    }
    return f;
}
static size_t ap_sender(const struct cx_code *c,unsigned command,bool refuse) {
    size_t f=ap_senders(c,command,refuse);
    if(f==SIZE_MAX)ap_fail("command is not sent");
    return f;
}
static uint32_t ap_branch(uint32_t op,uint64_t from,uint64_t to) {
    int64_t d=(int64_t)(to-from)/4;
    if(d<-(1<<25) || d>=1<<25)ap_fail("branch is out of range");
    return op|((uint32_t)d&0x3ffffff);
}
static uint32_t ap_adrp(unsigned reg,uint64_t from,uint64_t to) {
    int64_t d=(int64_t)((to&~0xfffull)-(from&~0xfffull))/4096;
    if(d<-(1<<20) || d>=1<<20)ap_fail("address is out of range");
    return 0x90000000|((uint32_t)d&3)<<29|((uint32_t)(d>>2)&0x7ffff)<<5|reg;
}
static bool ap_zero(const uint8_t *p,size_t n) {
    while(n && !*p){p++;n--;}
    return !n;
}
/* Alignment padding between the data of two kexts, the nearest to this driver.
 * Kext data starts at multiples of 64, so less than that can lie in between and
 * nothing was ever placed there: the graft only uses holes of 64 bytes and more.
 * Larger holes are not taken, because grafted constants in them have no segment
 * that would show which of their zeros are in use. */
static uint64_t ap_padding(struct kernel *k,uint64_t near) {
    static struct { uint64_t lo,hi; } used[1024];unsigned n=0;
    int di=seg_by_name(k,"__PRELINK_DATA"),ti=seg_by_name(k,"__PRELINK_TEXT");
    if(di<0 || ti<0)ap_fail("kernel has no kext data");
    const struct seg_info *d=&k->segs[di],*t=&k->segs[ti];
    for(uint64_t pos=0;pos+sizeof(struct mach_header_64)<=t->filesize;pos+=4) {
        const uint8_t *p=k->data+t->fileoff+pos;struct mach_header_64 mh;memcpy(&mh,p,sizeof(mh));
        if(mh.magic!=MH_MAGIC_64 || mh.cputype!=0x0100000c)continue;
        if(mh.sizeofcmds>t->filesize-pos-sizeof(mh))ap_fail("invalid kext header");
        const uint8_t *c=p+sizeof(mh),*end=c+mh.sizeofcmds;
        for(uint32_t i=0;i<mh.ncmds && end-c>=8;i++) {
            uint32_t size=u32(c+4);struct segment_command_64 sc;
            if(size<8 || size>(size_t)(end-c))break;
            if(u32(c)==LC_SEGMENT_64 && size>=sizeof(sc)) {
                memcpy(&sc,c,sizeof(sc));
                if(sc.vmsize && sc.vmaddr>=d->vmaddr && sc.vmaddr-d->vmaddr<d->filesize) {
                    if(n==sizeof(used)/sizeof(*used))ap_fail("too many kexts");
                    used[n].lo=sc.vmaddr;used[n++].hi=sc.vmaddr+sc.vmsize;
                }
            }
            c+=size;
        }
    }
    uint64_t best=0,distance=UINT64_MAX;
    for(unsigned i=0;i<n;i++) {
        uint64_t lo=used[i].hi,at=(lo+7)&~7ull,next=UINT64_MAX;bool inside=false;
        for(unsigned j=0;j<n;j++) {
            if(used[j].lo<=lo && used[j].hi>lo)inside=true;
            if(used[j].lo>=lo && used[j].lo<next)next=used[j].lo;
        }
        if(inside || next==UINT64_MAX || (next&63) || next-lo>=64 || next<at+AP_STATE)continue;
        int64_t fo=vm_to_fileoff(k,lo);
        if(fo<0 || next-lo>k->len-(uint64_t)fo || !ap_zero(k->data+fo,next-lo))continue;
        uint64_t away=at>near?at-near:near-at;
        if(away<distance){distance=away;best=at;}
    }
    return best;
}
static void aks_passcode_generation(uint8_t *out,size_t len,struct kernel *donor) {
    /* change passcode: cmp w21,#0; cset w8,eq; ldr w9,[sp,#0xa0]; cmp w9,#0; cset w9,ne;
     * ldrsw x10,[sp,#0xc0]; tst w8,w9; csinv x8,x10,xzr,ne; csel w0,wzr,w21,ne; ldr x9,[x20,#0x48] */
    static const uint32_t changed[]={0x710002bf,0x1a9f17e8,0xb940a3e9,0x7100013f,0x1a9f07e9,0xb980c3ea,0x6a09011f,0xda9f1148,0x1a9513e0,0xf9402689};
    /* activate keybag: mov x1,x21; mov x2,x23; mov x3,x22; mov x4,x0; bl; mov x19,x0 */
    static const uint32_t active[]={0xaa1503e1,0xaa1703e2,0xaa1603e3,0xaa0003e4,0x94000000,0xaa0003f3};
    /* configuration: add x4,sp,#0xe0; add x5,sp,#0xb0; mov x1,#0; mov x2,x21; bl; bl; b */
    static const uint32_t reply[]={0x910383e4,0x9102c3e5,0xd2800001,0xaa1503e2,0x94000000,0x94000000,0x14000000};
    static const char *const calls[]={NULL,"__ZN9IOService15serviceMatchingEPKcP12OSDictionary",
        "__ZN9IOService22waitForMatchingServiceEP12OSDictionaryy","__ZN15OSMetaClassBase12safeMetaCastEPKS_PK11OSMetaClass",
        "__ZNK6OSData9getLengthEv","__ZNK6OSData14getBytesNoCopyEv","_thread_call_allocate","_thread_call_enter","_IOSleep",
        "__ZN6OSData9withBytesEPKvj","__ZN6OSData11appendBytesEPKvj"};
    static struct kernel k;
    static struct kext_info ki,old;
    static struct code_image image;
    static struct cx_code c;
    static struct ap_table now,before;
    k.data=out;k.len=len;parse_kernel(&k);
    if(!load_kext_image(&k,AKS_KEXT,&ki) || !load_kext_image(donor,AKS_KEXT,&old))ap_fail("driver not found");
    private_code_image(&k,&ki,&image);
    c.w=image.raw;c.count=image.count;
    /* Only iPadOS 17 has key class 17; see part 3. */
    bool expires=false;
    const struct seg_info *data=NULL;
    for(int s=0;s<ki.nseg;s++) {
        if(!strcmp(ki.segs[s].name,"__DATA"))data=&ki.segs[s];
        if(strncmp(ki.segs[s].name,"__TEXT",6))continue;
        int64_t fo=vm_to_fileoff(&k,ki.segs[s].vmaddr);
        if(fo>=0 && ki.segs[s].filesize<=len-(uint64_t)fo)
            expires|=memmem(out+fo,ki.segs[s].filesize,"cx expired",sizeof("cx expired"))!=NULL;
    }
    if(!expires)return;

#define AP_FIND(list,what) ap_find(&c,list,sizeof(list)/4,what)
    size_t ch=AP_FIND(changed,"passcode change not found exactly once");
    size_t ac=AP_FIND(active,"keybag activation not found exactly once")+5;
    size_t re=AP_FIND(reply,"configuration reply not found exactly once")+6;
#undef AP_FIND
    /* Configuration is command 35, activation 13 (one call further down). */
    size_t f=cx_bl(&c,re-2),g=cx_bl(&c,ac-1);
    if(f==SIZE_MAX || ap_sender(&c,35,false)!=f)ap_fail("configuration reply is not that of command 35");
    size_t s13=ap_sender(&c,13,false);bool sends=false;
    if(g==SIZE_MAX)ap_fail("keybag activation is not called as expected");
    for(size_t i=g+1;i<c.count && !aks_function_start(c.w[i]) && !sends;i++)sends=cx_bl(&c,i)==s13;
    if(!sends)ap_fail("keybag activation does not send command 13");
    /* mov x22,x0; cbnz w0; ldr x0,[sp,#0xe0]; ldr w1,[sp,#0xb0]; bl; cbz x0 */
    size_t done=re+(size_t)sx(c.w[re]&0x3ffffff,26);
    if(done>=c.count || done+6>c.count || c.w[done]!=0xaa0003f6 || (c.w[done+1]&0xff00001f)!=0x35000000 || c.w[done+2]!=0xf94073e0 ||
       c.w[done+3]!=0xb940b3e1 || (c.w[done+4]&0xfc000000)!=0x94000000 || (c.w[done+5]&0xff00001f)!=0xb4000000)
        ap_fail("configuration reply is not copied out as expected");

    /* Room: the encoders of the last commands, which follow each other. */
    ap_commands(&k,&ki,&now);ap_commands(donor,&old,&before);
    /* 17.4 has a command at the end that nothing sends; leave it alone. */
    unsigned top=now.count;
    while(top>before.count && ap_senders(&c,top-1,false)==SIZE_MAX)top--;
    if(top<before.count+AP_NEW)ap_fail("not enough commands that the 15.x driver does not have");
    size_t room=0,end;
    for(unsigned i=top-AP_NEW;i<top;i++) {
        uint64_t e=now.encoder[i];
        if(e<image.base || (e&3) || (e-image.base)/4>=c.count || (i>top-AP_NEW && e<=now.encoder[i-1]))
            ap_fail("encoders are not laid out as expected");
        if(!aks_function_start(c.w[(e-image.base)/4]))ap_fail("encoder does not start as expected");
    }
    room=(now.encoder[top-AP_NEW]-image.base)/4;
    size_t last=(now.encoder[top-1]-image.base)/4;
    for(end=last+1;end<c.count && !aks_function_start(c.w[end]);end++){}
    if(end-room<AP_ROOM)ap_fail("not enough room");
    end=room+AP_ROOM;
    for(size_t i=0;i<c.count;i++) {
        uint64_t t;bool always;size_t to=cx_bl(&c,i);
        if(i>=room && i<end)continue;
        if(to==SIZE_MAX && a64_branch_target(c.w[i],i*4,&t,&always))to=t/4;
        if(to!=SIZE_MAX && to>=room && to<end) {
            /* The rest of the last encoder may branch back into it. */
            if(i<end || i>=last+512 || to<last)ap_fail("encoders are used elsewhere");
            for(size_t j=end;j<=i;j++)if(aks_function_start(c.w[j]))ap_fail("encoders are used elsewhere");
        }
        /* adrp + add of an address in there */
        if((c.w[i]&0x9f000000)==0x90000000 && i+1<c.count && (c.w[i+1]&0xffc003e0)==(0x91000000|(c.w[i]&31)<<5)) {
            int64_t page=sx((c.w[i]>>5&0x7ffff)<<2|(c.w[i]>>29&3),21);
            uint64_t a=((image.base+i*4)&~0xfffull)+(uint64_t)(page*4096)+(c.w[i+1]>>10&4095);
            if(a>=image.base+room*4 && a<image.base+end*4)ap_fail("encoders are used elsewhere");
        }
    }
    /* State: unused bytes between this driver's data and that of the next one,
     * which starts at a multiple of 64. */
    if(!data)ap_fail("driver has no data");
    uint64_t state=(data->vmaddr+data->vmsize+7)&~7ull;
    int64_t sfo=vm_to_fileoff(&k,state);
    if(sfo<0 || len-(uint64_t)sfo<AP_STATE || ((state+AP_STATE-1)^(state-1))&~63ull || !ap_zero(out+sfo,AP_STATE)) {
        /* 18.0 fills that block up; use the padding behind another kext. */
        state=ap_padding(&k,state);
        if(!state)ap_fail("no unused data found");
        printf("  Passcode generation is kept at %llx, in the padding between two kexts\n",(unsigned long long)state);
    }
    ap_methods(&k);

    /* 18.0 has one among them that nothing sends either. */
    for(unsigned i=top-AP_NEW;i<top;i++)(void)ap_senders(&c,i,true);
    uint64_t meta=ap_symbol(&k,"__ZN6OSData9metaClassE");
    for(size_t i=0;i<AP_WORDS;i++) {
        uint32_t w=ap_code[i];uint64_t at=image.base+(room+i)*4;
        if(i<AP_TEXT && w<0x100) {
            if(w && w<sizeof(calls)/sizeof(*calls))w=ap_branch(0x94000000,at,ap_symbol(&k,calls[w]));
            else switch(w) {
                case 0x20:w=ap_adrp(19,at,state);break;
                case 0x21:w=0x91000273|(uint32_t)(state&4095)<<10;break;
                case 0x22:w=ap_adrp(1,at,meta);break;
                case 0x23:if(meta&7)ap_fail("unaligned symbol");w=0xf9400021|(uint32_t)((meta&4095)/8)<<10;break;
                case 0x24:w=ap_adrp(8,at,state+0x14);break;
                case 0x25:w=0xb9400108|(uint32_t)(((state+0x14)&4095)/4)<<10;break;
                case 0x30:w=ap_branch(0x14000000,at,image.base+(ch+1)*4);break;
                case 0x31:w=ap_branch(0x14000000,at,image.base+(ac+1)*4);break;
                case 0x32:w=ap_branch(0x14000000,at,image.base+done*4);break;
                case 0x33:w=ap_branch(0x14000000,at,image.base+(done+5)*4);break;
                default:ap_fail("unknown placeholder");
            }
        }
        c.w[room+i]=w;
    }
    /* Nothing sends these commands any more; an encoder that only fails, to be sure. */
    c.w[room+AP_WORDS]=AP_NO_COMMAND;c.w[room+AP_WORDS+1]=0xd65f03c0;
    uint64_t refuse=image.base+(room+AP_WORDS)*4;
    for(unsigned i=top-AP_NEW;i<top;i++)memcpy(out+now.at[i],&refuse,8);
    c.w[ch]=ap_branch(0x14000000,ch*4,(room+AP_CHANGED)*4);
    c.w[ac]=ap_branch(0x14000000,ac*4,(room+AP_ACTIVE)*4);
    c.w[re]=ap_branch(0x14000000,re*4,(room+AP_REPLY)*4);

    int64_t fo=vm_to_fileoff(&k,image.base);
    if(fo<0 || c.count*4>len-(uint64_t)fo)ap_fail("driver has no file backing");
    memcpy(out+fo,c.w,c.count*4);
    printf("\nSEP protocol (part 4): Keep the passcode generation, which the 15.x SEP does not have\n"
           "  Counted in NVRAM (com.apple.System.aks.cpg); set the passcode again once to get its own passcode screen\n");
}
