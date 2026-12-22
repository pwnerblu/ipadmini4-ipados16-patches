/*
 * Oscar HID vtable shift (Darwin 21 donor -> Darwin 22 receiver).
 *
 * Darwin 22 added one virtual method to the end of IOHIDEventService, so every
 * method AppleEmbeddedHIDEventService and its subclasses add after it moved up
 * one slot.  A graft that keeps the donor's vtable layout is then called
 * through the wrong slots by the receiver's IOHIDFamily: at start it asks for
 * "Orientation" and gets the placement, then asks for "Placement" and runs an
 * event dispatch method with garbage arguments.
 *
 * check_vtable() records where the receiver's base vtable grew.  This module
 * then, for AppleOscar's HID service classes only:
 *   1. moves the slots after the insertion point up by one and fills the gap
 *      with the receiver's own method (the null entry clang emits after each
 *      kext vtable becomes the last slot);
 *   2. adds the newly used slot to the KASLR table;
 *   3. raises the slot offset in Oscar's own virtual calls on those classes.
 *
 * Nothing is addressed by fixed offset.  Tables are recognised by the donor
 * base methods they inherit, call sites by which class's code they are in.
 * Any count that is not what the 15.8.x AppleOscar has aborts the graft.
 *
 * Included by kextport-tvos.c after translate().
 */
#ifndef KEXTPORT_HIDSHIFT_H
#define KEXTPORT_HIDSHIFT_H

#define HIDSHIFT_TABLES   6u   /* HIDEventService, Accel, Gyro, Compass, Pressure, CMA */
#define HIDSHIFT_CALLS    9u   /* "ldr xN,[vtable,#slot]" on the service itself */
#define HIDSHIFT_SUPERS   1u   /* CMA's direct call into the parent's table */

struct hid_table { uint64_t vm; unsigned slots; };

static uint64_t hid_src(struct kernel *k,uint64_t vm) {
    int64_t f=vm_to_fileoff(k,vm);
    if(f<0 || k->len-(uint64_t)f<8){fprintf(stderr,"HID shift: address %llx not in donor\n",(unsigned long long)vm);exit(1);}
    return u64(k->data+f);
}
static uint8_t *hid_out(uint8_t *out,struct placement *pl,struct seg_info *dc,uint64_t vm,uint64_t *slot) {
    uint64_t v=pl->dconst_vm+(vm-dc->vmaddr),f=pl->dconst_fo+(vm-dc->vmaddr);
    if(pl->nro && !ro_location(pl,vm,8,&v,&f)){fprintf(stderr,"HID shift: vtable slot crosses an extent\n");exit(1);}
    *slot=v; return out+f;
}

/* Returns the number of KASLR offsets written to new_offsets. */
static int shift_oscar_hid_vtables(uint8_t *out,struct kernel *src,struct kernel *dst,
                                   struct kext_info *ki,struct placement *pl,
                                   uint64_t kaslr_base,uint32_t *new_offsets) {
    struct seg_info *dc=NULL,*te=NULL;
    for(int i=0;i<ki->nseg;i++) {
        if(!strcmp(ki->segs[i].name,"__DATA_CONST"))dc=&ki->segs[i];
        if(!strcmp(ki->segs[i].name,"__TEXT_EXEC"))te=&ki->segs[i];
    }
    if(!dc || !te || pl->nchunks>1){fprintf(stderr,"HID shift: unsupported AppleOscar layout\n");exit(1);}

    /* The longest grown base is the direct parent of Oscar's HID classes. */
    const struct vtable_growth *g=NULL;
    for(unsigned i=0;i<nvtable_growth;i++)
        if(vtable_growth[i].shifted && (!g || vtable_growth[i].slots>g->slots))g=&vtable_growth[i];
    if(!g){printf("  HID vtables: receiver base layout unchanged, no shift\n");return 0;}
    unsigned ins=g->first;
    uint64_t gap=u64(dst->data+vm_to_fileoff(dst,g->dst+(ins+2)*8));

    /* 1. Find the tables: same donor methods in the slots just after the
     *    insertion point as the donor's parent class. */
    struct hid_table t[HIDSHIFT_TABLES]; unsigned nt=0;
    unsigned probe=g->slots-ins<6?g->slots-ins:6;
    for(uint64_t a=dc->vmaddr;a+(g->slots+4)*8ULL<=dc->vmaddr+dc->filesize;a+=8) {
        if(hid_src(src,a) || hid_src(src,a+8) || !hid_src(src,a+16))continue;
        unsigned k=0;
        while(k<probe && hid_src(src,a+(ins+k+2)*8)==hid_src(src,g->src+(ins+k+2)*8))k++;
        if(k<probe)continue;
        unsigned n=0; while(a+(n+3)*8ULL<=dc->vmaddr+dc->filesize && hid_src(src,a+(n+2)*8))n++;
        if(n<g->slots)continue;
        if(nt==HIDSHIFT_TABLES){fprintf(stderr,"HID shift: too many vtables\n");exit(1);}
        t[nt++]=(struct hid_table){a+16,n};
    }
    if(nt!=HIDSHIFT_TABLES){fprintf(stderr,"HID shift: %u vtables, expected %u\n",nt,HIDSHIFT_TABLES);exit(1);}

    /* 2. Code range of each group of classes, from their own methods.  The
     *    parent's and sensors' methods are one block; CMA's are another, after
     *    the unrelated AppleOscarUserClient and AppleOscarCPU code. */
    struct { uint64_t lo,hi; } range[HIDSHIFT_TABLES]; unsigned nr=0;
    uint64_t te_end=te->vmaddr+te->filesize;
    for(unsigned i=0;i<nt;i++) {
        uint64_t lo=UINT64_MAX,hi=0;
        for(unsigned s=0;s<t[i].slots;s++) {
            uint64_t v=hid_src(src,t[i].vm+s*8);
            if(v<te->vmaddr || v>=te_end)continue;
            bool inherited=false;
            for(unsigned j=0;j<i && !inherited;j++)
                for(unsigned q=0;q<t[j].slots;q++)if(hid_src(src,t[j].vm+q*8)==v){inherited=true;break;}
            if(inherited)continue;
            if(v<lo)lo=v;
            if(v>hi)hi=v;
        }
        if(!hi)continue;
        /* Extend to the next method referenced by any Oscar table. */
        uint64_t end=te_end;
        for(uint64_t a=dc->vmaddr;a+8<=dc->vmaddr+dc->filesize;a+=8) {
            uint64_t v=hid_src(src,a);
            if(v>hi && v<end && !(v&3))end=v;
        }
        range[nr].lo=lo;range[nr++].hi=end;
    }

    /* 3. Raise the slot offset in Oscar's own calls. */
    unsigned calls=0,supers=0; uint32_t lo=ins*8,hi=t[0].slots*8;
    for(unsigned i=0;i<nr;i++) {
        for(uint64_t pc=range[i].lo;pc<range[i].hi;pc+=4) {
            bool seen=false;
            for(unsigned j=0;j<i;j++)if(pc>=range[j].lo && pc<range[j].hi)seen=true;
            if(seen)continue;
            int64_t f=vm_to_fileoff(src,pc); uint32_t w=u32(src->data+f);
            if((w&0xffc00000)!=0xf9400000)continue;           /* ldr x,[x,#imm] */
            uint32_t off=((w>>10)&0xfff)*8,rn=(w>>5)&31; bool match=false;
            for(unsigned b=1;b<=8 && pc>=te->vmaddr+b*4;b++) {
                uint32_t p=u32(src->data+f-b*4);
                if((p&0xfffffc1f)==(0xf9400000|rn)) {          /* ldr rn,[obj] */
                    if(off>=lo && off<hi){match=true;calls++;}
                    break;
                }
                if((p&0xffc0001f)==(0x91000000|rn)) {          /* add rn,page,#lo */
                    uint32_t q=u32(src->data+f-b*4-4);
                    if((q&0x9f00001f)!=(0x90000000|((p>>5)&31)))break;
                    int64_t im=(int64_t)((((q>>5)&0x7ffff)<<2)|((q>>29)&3));
                    if(im&(1<<20))im-=1<<21;
                    uint64_t base=((pc-b*4-4)&~0xfffULL)+(uint64_t)(im*4096)+((p>>10)&0xfff);
                    for(unsigned j=0;j<nt;j++)                 /* table symbol = slots-16 */
                        if(base==t[j].vm-16 && off>=lo+16 && off<hi+16){match=true;supers++;}
                    break;
                }
                if((p&31)==rn && (p&0xffc00000)==0xf9400000)break;
            }
            if(!match)continue;
            uint64_t of=pl->texec_fo+(pc-te->vmaddr);
            if(u32(out+of)!=w){fprintf(stderr,"HID shift: call at %llx was already changed\n",(unsigned long long)pc);exit(1);}
            write32(out+of,w+(1u<<10));
        }
    }
    if(calls!=HIDSHIFT_CALLS || supers!=HIDSHIFT_SUPERS) {
        fprintf(stderr,"HID shift: found %u calls and %u super calls, expected %u and %u\n",
                calls,supers,HIDSHIFT_CALLS,HIDSHIFT_SUPERS);exit(1);
    }

    /* 4. Move the slots. */
    int added=0; uint64_t vm;
    for(unsigned i=0;i<nt;i++) {
        for(unsigned s=t[i].slots;s<t[i].slots+3;s++)
            if(hid_src(src,t[i].vm+s*8) || u64(hid_out(out,pl,dc,t[i].vm+s*8,&vm))) {
                fprintf(stderr,"HID shift: no free slot after vtable\n");exit(1);
            }
        for(unsigned s=t[i].slots;s>ins;s--) {
            uint64_t v=u64(hid_out(out,pl,dc,t[i].vm+(s-1)*8,&vm));
            memcpy(hid_out(out,pl,dc,t[i].vm+s*8,&vm),&v,8);
            if(s==t[i].slots)new_offsets[added++]=(uint32_t)(vm-kaslr_base);
        }
        memcpy(hid_out(out,pl,dc,t[i].vm+ins*8,&vm),&gap,8);
    }
    printf("  HID vtables: %u tables shifted at slot %u (+%x), %u calls and %u super call adjusted\n",
           nt,ins,ins*8,calls,supers);
    return added;
}

#endif
