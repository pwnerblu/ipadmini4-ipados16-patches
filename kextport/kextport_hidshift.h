/*
 * Oscar HID vtable shift (Darwin 21 donor -> Darwin 22 receiver).
 *
 * Darwin 22 added one virtual method to the end of IOHIDEventService (and
 * Darwin 23.4 a second one), so every
 * method AppleEmbeddedHIDEventService and its subclasses add after it moved up
 * that many slots.  A graft that keeps the donor's vtable layout is then called
 * through the wrong slots by the receiver's IOHIDFamily: at start it asks for
 * "Orientation" and gets the placement, then asks for "Placement" and runs an
 * event dispatch method with garbage arguments.
 *
 * check_vtable() records where the receiver's base vtable grew.  This module
 * then, for the HID service classes of the kexts in hidshift_specs only:
 *   1. moves the slots after the insertion point up and fills the gap with the
 *      receiver's own methods.  The null entry clang emits after each kext
 *      vtable becomes a slot, and with two methods also the first word of the
 *      next vtable's header (offset to top): only RTTI, which kexts do not
 *      have, would read it;
 *   2. adds the newly used slots to the KASLR table;
 *   3. raises the slot offset in Oscar's own virtual calls on those classes.
 *
 * Nothing is addressed by fixed offset.  Tables are recognised by the donor
 * base methods they inherit, call sites by which class's code they are in.
 * Any count that is not what the 15.8.x kext has aborts the graft.
 *
 * Included by kextport-tvos.c after translate().
 */
#ifndef KEXTPORT_HIDSHIFT_H
#define KEXTPORT_HIDSHIFT_H

#define HIDSHIFT_TABLES   6u   /* most tables in one kext */
#define HIDSHIFT_SLOTS    2u   /* most methods inserted */

/* What each donor kext is known to contain. */
struct hidshift_spec {
    const char *kext;
    unsigned tables;   /* classes derived from the grown base */
    unsigned calls;    /* "ldr xN,[vtable,#slot]" on the service itself */
    unsigned supers;   /* direct calls into another table of the same kext */
};
static const struct hidshift_spec hidshift_specs[] = {
    { "AppleOscar", 6, 9, 1 },           /* HIDEventService, Accel, Gyro, Compass, Pressure, CMA */
    /* AppleMesaShim adds no methods and calls none of the moved ones; its code
     * lies among other classes that use the same slot numbers for their own
     * methods, so the call scan is replaced by a check that it inherits them. */
    { "AppleBiometricSensor", 1, 0, 0 },
};

struct hid_table { uint64_t vm; unsigned slots; };

static uint64_t hid_src(struct kernel *k,uint64_t vm) {
    int64_t f=vm_to_fileoff(k,vm);
    if(f<0 || k->len-(uint64_t)f<8){fprintf(stderr,"HID shift: address %llx not in donor\n",(unsigned long long)vm);exit(1);}
    return u64(k->data+f);
}
/* Slot s of the output's copy of a table.  Slots past the donor's last one are
 * found from the table itself: what follows it may have been placed elsewhere. */
static uint8_t *hid_out(uint8_t *out,struct placement *pl,struct seg_info *dc,uint64_t table,unsigned s,uint64_t *slot) {
    uint64_t v=pl->dconst_vm+(table-dc->vmaddr),f=pl->dconst_fo+(table-dc->vmaddr);
    if(pl->nro) {
        const struct ro_page *r=NULL;
        for(unsigned i=0;i<pl->nro && !r;i++)if(table>=pl->ro[i].lo && table<pl->ro[i].hi)r=&pl->ro[i];
        if(r && table+(s+1)*8ULL>r->hi+r->room && pass_argv && !getenv(HIDSHIFT_ROOM_ENV)) {
            /* Nothing has been written yet: start this pass again with room. */
            printf("  HID vtables: packed too tightly for the added methods, repeating this pass with room\n");
            fflush(stdout);
            if(!setenv(HIDSHIFT_ROOM_ENV,"1",1))execv(pass_argv[0],pass_argv);
            perror("repeat pass");exit(1);
        }
        if(!r || table+(s+1)*8ULL>r->hi+r->room || !ro_location(pl,table,8,&v,&f)) {
            fprintf(stderr,"HID shift: no room for slot %u of the vtable\n",s);exit(1);
        }
    }
    *slot=v+s*8ULL; return out+f+s*8ULL;
}

/* Returns the number of KASLR offsets written to new_offsets. */
static int shift_hid_vtables(const struct hidshift_spec *spec,uint8_t *out,struct kernel *src,struct kernel *dst,
                                   struct kext_info *ki,struct placement *pl,
                                   uint64_t kaslr_base,uint32_t *new_offsets) {
    struct seg_info *dc=NULL,*te=NULL;
    for(int i=0;i<ki->nseg;i++) {
        if(!strcmp(ki->segs[i].name,"__DATA_CONST"))dc=&ki->segs[i];
        if(!strcmp(ki->segs[i].name,"__TEXT_EXEC"))te=&ki->segs[i];
    }
    if(!dc || !te || pl->nchunks>1){fprintf(stderr,"HID shift: unsupported %s layout\n",spec->kext);exit(1);}

    /* The longest grown base is the direct parent of the kext's HID classes. */
    const struct vtable_growth *g=NULL;
    for(unsigned i=0;i<nvtable_growth;i++)
        if(vtable_growth[i].shifted && (!g || vtable_growth[i].slots>g->slots))g=&vtable_growth[i];
    if(!g) {
        /* A base that is longer in any other way must not pass for unchanged. */
        if(nvtable_growth){fprintf(stderr,"HID shift: the receiver's HID classes changed in an unknown way\n");exit(1);}
        printf("  HID vtables: receiver base layout unchanged, no shift\n");return 0;
    }
    unsigned ins=g->first,by=g->by;uint64_t gap[HIDSHIFT_SLOTS];
    if(!by || by>HIDSHIFT_SLOTS){fprintf(stderr,"HID shift: %u methods inserted, at most %u supported\n",by,HIDSHIFT_SLOTS);exit(1);}
    for(unsigned i=0;i<by;i++)gap[i]=u64(dst->data+vm_to_fileoff(dst,g->dst+(ins+i+2)*8));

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
    if(nt!=spec->tables){fprintf(stderr,"HID shift: %u vtables, expected %u\n",nt,spec->tables);exit(1);}

    bool inherits=!spec->calls && !spec->supers;
    for(unsigned i=0;i<nt && inherits;i++)
        for(unsigned s=ins;s<t[i].slots;s++)
            if(t[i].slots!=g->slots || hid_src(src,t[i].vm+s*8)!=hid_src(src,g->src+(s+2)*8)) {
                fprintf(stderr,"HID shift: %s overrides a moved method\n",spec->kext);exit(1);
            }

    /* 2. Code range of each group of classes, from their own methods.  The
     *    parent's and sensors' methods are one block; CMA's are another, after
     *    the unrelated AppleOscarUserClient and AppleOscarCPU code. */
    struct { uint64_t lo,hi; } range[HIDSHIFT_TABLES]; unsigned nr=0;
    uint64_t te_end=te->vmaddr+te->filesize;
    for(unsigned i=0;i<nt && !inherits;i++) {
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

    /* 3. Raise the slot offset in the kext's own calls. */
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
            write32(out+of,w+(by<<10));
        }
    }
    if(calls!=spec->calls || supers!=spec->supers) {
        fprintf(stderr,"HID shift: found %u calls and %u super calls, expected %u and %u\n",
                calls,supers,spec->calls,spec->supers);exit(1);
    }

    /* 4. Move the slots. */
    int added=0; uint64_t vm;
    for(unsigned i=0;i<nt;i++) {
        for(unsigned s=t[i].slots;s<t[i].slots+3;s++)
            if(hid_src(src,t[i].vm+s*8) || (s<t[i].slots+by && u64(hid_out(out,pl,dc,t[i].vm,s,&vm)))) {
                fprintf(stderr,"HID shift: no free slot after vtable\n");exit(1);
            }
        for(unsigned s=t[i].slots+by-1;s>=ins+by;s--) {
            uint64_t v=u64(hid_out(out,pl,dc,t[i].vm,s-by,&vm));
            memcpy(hid_out(out,pl,dc,t[i].vm,s,&vm),&v,8);
            if(s>=t[i].slots)new_offsets[added++]=(uint32_t)(vm-kaslr_base);
        }
        for(unsigned s=0;s<by;s++)memcpy(hid_out(out,pl,dc,t[i].vm,ins+s,&vm),&gap[s],8);
    }
    printf("  HID vtables: %u tables shifted at slot %u (+%x)",nt,ins,ins*8);
    if(by>1)printf(" by %u",by);
    printf(", %u calls and %u super call adjusted\n",calls,supers);
    return added;
}

#endif
