/*
 * Accessory manager calls of IOMikeyBusFamily (Darwin 23.4).
 *
 * Darwin 23 gave IOAccessoryManager a new parent class, so its own methods all
 * moved up (14 slots in 17.0-17.2, 16 in 17.4).  IOMikeyBusDockPort calls a few
 * of them by their donor slot.  In 17.0-17.2 the first of these calls happens
 * to reach a harmless getter; in 17.4 it reaches a method that takes a string,
 * and the kernel panics in strcmp when the codec driver starts.
 *
 * No donor class derives from IOAccessoryManager, so only the calls have to
 * follow.  They use the same slot numbers as calls on other classes: each
 * method of the dock port class is therefore walked while keeping track of
 * which registers hold a manager.  Such an object is known to come from
 *   - the member that the class's getter passes to the manager's lookup method,
 *   - that getter itself, called on this object,
 *   - a metaclass cast to IOAccessoryManager or IOAccessoryManagerAID.
 * A call with one of the moved slot numbers on anything unknown aborts.
 *
 * Runs before shift_audio_vtables() and updates the as_kext's copy of the code,
 * so that this one sees the corrected calls.
 *
 * Included by kextport-tvos.c after kextport_audioshift.h.
 */
#ifndef KEXTPORT_ACCESSORY_H
#define KEXTPORT_ACCESSORY_H

#define ACCESSORY_KEXT "IOMikeyBusFamily"

static _Noreturn void ac_fail(const char *what,uint64_t at) {
    fprintf(stderr,"Accessory calls: %s (%llx)\n",what,(unsigned long long)at);exit(1);
}
/* A class's vtable (its first method), found by its getMetaClass method. */
struct ac_class { uint64_t meta,table; unsigned slots; };
static struct ac_class ac_find(struct kernel *k,struct dependency *dep,int which,const char *name) {
    struct ac_class r={metaclass_scan(k,&dep->code[which],name,0,NULL),0,0};
    struct code_image *c=&dep->code[which];
    if(!r.meta)ac_fail("class not found in a kernel",(uint64_t)which);
    for(int i=0;i<dep->image[which].nseg;i++) {
        struct seg_info *s=&dep->image[which].segs[i];
        if(strcmp(s->name,"__DATA_CONST"))continue;
        uint64_t end=s->vmaddr+s->filesize;
        for(uint64_t a=s->vmaddr;a+(2+8)*8ULL<=end;a+=8) {
            if(as_src(k,a) || as_src(k,a+8) || !as_src(k,a+16))continue;
            uint64_t get=as_src(k,a+(2+7)*8);
            if(get<c->base || get-c->base>=c->count*4)continue;
            size_t j=(get-c->base)/4;
            if(j+2>=c->count || !pagepair(c->raw[j],c->raw[j+1]) || c->raw[j+2]!=0xd65f03c0 || pair_target(c,j)!=r.meta)continue;
            if(r.table)ac_fail("class has two vtables",a);
            r.table=a+16;
            while(r.table+(r.slots+1)*8ULL<=end && as_src(k,r.table+r.slots*8ULL))r.slots++;
        }
    }
    if(!r.table)ac_fail("vtable not found",r.meta);
    return r;
}
static bool ac_same(struct kernel *src,struct kernel *dst,const struct ac_class *a,const struct ac_class *b,unsigned s,unsigned by) {
    return s<a->slots && s+by<b->slots &&
        as_length(src,as_src(src,a->table+s*8ULL))==as_length(dst,as_src(dst,b->table+(s+by)*8ULL));
}
/* The kext's import stub at a donor address: adrp x16; ldr x16; br x16. */
static uint64_t ac_import(struct as_kext *x,uint64_t at) {
    if(at<x->te->vmaddr || (at-x->te->vmaddr)/4+2>=x->n)return 0;
    size_t i=(at-x->te->vmaddr)/4;
    if((x->w[i]&0x9f00001f)!=0x90000010 || (x->w[i+1]&0xffc003ff)!=0xf9400210 || x->w[i+2]!=0xd61f0200)return 0;
    return as_src(x->src,as_page(x,i)+(x->w[i+1]>>10&0xfff)*8);
}

enum ac_tag { AC_OTHER, AC_CONST, AC_SELF, AC_SELF_TABLE, AC_GETTER, AC_MANAGER, AC_MANAGER_TABLE,
              AC_AID, AC_AID_TABLE, AC_OTHER_TABLE };
struct ac_value { enum ac_tag tag; uint64_t v; };
struct ac_state { bool live; struct ac_value r[32]; };
static bool ac_equal(struct ac_value a,struct ac_value b) { return a.tag==b.tag && (a.tag!=AC_CONST || a.v==b.v); }
/* Keep in a what also holds in b.  A state that is not live comes from nowhere.
 * True when a changed. */
static bool ac_join(struct ac_state *a,const struct ac_state *b) {
    bool changed=false;
    if(!b->live)return false;
    if(!a->live){*a=*b;return true;}
    for(unsigned i=0;i<32;i++)if(a->r[i].tag!=AC_OTHER && !ac_equal(a->r[i],b->r[i])){a->r[i]=(struct ac_value){AC_OTHER,0};changed=true;}
    return changed;
}

/* Returns the number of corrected calls. */
static unsigned shift_accessory_calls(uint8_t *out,struct kernel *src,struct kernel *dst,struct as_kext *x) {
    struct dependency *dep=NULL;
    for(unsigned i=0;i<dependency_count;i++)
        if(metaclass_scan(src,&dependencies[i].code[0],"IOAccessoryManager",0,NULL)) {
            if(dep)ac_fail("IOAccessoryManager defined twice",0);
            dep=&dependencies[i];
        }
    if(!dep)ac_fail("IOAccessoryManager not found",0);
    struct ac_class m0=ac_find(src,dep,0,"IOAccessoryManager"),m1=ac_find(dst,dep,1,"IOAccessoryManager"),
                    a0=ac_find(src,dep,0,"IOAccessoryManagerAID"),a1=ac_find(dst,dep,1,"IOAccessoryManagerAID");
    if(m1.slots<m0.slots)ac_fail("IOAccessoryManager got shorter",m1.table);
    unsigned by=m1.slots-m0.slots,first=m0.slots,last=m0.slots;
    if(!by)return 0;
    /* Which methods moved by exactly that much: those of the class itself up to
     * its end, and of the subclass as far as the lengths agree. */
    while(first && ac_same(src,dst,&m0,&m1,first-1,by))first--;
    while(ac_same(src,dst,&a0,&a1,last,by))last++;
    if(m0.slots-first<16)ac_fail("IOAccessoryManager changed in an unknown way",m1.table);

    /* The dock port class: one of its methods is
     *   ldr x0,[this,#member]; mov w1,#port; b <lookup of an IOAccessoryManager> */
    uint64_t dc=x->dc->vmaddr,dc_end=dc+x->dc->filesize,te=x->te->vmaddr,te_end=te+x->n*4,table=0;
    unsigned getter=0,member=0;
    for(uint64_t a=dc;a+24<=dc_end;a+=8) {
        if(as_src(src,a) || as_src(src,a+8) || !as_src(src,a+16))continue;
        for(unsigned s=0;a+(s+3)*8ULL<=dc_end;s++) {
            uint64_t v=as_src(src,a+(s+2)*8ULL);
            if(!v)break;
            if(v<te || v+12>te_end || (v&3))continue;
            size_t i=(v-te)/4;
            if((x->w[i]&0xffc003ff)!=0xf9400000 || (x->w[i+1]&0xffe0001f)!=0x52800001 || (x->w[i+2]&0xfc000000)!=0x14000000)continue;
            uint64_t f=ac_import(x,v+8+(uint64_t)(sx(x->w[i+2]&0x3ffffff,26)*4));
            struct code_image *c=&dep->code[0];
            if(f<c->base || f-c->base>=c->count*4)continue;
            bool looks_up=false;
            for(size_t j=(f-c->base)/4,n=0;n<64 && j+1<c->count && c->raw[j]!=0xd65f03c0;j++,n++)
                if(pagepair(c->raw[j],c->raw[j+1]) && pair_target(c,j)==m0.meta)looks_up=true;
            if(!looks_up)continue;
            if(table)ac_fail("two classes look up an accessory manager",v);
            table=a+16;getter=s;member=(x->w[i]>>10&0xfff)*8;
        }
    }
    if(!table)ac_fail("dock port class not found",te);

    unsigned calls=0;
    for(unsigned s=0;table+s*8ULL<dc_end && as_src(src,table+s*8ULL);s++) {
        uint64_t lo=as_src(src,table+s*8ULL),hi=te_end;bool seen=lo<te || lo>=te_end;
        for(unsigned j=0;j<s && !seen;j++)seen=as_src(src,table+j*8ULL)==lo;
        if(seen)continue;
        for(uint64_t a=dc;a<dc_end;a+=8){uint64_t v=as_src(src,a);if(v>lo && v<hi && !(v&3))hi=v;}
        size_t begin=(lo-te)/4,end=(hi-te)/4;
        struct ac_state *at=calloc(end-begin,sizeof(*at));
        if(!at){perror("calloc");exit(1);}
        /* Repeat until backward branches change nothing any more, then write. */
        for(bool again=true,write=false;again || !write;) {
        write=!again;again=false;
        struct ac_state now={.live=true};
        struct ac_value *r=now.r;
        r[0].tag=AC_SELF;
        for(size_t i=begin;i<end;i++) {
            uint32_t w=x->w[i];unsigned d=w&31,n=w>>5&31;struct ac_value to={AC_OTHER,0};
            /* What holds here on every path from above. */
            ac_join(&now,&at[i-begin]);
            now.live=true; /* reached by a jump table, or the next function: nothing is known */
            at[i-begin]=now;
            int64_t jump=0;bool stop=w==0xd65f03c0 || (w&0xfffffc1f)==0xd61f0000;          /* ret, br */
            if((w&0xfc000000)==0x14000000){jump=sx(w&0x3ffffff,26);stop=true;}
            else if((w&0xff000010)==0x54000000 || (w&0x7e000000)==0x34000000)jump=sx(w>>5&0x7ffff,19);
            else if((w&0x7e000000)==0x36000000)jump=sx(w>>5&0x3fff,14);
            if(jump || stop) {
                int64_t t=(int64_t)(i-begin)+jump;
                if(jump && t>=0 && t<(int64_t)(end-begin) && ac_join(&at[t],&now) && jump<0)again=true;
                if(stop)memset(&now,0,sizeof(now));
                continue;
            }
            if((w&0xfc000000)==0x94000000 || (w&0xfffffc1f)==0xd63f0000) {              /* bl, blr */
                if((w&0xfffffc1f)==0xd63f0000){if(r[n].tag==AC_GETTER)to.tag=AC_MANAGER;}
                else if(r[1].tag==AC_CONST && r[1].v==m0.meta)to.tag=AC_MANAGER;
                else if(r[1].tag==AC_CONST && r[1].v==a0.meta)to.tag=AC_AID;
                for(unsigned j=0;j<=18;j++)r[j].tag=AC_OTHER;
                r[0]=to;
                continue;
            }
            if((w&0x9f000000)==0x90000000)to=(struct ac_value){AC_CONST,as_page(x,i)};
            else if((w&0xffc00000)==0x91000000){if(n!=31 && r[n].tag==AC_CONST)to=(struct ac_value){AC_CONST,r[n].v+(w>>10&0xfff)};}
            else if((w&0xffe0ffe0)==0xaa0003e0){if((w>>16&31)!=31)to=r[w>>16&31];}         /* mov */
            else if((w&0xffc00000)==0xf9400000 && n!=31) {                                /* ldr */
                unsigned off=(w>>10&0xfff)*8;bool aid=r[n].tag==AC_AID_TABLE;
                switch(r[n].tag) {
                case AC_CONST: {
                    int64_t f=vm_to_fileoff(src,r[n].v+off);
                    if(f>=0 && src->len-(uint64_t)f>=8)to=(struct ac_value){AC_CONST,u64(src->data+f)};
                    break; }
                case AC_SELF: to.tag=!off?AC_SELF_TABLE:off==member?AC_MANAGER:AC_OTHER;break;
                case AC_SELF_TABLE: if(off==getter*8)to.tag=AC_GETTER;break;
                case AC_MANAGER: if(!off)to.tag=AC_MANAGER_TABLE;break;
                case AC_AID: if(!off)to.tag=AC_AID_TABLE;break;
                case AC_OTHER: if(!off)to.tag=AC_OTHER_TABLE;break;
                case AC_OTHER_TABLE:
                    if(off>=first*8 && off<last*8 && write)ac_fail("cannot tell which object this call is on",te+i*4);
                    break;
                case AC_MANAGER_TABLE: case AC_AID_TABLE: {
                    /* Methods below IOAccessoryManager's own are IOService's. */
                    if(off/8<first) {
                        if(!(as_src(src,m0.table+off)>=dep->code[0].base && as_src(src,m0.table+off)-dep->code[0].base<dep->code[0].count*4))break;
                        ac_fail("this method did not move with the others",te+i*4);
                    }
                    /* One more matching method after it, unless it is the class's last. */
                    if(off/8>=(aid?last:m0.slots) || (aid && off/8>=m0.slots && off/8+1>=last))ac_fail("call past the known methods",te+i*4);
                    if(!write)break;
                    uint64_t vm;uint8_t *p=as_code(out,x,i,&vm);
                    w+=by<<10;write32(p,w);x->w[i]=w;calls++;
                    break; }
                default: break;
                }
            }
            for(unsigned j=0;j<31;j++)if(writes_register(w,j))r[j].tag=AC_OTHER;
            if(to.tag!=AC_OTHER && d!=31)r[d]=to;
        }
        }
        free(at);
    }
    if(!calls)ac_fail("no accessory manager calls found",table);
    printf("\nAccessory manager calls: %u in " ACCESSORY_KEXT " moved up by %u methods (own methods from slot %u of %u)\n",calls,by,first,m0.slots);
    return calls;
}

#endif
