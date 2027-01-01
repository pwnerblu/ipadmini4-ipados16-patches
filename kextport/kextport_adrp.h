/* Conservative CFG walk of an ADRP register's lifetime. Every observed use
 * must be an encodable immediate address consumer. Register reads/writes
 * and branch classification come from the standalone decoder in
 * kextport_arm64_decode.h; no capstone dependency. The relocation itself is
 * encoded from the original words. */
#include "kextport_arm64_decode.h"

static inline int adrp_gpr(unsigned reg) {
    /* 31 is xzr/sp: treat as "not tracked". Matches capstone+page_gpr(). */
    if (reg >= 31) return -1;
    return (int)reg;
}

static uint64_t exec_file(const struct placement *p,uint64_t delta) {
    if (p->nchunks<=1) return p->texec_fo+delta;
    for (unsigned i=0;i<p->nchunks;i++) {
        const struct exec_chunk *c=&p->chunks[i];
        if (delta>=c->donor_off && delta<c->donor_off+c->size)
            return c->out_fo + (delta - c->donor_off);
    }
    return p->texec_fo+delta;
}
/* Cases of the switch whose "br xB" is at index j, as instruction indices:
 *      cmp  wI,#last ; b.hi default
 *      adrp xT,table ; add xT,xT,#lo
 *      adr  xB,base
 *      ldrb/ldrh/ldrsw wE,[xT,xI{,lsl}]
 *      add  xB,xB,xE{,lsl #2} ; br xB
 * Returns their number, or 0 when the branch is not such a switch. */
#define SWITCH_CASES 1024u
static unsigned switch_cases(struct kernel *src,const struct seg_info *seg,const uint8_t *code,size_t count,size_t j,size_t *cases) {
    #define SW(i) u32(code+(i)*4)
    if(j<6)return 0;
    unsigned b=SW(j)>>5&31;uint32_t add=SW(j-1),load=SW(j-2);
    if((add&0xffe0f3ff)!=(0x8b000000|b<<5|b))return 0;                    /* add xB,xB,xE,lsl #0/#4/.. */
    unsigned shift=add>>10&63,size;
    if(shift!=0 && shift!=2)return 0;
    if((load&31)!=(add>>16&31))return 0;
    if((load&0xffe00c00)==0x38600800)size=1;                              /* ldrb */
    else if((load&0xffe00c00)==0x78600800)size=2;                         /* ldrh */
    else if((load&0xffe00c00)==0xb8a00800)size=4;                         /* ldrsw */
    else return 0;
    if((size==4)!=(shift==0) || (size>1 && !(load&0x1000)))return 0;
    unsigned t=load>>5&31,index=load>>16&31;
    uint64_t base=0,table=0;size_t entries=0;
    for(size_t k=j-2;k-->0 && j-k<=12;) {
        uint32_t w=SW(k);
        if(!base && (w&0x9f00001f)==(0x10000000|b))
            base=seg->vmaddr+k*4+(uint64_t)sx(((w>>5&0x7ffff)<<2)|(w>>29&3),21);
        if(!table && k && (w&0xffc003ff)==(0x91000000|t<<5|t) && (SW(k-1)&0x9f00001f)==(0x90000000|t)) {
            uint32_t a=SW(k-1);
            table=((seg->vmaddr+(k-1)*4)&~4095ULL)+(uint64_t)(sx(((a>>5&0x7ffff)<<2)|(a>>29&3),21)*4096)+(w>>10&4095);
        }
        /* cmp wI,#last with b.hi after it.  The index may be copied in between
         * ("mov wJ,wI"), so accept the copy's source as well. */
        if((w&0x7fe0ffe0)==0x2a0003e0 && (w&31)==index)index=w>>16&31;
        if((w&0x7fc0001f)==0x7100001f && (w>>5&31)==index && (SW(k+1)&0xff00001f)==0x54000008){entries=(w>>10&4095)+1ULL;break;}
    }
    if(!base || !table || !entries || entries>SWITCH_CASES)return 0;
    int64_t f=vm_to_fileoff(src,table);
    if(f<0 || src->len-(uint64_t)f<entries*size)return 0;
    for(size_t e=0;e<entries;e++) {
        const uint8_t *q=src->data+f+e*size;
        int64_t v=size==1?q[0]:size==2?(q[0]|q[1]<<8):(int64_t)(int32_t)u32(q);
        uint64_t to=base+(uint64_t)(size==4?v:v*4);
        if(to<seg->vmaddr || (to&3) || (to-seg->vmaddr)/4>=count)return 0;
        cases[e]=(to-seg->vmaddr)/4;
    }
    return (unsigned)entries;
    #undef SW
}
static unsigned relocate_pages(uint8_t *out,struct kernel *src,struct kernel *dst,
        struct kext_info *ki,struct placement *pl,struct seg_info *seg,uint8_t *relocated) {
    int64_t sf=vm_to_fileoff(src,seg->vmaddr);
    size_t count = (size_t)seg->filesize / 4;
    const uint8_t *insn_bytes = src->data + sf;
    uint8_t *seen=calloc(count,1);size_t *queue=malloc(count*sizeof(*queue));
    struct use {size_t index;unsigned scale;uint64_t mapped;} *uses=malloc(count*sizeof(*uses));
    if(!seen || !queue || !uses) { fprintf(stderr,"adrp.h:%d\n",__LINE__); exit(1); }
    unsigned producers=0;

    #define INSN_WORD(idx) ({ uint32_t _w; memcpy(&_w, insn_bytes + (idx) * 4, 4); _w; })
    #define INSN_ADDR(idx) ((uint64_t)seg->vmaddr + (uint64_t)(idx) * 4)

    for(size_t at=0;at<count;at++) {
        uint32_t producer = INSN_WORD(at);
        if((producer&0x9f000000)!=0x90000000)continue;
        unsigned rd=producer&31;if(rd==31) { fprintf(stderr,"adrp.h:%d\n",__LINE__); exit(1); }
        uint64_t page=(INSN_ADDR(at)&~4095ULL)+sx(((producer>>5&0x7ffff)<<2)|(producer>>29&3),21)*4096;
        size_t head=0,tail=0,nuse=0;memset(seen,0,count);
        if(at+1<count){queue[tail++]=at+1;seen[at+1]=1;}
        uint64_t lower=0,upper=UINT64_MAX;
        bool page_only=false; /* register escapes CFG: patch ADRP page alone */
        while(head<tail) {
            size_t j=queue[head++];
            uint32_t word = INSN_WORD(j);
            uint64_t pc = INSN_ADDR(j);
            arm64_regset reads = {0}, writes = {0};
            arm64_access(word, &reads, &writes);
            bool read=false,write=false;
            for(unsigned t=0;t<reads.n;t++) if(adrp_gpr(reads.regs[t])==(int)rd) read=true;
            for(unsigned t=0;t<writes.n;t++) if(adrp_gpr(writes.regs[t])==(int)rd) write=true;
            if(read) {
                bool add=(word&0xffc00000)==0x91000000;
                bool memory=(word&0x3b000000)==0x39000000;
                bool vector=(word&(1U<<26))!=0;
                unsigned opc=(word>>22)&3,scale=memory ? word>>30 : 0;
                if(memory && vector && (opc&2))scale=4;
                bool store=memory && !(opc&1);
                if(((!add && !memory) || ((word>>5)&31)!=rd) ||
                    (store && !vector && (word&31)==rd)) {
                    /* Not a direct ADD/LDR/STR consumer with rd as base. The
                     * register is being spilled, passed to a helper via memory,
                     * or used in a shape this CFG walker does not model. Fall
                     * back to a page-only relocation and stop tracking rd on
                     * this path. */
                    page_only=true;continue;
                }
                uint64_t target=page+((uint64_t)(word>>10&4095)<<scale);
                uint64_t mapped=translate(src,dst,ki,pl,target),span=4095ULL<<scale;
                uint64_t lo=mapped>span ? mapped-span : 0;
                if(lo>lower)lower=lo;
                if(mapped<upper)upper=mapped;
                uses[nuse++]=(struct use){j,scale,mapped};
            }
            if(write)continue;
            if(a64_is_ret(word))continue;
            bool call=a64_is_call(word);
            if(call && rd>=9 && rd<=18)continue; /* ABI caller-clobbered temporary. */
            if(call && rd<=8){page_only=true;continue;} /* page passed to callee */
            /* BL/BLR terminate liveness from capstone's point of view only in
             * that the callee observes the caller's regs; here the register
             * remains live past the call for callee-saved (rd>=19) entries. */
            bool jump = !call && a64_is_jump(word);
            if(jump) {
                uint64_t target_addr = 0;
                bool unconditional = false;
                bool direct = a64_branch_target(word, pc, &target_addr, &unconditional);
                if (direct) {
                    if(target_addr>=seg->vmaddr && target_addr-seg->vmaddr<seg->filesize && !(target_addr&3)) {
                        size_t index=(target_addr-seg->vmaddr)/4;
                        if(!seen[index]){seen[index]=1;queue[tail++]=index;}
                    } else if(rd<=8){page_only=true;}
                } else {
                    size_t cases[SWITCH_CASES];
                    unsigned n=switch_cases(src,seg,insn_bytes,count,j,cases);
                    for(unsigned c=0;c<n;c++)if(!seen[cases[c]]){seen[cases[c]]=1;queue[tail++]=cases[c];}
                    /* A computed address (add xB,..; br xB) is a switch, any
                     * other one a tail call. */
                    if(!n && j && (INSN_WORD(j-1)&0x7f00001f)==(0x0b000000|(word>>5&31))) {
                        fprintf(stderr,"Unsupported switch at %llx in %s\n",(unsigned long long)pc,ki->bundle_id);exit(1);
                    }
                    if(!n && rd<=8)page_only=true;
                }
                /* B unconditional (0x14) without a direct target means BR, which
                 * is always unconditional too. B.cond falls through to the
                 * next instruction for the false branch. */
                if(unconditional)continue;
            }
            if(j+1==count){page_only=true;continue;}
            if(j+1<count && !seen[j+1]){seen[j+1]=1;queue[tail++]=j+1;}
        }
        if(!nuse && !page_only){fprintf(stderr,"ADRP without a supported consumer at %llx in %s\n",(unsigned long long)INSN_ADDR(at),ki->bundle_id);exit(1);}
        uint64_t base;
        if(nuse) {
            base=upper&~4095ULL;
            if(base<lower){fprintf(stderr,"ADRP uses require different relocated pages\n");exit(1);}
        } else {
            /* Linker-style page-only relocation: no in-function consumer, but
             * the register escaped to a callee or past the segment. Use the
             * donor page's translation as the destination page. */
            base=translate(src,dst,ki,pl,page)&~4095ULL;
        }
        uint64_t npc=translate(src,dst,ki,pl,INSN_ADDR(at));
        int64_t pages=((int64_t)base-(int64_t)(npc&~4095ULL))/4096;
        if(pages<-(1<<20) || pages>=(1<<20)) { fprintf(stderr,"adrp.h:%d\n",__LINE__); exit(1); }
        uint32_t immediate=(uint32_t)pages&0x1fffff;
        write32(out+exec_file(pl,at*4),(producer&~0x60ffffe0U)|((immediate&3)<<29)|((immediate>>2)<<5));
        relocated[at]=1;
        for(size_t u=0;u<nuse;u++) {
            struct use *v=&uses[u];uint64_t offset=v->mapped-base;
            if(offset&((1U<<v->scale)-1)){fprintf(stderr,"Misaligned ADRP consumer\n");exit(1);}
            uint32_t word_u = INSN_WORD(v->index);
            uint32_t patched=(word_u&~(4095U<<10))|((uint32_t)(offset>>v->scale)<<10);
            uint64_t fo=exec_file(pl,v->index*4);
            if(relocated[v->index] && read32(out+fo)!=patched){fprintf(stderr,"Conflicting CFG page-use relocation\n");exit(1);}
            write32(out+fo,patched);relocated[v->index]=1;
        }
        producers++;
    }
    #undef INSN_WORD
    #undef INSN_ADDR
    free(uses);free(queue);free(seen);return producers;
}
