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
                } else if (rd<=8) {
                    page_only=true;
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
