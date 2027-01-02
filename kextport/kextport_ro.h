/* Fragment at object boundaries. The ADRP dataflow pass validates every
 * consumer against its final mapping, including references across fragments.
 * All loader-consumed RO section pages share the first __DATA_CONST mapping. */
static bool ro_location(const struct placement *p,uint64_t source,uint64_t size,
                        uint64_t *vm,uint64_t *fo) {
    for(unsigned i=0;i<p->nro;i++) {
        const struct ro_page *r=&p->ro[i];
        if(source>=r->lo && source-r->lo<=r->hi-r->lo && size<=r->hi-source) {
            *vm=r->vm+source-r->source;*fo=r->fo+source-r->source;return true;
        }
    }
    return false;
}
static uint64_t ro_size(const struct ro_page *r) { return r->hi-r->lo+r->room; }
static bool loader_ro_section(const char *name) {
    return !strcmp(name,"__mod_init_func") || !strcmp(name,"__mod_term_func") ||
           !strcmp(name,"__kalloc_type") || !strcmp(name,"__kalloc_var");
}
static void assign_ro_group(struct placement *p,unsigned first,unsigned pages,
                           struct gap *pool,int npool,bool primary) {
    unsigned count=primary ? pages : 0;
    if(!primary)for(unsigned j=first;j<p->nro && !p->ro[j].assigned && count<pages;j++,count++) {
        if(count && p->ro[j].lo!=p->ro[j-1].hi)break;
    }
    uint64_t bytes=0,residue=0;unsigned found=0;
    for(unsigned i=primary?0:first;i<p->nro && found<count;i++) {
        struct ro_page *r=&p->ro[i];if(r->assigned || (primary && !r->primary))continue;
        if(!found)residue=r->lo&15;
        uint64_t padding=((r->lo&15)-(residue+bytes))&15;
        bytes+=padding+ro_size(r);found++;
    }
    struct gap *g=NULL;uint64_t best_skip=0;
    for(int i=0;i<npool;i++) {
        uint64_t skip=(residue-pool[i].vmaddr)&15;
        if(skip<=pool[i].size && bytes<=pool[i].size-skip && (!g || pool[i].size<g->size)) {g=&pool[i];best_skip=skip;}
    }
    if(!g){fprintf(stderr,"No read-only extent for %u source pages (%llu bytes)\n",count,(unsigned long long)bytes);exit(1);}
    uint64_t vm=g->vmaddr+best_skip,fo=g->fileoff+best_skip,take=(best_skip+bytes+7)&~7ULL;
    if(take>g->size)take=best_skip+bytes;
    g->vmaddr+=take;g->fileoff+=take;g->size-=take;
    if(p->ngroups==MAX_RO_GROUPS) { fprintf(stderr,"ro.h:%d exit\n",__LINE__); exit(1); }
    unsigned group=p->ngroups++;p->groups[group]=(struct ro_group){vm,fo,bytes};
    unsigned offset=0;uint64_t used=0;
    for(unsigned i=primary?0:first;i<p->nro && offset<count;i++) {
        struct ro_page *r=&p->ro[i];
        if(r->assigned || (primary && !r->primary))continue;
        used+=((r->lo&15)-(vm+used))&15;
        r->vm=vm+used-(r->lo-r->source);r->fo=fo+used-(r->lo-r->source);
        r->group=group;r->assigned=true;offset++;used+=ro_size(r);
    }
    if(offset!=count || used!=bytes) { fprintf(stderr,"ro.h:%d exit\n",__LINE__); exit(1); }
}
/* Place every unassigned object. Returns false, leaving *p and pool partly
 * consumed, when an object fits no remaining extent; the caller restores them. */
static bool fill_readonly(struct placement *p,struct gap *pool,int npool,uint64_t single_min,
                          uint64_t *failed_need,uint64_t *failed_largest) {
    /* Hybrid fill:
     *  1) Place any truly-large page (>= single_min) individually, biggest first.
     *     Only pages that will not share a group with neighbours anyway
     *     are singled out; the rest are left to run-packing.
     *  2) Pack remaining contiguous runs greedily into the largest gap.
     *     Runs minimise group count, keeping the header footprint small.
     *  3) Any still-unassigned singleton gets its own slot. */
    for(;;) {
        unsigned pick=(unsigned)-1;uint64_t bigsize=0;
        for(unsigned i=0;i<p->nro;i++)if(!p->ro[i].assigned) {
            uint64_t sz=ro_size(&p->ro[i]);
            if(sz<single_min)continue;
            if(sz>bigsize){bigsize=sz;pick=i;}
        }
        if(pick==(unsigned)-1)break;
        uint64_t largest=0;for(int j=0;j<npool;j++)if(pool[j].size>largest)largest=pool[j].size;
        uint64_t need=ro_size(&p->ro[pick]);
        if(need+15>largest){
            *failed_need=need;*failed_largest=largest;return false;
        }
        assign_ro_group(p,pick,1,pool,npool,false);
    }
    for(unsigned i=0;i<p->nro;i++)if(!p->ro[i].assigned) {
        unsigned run=1;
        while(i+run<p->nro && !p->ro[i+run].assigned && p->ro[i+run].lo==p->ro[i+run-1].hi)run++;
        uint64_t largest=0;for(int j=0;j<npool;j++)if(pool[j].size>largest)largest=pool[j].size;
        unsigned fit=0;uint64_t bytes=0;
        while(fit<run) {
            struct ro_page *r=&p->ro[i+fit];uint64_t next=bytes+ro_size(r);
            if(next+15>largest)break;
            bytes=next;fit++;
        }
        if(fit) {
            run=fit;
            assign_ro_group(p,i,run,pool,npool,false);
        }
    }
    for(unsigned i=0;i<p->nro;i++)if(!p->ro[i].assigned) {
        uint64_t largest=0;for(int j=0;j<npool;j++)if(pool[j].size>largest)largest=pool[j].size;
        uint64_t need=ro_size(&p->ro[i]);
        if(need+15>largest){
            *failed_need=need;*failed_largest=largest;return false;
        }
        assign_ro_group(p,i,1,pool,npool,false);
    }
    return true;
}
/* plan_readonly cuts between the two zero words that head a vtable. That is
 * harmless while neighbours share a mapping, but code may load the header
 * address and add 16 later, so move such cuts in front of the header before
 * packing the pieces apart.  That leaves only the null entry after the vtable
 * in front.  When that is one slot short for the methods the receiver added,
 * kextport_hidshift.h repeats the pass with HIDSHIFT_ROOM_ENV set, and each
 * such piece keeps 16 free bytes (which preserves the pieces' alignment). */
#define HIDSHIFT_ROOM_ENV "KEXTPORT_HIDSHIFT_ROOM"
static void keep_vtable_headers(struct kernel *src,struct placement *p) {
    unsigned room=getenv(HIDSHIFT_ROOM_ENV)?16:0;
    for(unsigned i=0;i+1<p->nro;i++) {
        struct ro_page *a=&p->ro[i],*b=&p->ro[i+1];
        if(a->assigned || b->assigned || a->hi!=b->lo || a->hi-a->lo<=8 || b->source!=b->lo)continue;
        int64_t f=vm_to_fileoff(src,b->lo-8);
        uint64_t head[2];
        if(f<0 || src->len-(uint64_t)f<sizeof(head))continue;
        memcpy(head,src->data+f,sizeof(head));
        if(head[0] || head[1])continue;
        a->hi-=8;a->room=room;b->lo-=8;b->source-=8;
    }
}
/* The default packing keeps runs of small objects together. On a tight pool
 * that can strand space in pieces smaller than the last objects although the
 * total suffices. Only then, retry from the same starting state while placing
 * progressively smaller objects individually, and keep the plan with the
 * fewest mappings since each one costs header space. */
static bool fill_readonly_retry(struct kernel *src,const char *bundle_id,struct placement *p,struct gap *pool,int npool,bool quiet) {
    size_t pool_bytes=(size_t)npool*sizeof(*pool);
    struct placement *start=malloc(sizeof(*p)),*best=malloc(sizeof(*p));
    struct gap *start_pool=malloc(pool_bytes+1),*best_pool=malloc(pool_bytes+1);
    if(!start || !best || !start_pool || !best_pool){perror("malloc");exit(1);}
    *start=*p;memcpy(start_pool,pool,pool_bytes);
    bool placed=true;
    uint64_t need=0,largest=0;
    if(!fill_readonly(p,pool,npool,2048,&need,&largest)) {
        uint64_t limit=2049,best_limit=0;
        keep_vtable_headers(src,start);
        for(;;) {
            uint64_t next=0;
            for(unsigned i=0;i<start->nro;i++)if(!start->ro[i].assigned) {
                uint64_t size=ro_size(&start->ro[i]);
                if(size<limit && size>next)next=size;
            }
            if(!next)break;
            limit=next;
            *p=*start;memcpy(pool,start_pool,pool_bytes);
            uint64_t n,l;
            if(fill_readonly(p,pool,npool,limit,&n,&l) && (!best_limit || p->ngroups<best->ngroups)) {
                *best=*p;memcpy(best_pool,pool,pool_bytes);best_limit=limit;
            }
        }
        placed=best_limit!=0;
        if(placed) {*p=*best;memcpy(pool,best_pool,pool_bytes);}
        if(!quiet && !placed)fprintf(stderr,"Exhausted read-only fragments [%s]: page size=%llu largest_pool=%llu\n",
            bundle_id,(unsigned long long)need,(unsigned long long)largest);
        if(!quiet && placed)printf("Repacked %s read-only payload: objects of %llu bytes or more placed individually\n",
            bundle_id,(unsigned long long)best_limit);
    }
    free(start);free(best);free(start_pool);free(best_pool);
    return placed;
}
static void plan_readonly(struct kernel *src,struct kext_info *ki,struct placement *p,
                          struct gap *pool,int npool,bool fill) {
    if(!fill) {
    int64_t hf=vm_to_fileoff(src,ki->load_addr);
    struct mach_header_64 *mh=(void *)(src->data+hf);
    uint64_t header=32+mh->sizeofcmds;
    /* The complete TEXT payload is indivisible: strings may be indexed at
     * runtime, and __os_log contains untracked inline format strings. */
    for(int s=0;s<ki->nseg;s++)if(!strcmp(ki->segs[s].name,"__DATA_CONST")) {
        struct seg_info *seg=&ki->segs[s];
        uint64_t begin=seg->vmaddr,end=begin+seg->filesize;
        /* Audio super calls load a relocated vtable-header pointer, then
         * index it with an unchanged constant (e.g. header + 0xab0).
         * Fragmenting the header away from its methods breaks that ABI.
         * Expansion provides room to retain the entire constant image.
         * AppleDPDisplay makes the same calls, in the USB pass. */
        if(audio_enabled || camera_enabled || biometric_enabled || t7001_enabled ||
           (panel_enabled && !strcmp(ki->bundle_id,PANEL_ID))) {
            if(p->nro==MAX_RO_PAGES){fprintf(stderr,"Too many RO objects\n");exit(1);}
            /* Only classes whose vtable must grow split it, each right after
             * its vtable and the null entry there (kextport_audioshift.h). */
            struct audio_table t[AUDIOSHIFT_TABLES];
            unsigned nt=audio_enabled && audio_shift.by?audio_shift_tables(src,begin,end,t):0;
            for(unsigned k=0;k<nt;k++) {
                uint64_t cut=t[k].vm+(t[k].slots+1)*8ULL;
                if(p->nro+1>=MAX_RO_PAGES || cut>end){fprintf(stderr,"Cannot make room for an audio vtable\n");exit(1);}
                p->ro[p->nro++]=(struct ro_page){.source=begin,.lo=begin,.hi=cut,.room=(audio_shift.by*8+15)&~15u,.primary=true};
                begin=cut;
            }
            if(begin==end)continue;
            p->ro[p->nro++]=(struct ro_page){.source=begin,.lo=begin,.hi=end,.primary=true};
            continue;
        }
        for(uint32_t j=0;j<seg->nsects;j++)if(!strcmp(seg->sects[j].name,"__const")) {
            uint64_t a=seg->sects[j].addr,b=a+seg->sects[j].size;
            if(a>begin)p->ro[p->nro++]=(struct ro_page){.source=begin,.lo=begin,.hi=a,.primary=true};
            uint64_t unit=a;
            for(uint64_t at=(a+7)&~7ULL;at+72<=b;at+=8) {
                int64_t off=vm_to_fileoff(src,at);if(off<0) { fprintf(stderr,"ro.h:%d exit\n",__LINE__); exit(1); }
                uint64_t zero1;memcpy(&zero1,src->data+off,8);
                /* Accept a vtable boundary with a single leading zero qword:
                 * matches both standard (offset_to_top=0) and multi-inheritance
                 * (offset_to_top!=0) vtable layouts. Validate 8 following code
                 * pointers to rule out generic data runs. */
                if(zero1 || at-a<16)continue;
                bool code=true;
                for(unsigned n=0;n<8;n++) {
                    uint64_t pointer;memcpy(&pointer,src->data+off+8+n*8,8);
                    bool executable=false;
                    for(int q=0;q<src->nseg;q++)if(strstr(src->segs[q].name,"TEXT_EXEC") &&
                        pointer>=src->segs[q].vmaddr && pointer-src->segs[q].vmaddr<src->segs[q].filesize)executable=true;
                    if(!executable){code=false;break;}
                }
                if(!code)continue;
                if(p->nro==MAX_RO_PAGES) { fprintf(stderr,"ro.h:%d exit\n",__LINE__); exit(1); }
                p->ro[p->nro++]=(struct ro_page){.source=unit,.lo=unit,.hi=at};unit=at;
            }
            if(p->nro==MAX_RO_PAGES) { fprintf(stderr,"ro.h:%d exit\n",__LINE__); exit(1); }
            p->ro[p->nro++]=(struct ro_page){.source=unit,.lo=unit,.hi=b};
            if(b<end)p->ro[p->nro++]=(struct ro_page){.source=b,.lo=b,.hi=end,.primary=true};
        }
    }
    for(int s=0;s<ki->nseg;s++)if(!strcmp(ki->segs[s].name,"__TEXT")) {
        uint64_t begin=ki->segs[s].vmaddr+header,end=ki->segs[s].vmaddr+ki->segs[s].filesize;
        if(p->nro==MAX_RO_PAGES) { fprintf(stderr,"ro.h:%d exit\n",__LINE__); exit(1); }
        p->ro[p->nro++]=(struct ro_page){.source=begin,.lo=begin,.hi=end};
    }
    for(int s=0;s<ki->nseg;s++)for(uint32_t j=0;j<ki->segs[s].nsects;j++)
        if(loader_ro_section(ki->segs[s].sects[j].name) && ki->segs[s].sects[j].size) {
            bool covered=false;
            for(unsigned i=0;i<p->nro;i++)if(p->ro[i].primary && ki->segs[s].sects[j].addr>=p->ro[i].lo &&
                ki->segs[s].sects[j].addr+ki->segs[s].sects[j].size<=p->ro[i].hi)covered=true;
            if(!covered){fprintf(stderr,"Loader RO section was fragmented\n");exit(1);}
        }
    unsigned primary=0;for(unsigned i=0;i<p->nro;i++)primary+=p->ro[i].primary;
    if(!primary){fprintf(stderr,"Missing loader RO section pages\n");exit(1);}
    /* Allocate primary pages one-group-each when the pool lacks a single
     * extent big enough to hold them all. Multi-group primary growth costs
     * one segment command per extra page but unlocks placements where the
     * combined primary need exceeds the largest free gap. */
    uint64_t primary_bytes=0;
    for(unsigned i=0;i<p->nro;i++)if(p->ro[i].primary)
        primary_bytes+=ro_size(&p->ro[i]);
    uint64_t largest=0;
    for(int j=0;j<npool;j++)if(pool[j].size>largest)largest=pool[j].size;
    if(primary_bytes<=largest) {
        assign_ro_group(p,0,primary,pool,npool,true);
    } else {
        for(unsigned k=0;k<primary;k++)assign_ro_group(p,0,1,pool,npool,true);
    }
    return;
    }
    if(!fill_readonly_retry(src,ki->bundle_id,p,pool,npool,false))exit(1);
    printf("Planned %s read-only payload: %u pages, %u mappings\n",ki->bundle_id,p->nro,p->ngroups);
}
static void reserve_ro_text(struct placement *p,struct gap *pool,int npool) {
    /* TEXT was appended last by plan_readonly; reserve it before small objects. */
    assign_ro_group(p,p->nro-1,1,pool,npool,false);
}
static void copy_readonly(uint8_t *out,struct kernel *src,const struct placement *p) {
    for(unsigned i=0;i<p->nro;i++) {
        const struct ro_page *r=&p->ro[i];int64_t f=vm_to_fileoff(src,r->lo);
        if(f<0 || r->hi-r->lo>src->len-(uint64_t)f) { fprintf(stderr,"ro.h:%d exit\n",__LINE__); exit(1); }
        memcpy(out+r->fo+r->lo-r->source,src->data+f,r->hi-r->lo);
    }
}
static uint64_t local_map(struct kext_info *ki,struct placement *p,uint64_t v) {
    uint64_t vm,fo;if(ro_location(p,v,1,&vm,&fo))return vm;
    for(int i=0;i<ki->nseg;i++)if(v>=ki->segs[i].vmaddr && v-ki->segs[i].vmaddr<ki->segs[i].vmsize) {
        uint64_t delta=v-ki->segs[i].vmaddr;
        if(!strcmp(ki->segs[i].name,"__TEXT_EXEC") && p->nchunks>1) {
            for(unsigned k=0;k<p->nchunks;k++) {
                const struct exec_chunk *c=&p->chunks[k];
                if(delta>=c->donor_off && delta<c->donor_off+c->size)
                    return c->out_vm + (delta - c->donor_off);
            }
        }
        return placed_base(ki->segs[i].name,p)+delta;
    }
    fprintf(stderr,"Unmapped header section address\n");exit(1);
}
static size_t extra_ro_sections(struct kernel *src,struct kext_info *ki,struct placement *p) {
    int64_t f=vm_to_fileoff(src,ki->load_addr);struct mach_header_64 *mh=(void *)(src->data+f);
    uint64_t off=(uint64_t)f+32;size_t extra=0;
    for(uint32_t c=0;c<mh->ncmds;c++) {
        struct load_command *lc=(void *)(src->data+off);
        if(lc->cmd==LC_SEGMENT_64) {
            struct segment_command_64 *sc=(void *)lc;
            if(!strcmp(sc->segname,"__TEXT") || !strcmp(sc->segname,"__DATA_CONST")) {
                struct section_64 *sec=(void *)(sc+1);
                for(uint32_t j=0;j<sc->nsects;j++)if(slim_keep_section(&sec[j]) && sec[j].size) {
                    unsigned runs=0,last_group=UINT32_MAX;uint64_t last_end=0;
                    for(unsigned t=0;t<p->nro;t++) {
                        struct ro_page *r=&p->ro[t];uint64_t lo=r->lo>sec[j].addr?r->lo:sec[j].addr;
                        uint64_t hi=r->hi<sec[j].addr+sec[j].size?r->hi:sec[j].addr+sec[j].size;
                        if(hi<=lo)continue;
                        uint64_t mapped=r->vm+lo-r->source;
                        if(r->group!=last_group || mapped!=last_end)runs++;
                        last_group=r->group;last_end=mapped+hi-lo;
                    }
                    if(runs>1)extra+=(runs-1)*sizeof(struct section_64);
                }
            }
        }
        off+=lc->cmdsize;
    }
    return extra;
}
static void build_fragmented_header(uint8_t *out,struct kernel *src,struct kext_info *ki,struct placement *p) {
    /* Build independently of the destination slot, including for --plan checks. */
    uint8_t buffer[32768]={0};uint64_t used=32;
    int64_t f=vm_to_fileoff(src,ki->load_addr);struct mach_header_64 *original=(void *)(src->data+f);
    struct mach_header_64 *mh=(void *)buffer;*mh=*original;mh->ncmds=0;
    struct segment_command_64 segments[MAX_RO_GROUPS+5]={0};
    struct section_64 sections[MAX_RO_GROUPS+5][MAX_SECTS];unsigned nsegments=0;
    /* Header, executable mappings, writable data, and empty LINKEDIT. */
    for(int i=0;i<ki->nseg;i++) {
        struct seg_info *s=&ki->segs[i];if(!strcmp(s->name,"__DATA_CONST"))continue;
        unsigned copies=!strcmp(s->name,"__TEXT_EXEC") && p->nchunks>1 ? p->nchunks : 1;
        for(unsigned part=0;part<copies;part++) {
            struct segment_command_64 *sc=&segments[nsegments];sc->cmd=LC_SEGMENT_64;
            memcpy(sc->segname,s->name,strlen(s->name));
            uint64_t lo=0,hi=s->vmsize;
            sc->maxprot=sc->initprot=!strcmp(s->name,"__TEXT_EXEC")?5:(!strcmp(s->name,"__DATA")?3:1);
            if(!strcmp(s->name,"__TEXT")) {sc->vmaddr=p->text_vm;sc->filesize=sc->vmsize=p->text_header_span;}
            else if(!strcmp(s->name,"__LINKEDIT")) {sc->vmaddr=0;sc->filesize=sc->vmsize=0;}
            else {
                if(copies>1) {
                    const struct exec_chunk *c=&p->chunks[part];
                    lo=c->donor_off; hi=c->donor_off+c->size;
                }
                sc->vmaddr=local_map(ki,p,s->vmaddr+lo);sc->filesize=sc->vmsize=hi-lo;
                if(!strcmp(s->name,"__DATA"))sc->filesize=s->filesize;
                if(copies>1) {
                    const struct exec_chunk *c=&p->chunks[part];
                    if(part){char nm[16];snprintf(nm,sizeof(nm),"__TEXT_EXEC%u",part+1);
                        memset(sc->segname,0,16);memcpy(sc->segname,nm,strlen(nm));}
                    uint64_t hi_vm=c->veneer_end?c->veneer_end:
                                   c->out_vm+c->size+(part+1<copies?4:0);
                    sc->filesize=sc->vmsize=hi_vm-c->out_vm;
                }
            }
            if(sc->vmaddr)sc->fileoff=sc->vmaddr-p->text_vm;
            /* Extra __TEXT_EXEC chunks (part>0) carry only segment coverage;
             * leaving them section-less keeps the compact header small enough
             * to fit the reserved PRELINK_TEXT tail. */
            if(copies>1 && part>0) { nsegments++; continue; }
            if(strcmp(s->name,"__TEXT") && strcmp(s->name,"__LINKEDIT")) {
                uint64_t off=(uint64_t)f+32;
                for(uint32_t c=0;c<original->ncmds;c++) {
                    struct load_command *lc=(void *)(src->data+off);
                    if(lc->cmd==LC_SEGMENT_64 && !strncmp(((struct segment_command_64 *)lc)->segname,s->name,16)) {
                        struct section_64 *sec=(void *)((struct segment_command_64 *)lc+1);
                        for(uint32_t j=0;j<s->nsects;j++)if(slim_keep_section(&sec[j])) {
                            uint64_t a=sec[j].addr>s->vmaddr+lo?sec[j].addr:s->vmaddr+lo;
                            uint64_t b=sec[j].addr+sec[j].size<s->vmaddr+hi?sec[j].addr+sec[j].size:s->vmaddr+hi;
                            if(b<=a)continue;
                            if(sc->nsects==MAX_SECTS) { fprintf(stderr,"ro.h:%d exit\n",__LINE__); exit(1); }
                            struct section_64 *ns=&sections[nsegments][sc->nsects++];*ns=sec[j];
                            ns->addr=local_map(ki,p,a);ns->size=b-a;memcpy(ns->segname,sc->segname,16);
                            if(ns->offset)ns->offset=(uint32_t)(ns->addr-p->text_vm);
                        }
                    }
                    off+=lc->cmdsize;
                }
            }
            nsegments++;
        }
    }
    for(unsigned g=0;g<p->ngroups;g++) {
        struct segment_command_64 *sc=&segments[nsegments];sc->cmd=LC_SEGMENT_64;
        if(!g)strcpy(sc->segname,"__DATA_CONST");else snprintf(sc->segname,16,"__RO_%02u",g);
        sc->vmaddr=p->groups[g].vm;sc->fileoff=sc->vmaddr-p->text_vm;sc->filesize=sc->vmsize=p->groups[g].size;
        sc->maxprot=sc->initprot=1;
        uint64_t off=(uint64_t)f+32;
        for(uint32_t c=0;c<original->ncmds;c++) {
            struct load_command *lc=(void *)(src->data+off);
            if(lc->cmd==LC_SEGMENT_64) {
                struct segment_command_64 *old=(void *)lc;
                if(!strcmp(old->segname,"__TEXT") || !strcmp(old->segname,"__DATA_CONST")) {
                    struct section_64 *sec=(void *)(old+1);
                    for(uint32_t j=0;j<old->nsects;j++)if(slim_keep_section(&sec[j]) && sec[j].size) {
                        uint64_t a=sec[j].addr,end=a+sec[j].size;
                        while(a<end) {
                            const struct ro_page *r=NULL;
                            for(unsigned t=0;t<p->nro;t++)if(a>=p->ro[t].lo && a<p->ro[t].hi){r=&p->ro[t];break;}
                            if(!r) { fprintf(stderr,"ro.h:%d exit\n",__LINE__); exit(1); }
                            uint64_t b=end<r->hi?end:r->hi;
                            if(r->group==g) {
                                uint64_t mapped=r->vm+a-r->source;
                                struct section_64 *prior=sc->nsects?&sections[nsegments][sc->nsects-1]:NULL;
                                if(prior && !memcmp(prior->sectname,sec[j].sectname,16) && prior->addr+prior->size==mapped)prior->size+=b-a;
                                else {
                                    if(sc->nsects==MAX_SECTS) { fprintf(stderr,"ro.h:%d exit\n",__LINE__); exit(1); }
                                    struct section_64 *ns=&sections[nsegments][sc->nsects++];*ns=sec[j];
                                    memcpy(ns->segname,sc->segname,16);ns->addr=mapped;ns->size=b-a;ns->offset=(uint32_t)(mapped-p->text_vm);
                                }
                            }
                            a=b;
                        }
                    }
                }
            }
            off+=lc->cmdsize;
        }
        nsegments++;
    }
    for(unsigned i=0;i<nsegments;i++) {
        struct segment_command_64 *sc=&segments[i];sc->cmdsize=sizeof(*sc)+sc->nsects*sizeof(struct section_64);
        if(sc->vmaddr && (sc->vmaddr<p->text_vm || sc->fileoff>UINT32_MAX)){fprintf(stderr,"bfh: seg=%.16s vmaddr=%llx text_vm=%llx fileoff=%llx\n",sc->segname,(unsigned long long)sc->vmaddr,(unsigned long long)p->text_vm,(unsigned long long)sc->fileoff);exit(1);}
        if(used+sc->cmdsize>sizeof(buffer)) { fprintf(stderr,"ro.h:%d exit\n",__LINE__); exit(1); }
        memcpy(buffer+used,sc,sizeof(*sc));memcpy(buffer+used+sizeof(*sc),sections[i],sc->nsects*sizeof(struct section_64));used+=sc->cmdsize;mh->ncmds++;
    }
    uint64_t off=(uint64_t)f+32;
    for(uint32_t c=0;c<original->ncmds;c++) {
        struct load_command *lc=(void *)(src->data+off);
        if(lc->cmd!=LC_SEGMENT_64 && lc->cmd!=LC_SYMTAB && lc->cmd!=0xb) {
            if(used+lc->cmdsize>sizeof(buffer)) { fprintf(stderr,"ro.h:%d exit\n",__LINE__); exit(1); }
            memcpy(buffer+used,lc,lc->cmdsize);used+=lc->cmdsize;mh->ncmds++;
        }
        off+=lc->cmdsize;
    }
    mh->sizeofcmds=(uint32_t)(used-32);
    if(used>p->text_header_span){fprintf(stderr,"Fragmented header exceeds reserved slot (%llu > %llu)\n",(unsigned long long)used,(unsigned long long)p->text_header_span);exit(1);}
    memcpy(out+p->text_fo,buffer,used);
}
