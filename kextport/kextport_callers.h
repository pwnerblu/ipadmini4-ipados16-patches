/* Last-resort evidence for private functions whose own code changed.
 *
 * Darwin 24 rebuilt a few helpers the grafted drivers call: their prologues
 * were rearranged, corecrypto's digest functions gained the timing-mode check,
 * and AppleFirmwareUpdateKext's object grew. None of them looks like the
 * donor's copy any more, so the window match in match_code() finds nothing.
 * Two things still identify them:
 *   - the rest of the same kext calls them from code that did not change;
 *   - a short function that only lost its field offsets still names the same
 *     string.
 * Both are consulted only after every other route failed, and refuse to choose
 * when the evidence is not unanimous.
 *
 * Included by kextport-tvos.c before resolve_private(). */
#define CALLER_MIN_SITES 2

/* Word index of the only place signature occurs in c. */
static bool only_window(const struct code_image *c,const uint32_t *code,const uint32_t *signature,size_t words,size_t *at) {
    unsigned hits=0;
    for(size_t i=0;i+words<=c->count;i++)if(code[i]==signature[0] && !memcmp(code+i,signature,words*4)) {
        *at=i;if(++hits>1)return false;
    }
    return hits==1;
}
static uint64_t direct_call(const struct code_image *c,size_t i) {
    return (c->raw[i]&0xfc000000)==0x94000000 ? c->base+i*4+(uint64_t)(sx(c->raw[i]&0x3ffffff,26)*4) : 0;
}
static uint64_t match_own_callers(struct dependency *dep,uint64_t value) {
    static const size_t sizes[]={32,24,16};
    if(!dep)return 0;
    const struct code_image *a=&dep->code[0],*b=&dep->code[1];
    uint64_t target=0;unsigned sites=0;
    for(size_t i=0;i<a->count;i++) {
        if(direct_call(a,i)!=value)continue;
        uint64_t found=0;
        for(unsigned z=0;z<3 && !found;z++)
            for(size_t start=i>=sizes[z]-1?i-(sizes[z]-1):0;start<=i && start+sizes[z]<=a->count;start++) {
                size_t own,other;
                if(!only_window(a,a->norm,a->norm+start,sizes[z],&own) ||
                   !only_window(b,b->norm,a->norm+start,sizes[z],&other))continue;
                uint64_t callee=direct_call(b,other+i-start);
                if(!callee || callee<b->base || callee-b->base>=b->count*4)continue;
                if(found && found!=callee)return 0;
                found=callee;
            }
        if(!found)continue;
        if(target && target!=found)return 0;
        target=found;sites++;
    }
    if(sites<CALLER_MIN_SITES)return 0;
    printf("  %u callers of %llx in its own kext agree on %llx\n",sites,(unsigned long long)value,(unsigned long long)target);
    return target;
}
/* The same code with field offsets and small constants left out. */
static uint32_t *loose_code(const struct code_image *c) {
    uint32_t *out=malloc(c->count*4);if(!out){perror("malloc");exit(1);}
    for(size_t i=0;i<c->count;i++) {
        uint32_t w=c->raw[i],n=c->norm[i];
        if((w&0x3b000000)==0x39000000 || (w&0x7f800000)==0x11000000)n&=~(4095U<<10);
        else if((w&0x3a000000)==0x28000000)n&=~(127U<<15);
        else if((w&0x3b200000)==0x38000000)n&=~(511U<<12);
        out[i]=n;
    }
    return out;
}
/* Text an ADRP+ADD at word i points to, or NULL. */
static const char *code_string(struct kernel *k,struct code_image *c,size_t i) {
    if(i+1>=c->count || !pagepair(c->raw[i],c->raw[i+1]) || (c->raw[i+1]&0xffc00000)!=0x91000000)return NULL;
    int64_t fo=vm_to_fileoff(k,pair_target(c,i));if(fo<0)return NULL;
    const char *text=(const char *)k->data+fo;size_t n=0,left=k->len-(size_t)fo;
    while(n<left && n<512 && ((unsigned char)text[n]>=32 || text[n]=='\n') && (unsigned char)text[n]<127)n++;
    return n>=8 && n<left && !text[n]?text:NULL;
}
static uint64_t match_short_by_string(struct kernel *src,struct kernel *dst,struct dependency *dep,uint64_t value) {
    if(!dep)return 0;
    struct code_image *a=&dep->code[0],*b=&dep->code[1];
    if(value<a->base || value-a->base>=a->count*4 || (value-a->base)%4)return 0;
    size_t idx=(value-a->base)/4,n=0,own,other;const char *text=NULL;size_t at=0;
    if(!leaf_boundary(a,idx))return 0;
    while(idx+n<a->count && n<16 && !leaf_end(a->raw[idx+n])) {
        const char *s=code_string(src,a,idx+n);
        if(s && !text){text=s;at=n;}
        /* straight code only */
        if((a->raw[idx+n]&0x1c000000)==0x14000000)return 0;
        n++;
    }
    if(!text || idx+n>=a->count || n==16 || ++n<6)return 0;
    uint32_t *la=loose_code(a),*lb=loose_code(b);uint64_t result=0;
    if(only_window(a,la,la+idx,n,&own) && only_window(b,lb,la+idx,n,&other) && leaf_boundary(b,other)) {
        const char *s=code_string(dst,b,other+at);
        if(s && !strcmp(s,text))result=b->base+other*4;
    }
    free(la);free(lb);
    if(result)printf("  %llx only moved its fields; \"%s\" identifies %llx\n",(unsigned long long)value,text,(unsigned long long)result);
    return result;
}
/* End of the function at word i: the first exit no earlier branch jumps past. */
static size_t function_end(const struct code_image *c,size_t i) {
    size_t reach=i;
    for(;i<c->count;i++) {
        uint32_t w=c->raw[i];int64_t d=0;
        if((w&0xff000010)==0x54000000 || (w&0x7e000000)==0x34000000)d=sx(w>>5&0x7ffff,19);
        else if((w&0x7e000000)==0x36000000)d=sx(w>>5&0x3fff,14);
        else if((w&0xfc000000)==0x14000000)d=sx(w&0x3ffffff,26);
        /* A long jump is a tail call into another function. */
        if(d>0 && d<4096 && i+(size_t)d>reach)reach=i+(size_t)d;
        if(i>=reach && (leaf_end(w) || (w&0xfc000000)==0x14000000 || (w&0xffe0001f)==0xd4200000))return i+1;
    }
    return c->count;
}
/* Both functions print a message that no other function of their kext uses. */
static const char *same_message(struct kernel *src,struct code_image *a,uint64_t from,struct kernel *dst,struct code_image *b,uint64_t to) {
    struct { struct kernel *k;struct code_image *c;size_t lo,hi; } f[2]={{src,a,(from-a->base)/4,0},{dst,b,(to-b->base)/4,0}};
    for(int k=0;k<2;k++)f[k].hi=function_end(f[k].c,f[k].lo);
    for(size_t i=f[0].lo;i<f[0].hi;i++) {
        const char *text=code_string(src,a,i);bool only=text!=NULL;
        for(int k=0;k<2 && only;k++) {
            unsigned inside=0,outside=0;
            for(size_t j=0;j<f[k].c->count;j++) {
                const char *s=(f[k].c->raw[j]&0x9f000000)==0x90000000?code_string(f[k].k,f[k].c,j):NULL;
                if(s && !strcmp(s,text)){if(j>=f[k].lo && j<f[k].hi)inside++;else outside++;}
            }
            only=inside && !outside;
        }
        if(only)return text;
    }
    return NULL;
}
