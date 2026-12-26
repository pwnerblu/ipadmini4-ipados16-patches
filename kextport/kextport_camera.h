/* Cross-version imports are identified through the same H6 caller in a
 * Darwin 22 reference kernel (or, without one, kextport_campeer.h), then through unchanged provider code (IOSurface,
 * corecrypto) in that reference and the receiver. No instance-field offsets are guessed or
 * masked: the Darwin 22 implementation operates on Darwin 22 objects. */
static struct kernel camera_reference_kernel;
static struct kernel *camera_source_kernel;
static struct dependency camera_callers;
/* Kexts whose private functions H6 calls. "only" providers are resolved solely
 * by this route; the others fall back to it when direct matching fails, e.g.
 * corecrypto in 16.6, whose digest functions gained a timing-mode wrapper. */
static struct camera_provider {
    const char *bundle;
    bool only;
    struct kext_info source;
    struct dependency code; /* [0] reference, [1] receiver */
} camera_providers[]={
    {.bundle="com.apple.iokit.IOSurface",.only=true},
    {.bundle="com.apple.kec.corecrypto"},
};
static bool camera_reference_ready;
static struct camera_evidence {
    uint64_t source,reference,target,source_call,reference_call,source_window,reference_window;
    size_t words;
    unsigned callers;
} camera_evidence[64];
static unsigned camera_evidence_count;

static void camera_image(struct kernel *k,const char *bundle,struct kext_info *image) {
    uint64_t off=0,size=0,addr=0,ksize=0,source=0,kmod=0;
    char *plist=find_prelink_info(k,&off,&size);
    if(!plist || !find_kext_in_plist(plist,bundle,&addr,&ksize,&source,&kmod)) {
        fprintf(stderr,"Camera reference missing %s\n",bundle);exit(1);
    }
    parse_kext_segs(k,addr,image);
}
static uint64_t camera_stub_import(struct kernel *k,uint64_t pc);
static bool camera_unique_window(struct code_image *c,const uint32_t *signature,size_t words,size_t *at);
static bool camera_exec_owns(const struct kext_info *image,uint64_t value);
#include "kextport_campeer.h"
static void init_camera_reference(const char *path,struct kernel *src,struct kernel *dst) {
    FILE *f=fopen(path,"rb");if(!f){perror(path);exit(1);}
    if(fseek(f,0,SEEK_END)){perror(path);exit(1);}
    long size=ftell(f);
    if(size<32 || fseek(f,0,SEEK_SET)){fprintf(stderr,"Invalid camera reference size\n");exit(1);}
    struct kernel *r=&camera_reference_kernel;r->len=(size_t)size;r->data=malloc(r->len);
    if(!r->data || fread(r->data,1,r->len,f)!=r->len){fprintf(stderr,"Invalid camera reference read\n");exit(1);}
    fclose(f);select_source_slice(r);parse_kernel(r);
    /* Any Darwin 22 release works: every import is still matched by unique
     * code windows against the actual receiver below. */
    static struct kext_info probe;
    camera_peer_mode=!load_kext_image(r,"com.apple.driver.AppleH6CameraInterface",&probe);
    if(!camera_peer_mode && !has_build(r,"Darwin Kernel Version 22.")) {
        fprintf(stderr,"Camera reference with an H6 driver must be a Darwin 22 kernel\n");exit(1);
    }
    const char *h6="com.apple.driver.AppleH6CameraInterface";
    camera_image(src,h6,&camera_callers.image[0]);
    private_code_image(src,&camera_callers.image[0],&camera_callers.code[0]);
    if(!camera_peer_mode) {
        camera_image(r,h6,&camera_callers.image[1]);
        private_code_image(r,&camera_callers.image[1],&camera_callers.code[1]);
    }
    for(size_t i=0;i<sizeof(camera_providers)/sizeof(camera_providers[0]);i++) {
        struct camera_provider *p=&camera_providers[i];
        camera_image(src,p->bundle,&p->source);
        camera_image(r,p->bundle,&p->code.image[0]);camera_image(dst,p->bundle,&p->code.image[1]);
        private_code_image(r,&p->code.image[0],&p->code.code[0]);
        private_code_image(dst,&p->code.image[1],&p->code.code[1]);
    }
    if(camera_peer_mode)load_peers(src,dst);
    camera_source_kernel=src;camera_reference_ready=true;
}
static bool camera_exec_owns(const struct kext_info *image,uint64_t value) {
    for(int i=0;i<image->nseg;i++) {
        const struct seg_info *s=&image->segs[i];
        if(!strcmp(s->name,"__TEXT_EXEC") && value>=s->vmaddr && value-s->vmaddr<s->filesize)return true;
    }
    return false;
}
static struct camera_provider *camera_provider_for(uint64_t value) {
    if(!camera_enabled || !camera_reference_ready)return NULL;
    for(size_t i=0;i<sizeof(camera_providers)/sizeof(camera_providers[0]);i++)
        if(camera_exec_owns(&camera_providers[i].source,value))return &camera_providers[i];
    return NULL;
}
static bool camera_reference_owns(uint64_t value) {
    struct camera_provider *p=camera_provider_for(value);
    return p && p->only;
}
static uint64_t camera_stub_import(struct kernel *k,uint64_t pc) {
    int64_t f=vm_to_fileoff(k,pc);
    if(f<0 || k->len-(uint64_t)f<12)return 0;
    uint32_t a=u32(k->data+f),b=u32(k->data+f+4),c=u32(k->data+f+8);
    unsigned rd=a&31;
    if((a&0x9f000000)!=0x90000000 || (b&0xffc00000)!=0xf9400000 ||
       (c&0xfffffc1f)!=0xd61f0000 || (b&31)!=rd || ((b>>5)&31)!=rd || ((c>>5)&31)!=rd)return 0;
    uint64_t slot=(pc&~4095ULL)+sx(((a>>5&0x7ffff)<<2)|(a>>29&3),21)*4096+((b>>10&4095)*8);
    f=vm_to_fileoff(k,slot);
    return f>=0 && k->len-(uint64_t)f>=8 ? u64(k->data+f) : 0;
}
static bool camera_unique_window(struct code_image *c,const uint32_t *signature,size_t words,size_t *at) {
    unsigned hits=0;
    for(size_t i=0;i+words<=c->count;i++)if(!memcmp(c->norm+i,signature,words*4)) {
        *at=i;if(++hits>1)return false;
    }
    return hits==1;
}
static void camera_match_callers(struct camera_provider *p,uint64_t value,size_t words,struct camera_evidence *out) {
    struct code_image *a=&camera_callers.code[0],*b=&camera_callers.code[1];
    struct camera_evidence e={.source=value,.words=words};
    for(size_t i=0;i<a->count;i++) {
        uint32_t w=a->raw[i];if((w&0xfc000000)!=0x94000000)continue;
        uint64_t pc=a->base+i*4,stub=pc+sx(w&0x3ffffff,26)*4;
        if(camera_stub_import(camera_source_kernel,stub)!=value)continue;
        bool matched=false;
        size_t first=i>=words-1 ? i-(words-1) : 0;
        for(size_t start=first;start<=i && start+words<=a->count;start++) {
            size_t own=0,other=0;
            if(!camera_unique_window(a,a->norm+start,words,&own) || own!=start ||
               !camera_unique_window(b,a->norm+start,words,&other))continue;
            size_t j=other+i-start;uint32_t rw=b->raw[j];
            if((rw&0xfc000000)!=0x94000000)continue;
            uint64_t rpc=b->base+j*4,rstub=rpc+sx(rw&0x3ffffff,26)*4;
            uint64_t imported=camera_stub_import(&camera_reference_kernel,rstub);
            if(!imported || !camera_exec_owns(&p->code.image[0],imported))continue;
            agree(&e.reference,imported);matched=true;
            if(!e.source_call) {
                e.source_call=pc;e.reference_call=rpc;
                e.source_window=a->base+start*4;e.reference_window=b->base+other*4;
            }
        }
        if(matched)e.callers++;
    }
    *out=e;
}
static uint64_t camera_reference_binding(uint64_t value) {
    struct camera_provider *p=camera_provider_for(value);
    if(!p)return 0;
    struct camera_evidence e={0};
    if(camera_peer_mode) {
        e.source=value;e.target=peer_binding(p,value,PEER_MIN_SITES,&e.callers);
        if(e.target && camera_evidence_count<sizeof(camera_evidence)/sizeof(camera_evidence[0]))camera_evidence[camera_evidence_count++]=e;
        return e.target;
    }
    /* 16.4's H6 reads the pixel format through an IOSurface accessor instead
     * of the field, which cuts the common code around one caller to 12 words.
     * Try the shorter window only when no 16-word window matched. */
    camera_match_callers(p,value,16,&e);
    if(!e.reference)camera_match_callers(p,value,12,&e);
    if(!e.reference)return 0;
    struct code_image *ref=&p->code.code[0],*dst=&p->code.code[1];
    if(e.reference<ref->base || (e.reference-ref->base)%4)return 0;
    size_t index=(e.reference-ref->base)/4,own=0,other=0;
    const size_t helper_words=64;
    if(index+helper_words>ref->count ||
       !camera_unique_window(ref,ref->norm+index,helper_words,&own) || own!=index ||
       !camera_unique_window(dst,ref->norm+index,helper_words,&other))return 0;
    e.target=dst->base+other*4;
    if(camera_evidence_count==sizeof(camera_evidence)/sizeof(camera_evidence[0])) {
        fprintf(stderr,"Too many camera import records\n");exit(1);
    }
    camera_evidence[camera_evidence_count++]=e;
    return e.target;
}
static void camera_reference_map(FILE *f) {
    fprintf(f,",\"camera_reference\":{\"length\":\"0x%llx\",\"fingerprint\":\"0x%llx\",\"imports\":[",
            (unsigned long long)camera_reference_kernel.len,(unsigned long long)binding_fingerprint(&camera_reference_kernel));
    for(unsigned i=0;i<camera_evidence_count;i++) {
        struct camera_evidence *e=&camera_evidence[i];
        fprintf(f,"%s{\"source\":\"0x%llx\",\"reference\":\"0x%llx\",\"target\":\"0x%llx\",\"source_call\":\"0x%llx\",\"reference_call\":\"0x%llx\",\"source_window\":\"0x%llx\",\"reference_window\":\"0x%llx\",\"callers\":%u,\"window_words\":%zu}",i?",":"",
            (unsigned long long)e->source,(unsigned long long)e->reference,(unsigned long long)e->target,
            (unsigned long long)e->source_call,(unsigned long long)e->reference_call,
            (unsigned long long)e->source_window,(unsigned long long)e->reference_window,e->callers,e->words);
    }
    fprintf(f,"]}");
}
