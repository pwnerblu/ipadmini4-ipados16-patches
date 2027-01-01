/* Touch ID (Mesa) drivers from the iPad mini 4 kernel, grafted by --biometric. */
#define BIOMETRIC_ROOM_ENV "KEXTPORT_BIOMETRIC_ROOM"
static const char *const biometric_ids[]={
    "com.apple.iokit.AppleSEPGenericTransfer",
    "com.apple.iokit.IOBiometricFamily",
    "com.apple.driver.AppleBiometricSensor",
    "com.apple.driver.AppleMesaSEPDriver",
    "com.apple.driver.AppleBiometricServices"};
#define BIOMETRIC_COUNT (sizeof(biometric_ids)/sizeof(biometric_ids[0]))

/* Space the biometric pass needs, added to what the audio pass reserves:
 * [0] code, [1] headers and read-only data, [2] writable data, [3] metadata. */
static void biometric_room(struct kernel *src,uint64_t room[4]) {
    memset(room,0,4*sizeof(room[0]));
    for(unsigned i=0;i<BIOMETRIC_COUNT;i++) {
        static struct kext_info ki;
        if(!load_kext_image(src,biometric_ids[i],&ki)){fprintf(stderr,"Cannot find %s in source kernel\n",biometric_ids[i]);exit(1);}
        for(int s=0;s<ki.nseg;s++) {
            uint64_t size=(ki.segs[s].vmsize+0xfff)&~0xfffULL;
            if(!strcmp(ki.segs[s].name,"__TEXT_EXEC"))room[0]+=size;
            else if(!strcmp(ki.segs[s].name,"__DATA"))room[2]+=size;
            else if(strcmp(ki.segs[s].name,"__LINKEDIT"))room[1]+=size;
        }
    }
    room[1]+=0x8000; /* extra segment commands for split read-only data */
    for(unsigned i=0;i<3;i++)room[i]=(room[i]+0x3fff)&~0x3fffULL;
    room[3]=0x10000;
    printf("Reserving %llu + %llu + %llu KiB for the biometric pass\n",(unsigned long long)room[0]>>10,
           (unsigned long long)room[1]>>10,(unsigned long long)room[2]>>10);
}

/* Code imports are resolved through the iPad donor of the receiver's own
 * release, which has the same five drivers: find the same call there, then the
 * function it reaches in the receiver's copy of that provider. Matching donor
 * code straight against the receiver is not enough: CoreAnalyticsFamily's event
 * call was rewritten in Darwin 22, and in Darwin 23 AppleSEPManager's run of
 * identical forwarding stubs grew, so a window can land on the wrong stub.
 * Imports without a matching caller fall back to the general matcher. */
static const char *const biometric_providers[]={
    "com.apple.driver.AppleSEPManager","com.apple.iokit.CoreAnalyticsFamily",
    "com.apple.iokit.IOHIDFamily","com.apple.driver.AppleARMPlatform",
};
#define BIOMETRIC_PROVIDERS (sizeof(biometric_providers)/sizeof(biometric_providers[0]))
static struct {
    struct kernel *source,reference;
    struct kext_info provider[BIOMETRIC_PROVIDERS][3],caller[BIOMETRIC_COUNT][2]; /* donor, reference, receiver */
    struct code_image caller_code[BIOMETRIC_COUNT][2],provider_code[BIOMETRIC_PROVIDERS][3]; /* reference, receiver, donor */
} biometric_ref;

static void init_biometric_reference(const char *path,struct kernel *src,struct kernel *dst) {
    struct kernel *r=&biometric_ref.reference;
    FILE *f=fopen(path,"rb");if(!f){perror(path);exit(1);}
    long size=fseek(f,0,SEEK_END)?-1:ftell(f);
    if(size<32 || fseek(f,0,SEEK_SET)){fprintf(stderr,"Invalid biometric reference size\n");exit(1);}
    r->len=(size_t)size;r->data=malloc(r->len);
    if(!r->data || fread(r->data,1,r->len,f)!=r->len){fprintf(stderr,"Invalid biometric reference read\n");exit(1);}
    fclose(f);select_source_slice(r);parse_kernel(r);
    struct kernel *ks[]={src,r,dst};
    for(unsigned c=0;c<BIOMETRIC_COUNT;c++)for(unsigned k=0;k<2;k++) {
        if(!load_kext_image(ks[k],biometric_ids[c],&biometric_ref.caller[c][k])) {
            fprintf(stderr,"Biometric %s has no %s\n",k?"reference":"donor",biometric_ids[c]);exit(1);
        }
        private_code_image(ks[k],&biometric_ref.caller[c][k],&biometric_ref.caller_code[c][k]);
    }
    for(unsigned p=0;p<BIOMETRIC_PROVIDERS;p++)for(unsigned k=0;k<3;k++) {
        if(!load_kext_image(ks[k],biometric_providers[p],&biometric_ref.provider[p][k])) {
            fprintf(stderr,"Biometric %s has no %s\n",k==2?"receiver":k?"reference":"donor",biometric_providers[p]);exit(1);
        }
        private_code_image(ks[k],&biometric_ref.provider[p][k],&biometric_ref.provider_code[p][k?k-1:2]);
    }
    biometric_ref.source=src;
}
static uint64_t biometric_stub_call(struct kernel *k,struct code_image *c,size_t i) {
    uint32_t w=c->raw[i];
    if((w&0x7c000000)!=0x14000000)return 0; /* bl, or b for a tail call */
    uint64_t target=c->base+i*4+(uint64_t)(sx(w&0x3ffffff,26)*4);
    if(target<c->base || target-c->base>=c->count*4)return 0;
    return camera_stub_import(k,target);
}
/* A forwarding stub "ldr x0,[x0,#n]; b T" looks like its neighbours, so identify
 * it by T: the receiver's stub of the same shape whose target is most like the
 * donor's (length of the common subsequence up to the first return, ignoring
 * addresses and field offsets), if no other comes close. */
static bool biometric_forwarder(struct code_image *c,size_t i,size_t *target) {
    if(i+1>=c->count || (c->raw[i]&0xffc003ff)!=0xf9400000 || (c->raw[i+1]&0xfc000000)!=0x14000000)return false;
    int64_t t=(int64_t)i+1+sx(c->raw[i+1]&0x3ffffff,26);
    if(t<0 || (size_t)t>=c->count)return false;
    *target=(size_t)t;return true;
}
#define BIOMETRIC_BODY 200u
static size_t biometric_body(struct code_image *c,size_t t,uint32_t *out) {
    size_t n=0;
    while(n<BIOMETRIC_BODY && t+n<c->count) {
        uint32_t w=c->norm[t+n];
        if((w&0x3b000000)==0x39000000)w&=~(4095U<<10); /* load/store offset */
        out[n]=w;
        if(leaf_end(c->raw[t+n++]))break;
    }
    return n;
}
static unsigned biometric_similarity(const uint32_t *a,size_t na,const uint32_t *b,size_t nb) {
    unsigned row[BIOMETRIC_BODY+1]={0};
    for(size_t i=0;i<na;i++)for(size_t j=0,diagonal=0;j<nb;j++) {
        unsigned up=row[j+1];
        if(a[i]==b[j])row[j+1]=(unsigned)diagonal+1;
        else if(row[j]>up)row[j+1]=row[j];
        diagonal=up;
    }
    return na+nb?(unsigned)(200*row[nb]/(na+nb)):0;
}
static uint64_t biometric_forwarder_binding(unsigned p,uint64_t value) {
    struct code_image *s=&biometric_ref.provider_code[p][2],*d=&biometric_ref.provider_code[p][1];
    size_t index=(value-s->base)/4,st=0,dt=0,where=0;unsigned best=0,second=0;
    uint32_t a[BIOMETRIC_BODY],b[BIOMETRIC_BODY];
    if(!biometric_forwarder(s,index,&st))return 0;
    size_t na=biometric_body(s,st,a);
    for(size_t j=0;j<d->count;j++) {
        if(d->raw[j]!=s->raw[index] || !biometric_forwarder(d,j,&dt))continue;
        unsigned score=biometric_similarity(a,na,b,biometric_body(d,dt,b));
        if(score>best){second=best;best=score;where=j;}
        else if(score>second)second=score;
    }
    if(best<45 || best*2<second*3) {
        fprintf(stderr,"Forwarding stub %llx has no clear counterpart (%u%%, next %u%%)\n",(unsigned long long)value,best,second);exit(1);
    }
    printf("  Biometric forwarding stub %llx -> %llx (%u%% alike, next %u%%)\n",(unsigned long long)value,
        (unsigned long long)(d->base+where*4),best,second);
    return d->base+where*4;
}
static uint64_t biometric_reference_binding(uint64_t value) {
    if(!biometric_ref.source)return 0;
    unsigned p=0;
    while(p<BIOMETRIC_PROVIDERS && !camera_exec_owns(&biometric_ref.provider[p][0],value))p++;
    if(p==BIOMETRIC_PROVIDERS)return 0;
    uint64_t forwarded=biometric_forwarder_binding(p,value);
    if(forwarded)return forwarded;
    const size_t words=16;uint64_t reference=0;unsigned sites=0;
    for(unsigned c=0;c<BIOMETRIC_COUNT;c++) {
        struct code_image *a=&biometric_ref.caller_code[c][0],*b=&biometric_ref.caller_code[c][1];
        for(size_t i=0;i<a->count;i++) {
            if(biometric_stub_call(biometric_ref.source,a,i)!=value)continue;
            bool matched=false;
            for(size_t start=i>=words-1?i-(words-1):0;start<=i && start+words<=a->count;start++) {
                size_t own=0,other=0;
                if(!camera_unique_window(a,a->norm+start,words,&own) || own!=start ||
                   !camera_unique_window(b,a->norm+start,words,&other))continue;
                uint64_t callee=biometric_stub_call(&biometric_ref.reference,b,other+i-start);
                if(!callee || !camera_exec_owns(&biometric_ref.provider[p][1],callee))continue;
                agree(&reference,callee);matched=true;
            }
            sites+=matched;
        }
    }
    if(!reference)return 0;
    /* Reference and receiver are the same release, so the code is the same. */
    struct code_image *r=&biometric_ref.provider_code[p][0],*d=&biometric_ref.provider_code[p][1];
    size_t index=(reference-r->base)/4,own=0,other=0;
    static const size_t sizes[]={64,48,32,24};
    uint64_t result=0;
    for(unsigned z=0;z<sizeof(sizes)/sizeof(sizes[0]);z++)
        for(unsigned q=0;q<3;q++) {
            size_t n=sizes[z],before=q*n/2;if(before>=n)before=n-1;
            if(index<before || index-before+n>r->count)continue;
            size_t start=index-before;
            if(!camera_unique_window(r,r->norm+start,n,&own) || own!=start ||
               !camera_unique_window(d,r->norm+start,n,&other))continue;
            agree(&result,d->base+(other+before)*4);
        }
    if(result)printf("  Biometric reference %llx -> %llx (%u matching callers) -> %llx\n",(unsigned long long)value,
        (unsigned long long)reference,sites,(unsigned long long)result);
    return result;
}
