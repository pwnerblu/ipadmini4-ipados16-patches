/* Oscar's classes derive from IOSlaveCPU, IOSlaveProcessor and IOSlaveEndpoint
 * in com.apple.driver.IOSlaveProcessor. Through Darwin 22 the receiver's copy
 * has the layout Oscar was built against. Darwin 23 moved the work loop from
 * IOSlaveProcessor (0xb0 -> 0xa8 bytes) into IOSlaveCPU (0x88 -> 0x90) and
 * dropped an argument from init(), so binding Oscar to it would make both
 * sides write different fields at the same offsets.
 *
 * When the class sizes differ, graft the donor's own small base kext next to
 * Oscar. It gets its own bundle identifier and class names, because OSMetaClass
 * refuses a second kext that registers an existing class name. */
#define OSCAR_BASE_ID "com.apple.driver.IOSlaveProcessor"
#define OSCAR_BASE_PRIVATE_ID OSCAR_BASE_ID "Legacy"
#define OSCAR_BASE_CLASS "IOSlave"
#define OSCAR_BASE_PRIVATE_CLASS "IOSlv15" /* same length: renamed in place */

struct class_size { char name[64]; uint32_t size; };

static bool load_kext_image(struct kernel *k,const char *bundle,struct kext_info *ki) {
    uint64_t off,max;char *plist=find_prelink_info(k,&off,&max);
    memset(ki,0,sizeof(*ki));
    if(!plist || !find_kext_in_plist(plist,bundle,&ki->load_addr,&ki->size,&ki->source_addr,&ki->kmod_info_addr))return false;
    parse_kext_segs(k,ki->load_addr,ki);
    return true;
}
/* Read OSMetaClass(name, super, size) constructor calls: x1 holds the name
 * (ADRP+ADD), w3 the instance size, followed by a BL. */
static unsigned class_sizes(struct kernel *k,const struct kext_info *ki,struct class_size *out,unsigned max) {
    unsigned count=0;
    for(int s=0;s<ki->nseg;s++) {
        const struct seg_info *seg=&ki->segs[s];
        if(strcmp(seg->name,"__TEXT_EXEC"))continue;
        int64_t fo=vm_to_fileoff(k,seg->vmaddr);
        if(fo<0 || seg->filesize>k->len-(uint64_t)fo)return 0;
        size_t words=seg->filesize/4;const uint8_t *code=k->data+fo;
        for(size_t i=4;i+1<words;i++) {
            uint32_t mov=u32(code+i*4),call=u32(code+i*4+4);
            if((mov&0xffe0001f)!=0x52800003 || (call&0xfc000000)!=0x94000000)continue;
            for(size_t j=i-1;j+4>=i && j>0;j--) {
                uint32_t add=u32(code+j*4),adrp=u32(code+j*4-4);
                if((adrp&0x9f00001f)!=0x90000001 || (add&0xffc003ff)!=0x91000021)continue;
                uint64_t pc=seg->vmaddr+j*4-4;
                uint64_t at=(pc&~4095ULL)+sx(((adrp>>5&0x7ffff)<<2)|(adrp>>29&3),21)*4096+(add>>10&4095);
                int64_t n=vm_to_fileoff(k,at);
                if(n<0 || !memchr(k->data+n,0,k->len-(uint64_t)n>64?64:k->len-(uint64_t)n))break;
                const char *name=(const char *)k->data+n;
                bool seen=false;
                for(unsigned c=0;c<count;c++)if(!strcmp(out[c].name,name))seen=true;
                if(!seen) {
                    if(count==max)return 0;
                    snprintf(out[count].name,sizeof(out[count].name),"%s",name);
                    out[count++].size=mov>>5&0xffff;
                }
                break;
            }
        }
    }
    return count;
}
static bool oscar_needs_private_base(struct kernel *src,struct kernel *dst) {
    static struct kext_info a,b;struct class_size x[32],y[32];
    if(!load_kext_image(src,OSCAR_BASE_ID,&a) || !load_kext_image(dst,OSCAR_BASE_ID,&b))
        return false; /* reported by the normal dependency check */
    unsigned nx=class_sizes(src,&a,x,32),ny=class_sizes(dst,&b,y,32);bool changed=false;
    if(!nx || !ny) {fprintf(stderr,"Cannot read %s class sizes\n",OSCAR_BASE_ID);exit(1);}
    for(unsigned i=0;i<nx;i++) {
        uint32_t size=0;
        for(unsigned j=0;j<ny;j++)if(!strcmp(x[i].name,y[j].name))size=y[j].size;
        if(size==x[i].size)continue;
        printf("Oscar base class %s: donor %u bytes, receiver %u\n",x[i].name,x[i].size,size);changed=true;
    }
    return changed;
}
/* Rename in the donor image we hold in memory, before anything is copied. */
static void rename_oscar_base(struct kernel *src) {
    static struct kext_info ki;unsigned classes=0;
    const size_t n=sizeof(OSCAR_BASE_CLASS)-1;
    if(!load_kext_image(src,OSCAR_BASE_ID,&ki)){fprintf(stderr,"Missing donor %s\n",OSCAR_BASE_ID);exit(1);}
    for(int s=0;s<ki.nseg;s++)for(uint32_t j=0;j<ki.segs[s].nsects;j++) {
        if(strcmp(ki.segs[s].name,"__TEXT") || strcmp(ki.segs[s].sects[j].name,"__cstring"))continue;
        int64_t fo=vm_to_fileoff(src,ki.segs[s].sects[j].addr);uint64_t size=ki.segs[s].sects[j].size;
        if(fo<0 || size>src->len-(uint64_t)fo){fprintf(stderr,"Invalid %s strings\n",OSCAR_BASE_ID);exit(1);}
        for(uint64_t i=0;i+n<=size;i++)if(!memcmp(src->data+fo+i,OSCAR_BASE_CLASS,n)) {
            memcpy(src->data+fo+i,OSCAR_BASE_PRIVATE_CLASS,n);classes++;
        }
    }
    int64_t kmod=vm_to_fileoff(src,ki.kmod_info_addr);
    if(!classes || kmod<0 || src->len-(uint64_t)kmod<16+64 || strcmp((char *)src->data+kmod+16,OSCAR_BASE_ID)) {
        fprintf(stderr,"Unexpected %s layout\n",OSCAR_BASE_ID);exit(1);
    }
    snprintf((char *)src->data+kmod+16,64,"%s",OSCAR_BASE_PRIVATE_ID);
    printf("Grafting the donor's Oscar base classes privately as %s\n",OSCAR_BASE_PRIVATE_ID);
}
static char *replace_once(char *text,const char *from,const char *to) {
    char *at=strstr(text,from);
    if(!at || strstr(at+strlen(from),from)){fprintf(stderr,"Expected one %s in donor metadata\n",from);exit(1);}
    size_t head=(size_t)(at-text),size=strlen(text)-strlen(from)+strlen(to)+1;
    char *out=malloc(size);if(!out){perror("malloc");exit(1);}
    snprintf(out,size,"%.*s%s%s",(int)head,text,to,at+strlen(from));
    free(text);return out;
}
static char *private_base_metadata(char *entry,const char *bundle) {
    if(!strcmp(bundle,OSCAR_BASE_ID)) {
        entry=replace_once(entry,"<string>" OSCAR_BASE_ID "</string>","<string>" OSCAR_BASE_PRIVATE_ID "</string>");
        return replace_once(entry,"/IOSlaveProcessor.kext</string>","/IOSlaveProcessorLegacy.kext</string>");
    }
    if(!strcmp(bundle,"com.apple.driver.AppleOscar"))
        return replace_once(entry,"<key>" OSCAR_BASE_ID "</key>","<key>" OSCAR_BASE_PRIVATE_ID "</key>");
    return entry;
}
