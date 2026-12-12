/* Bindings are local build artifacts, tied to both exact input byte streams.
 * The fingerprint detects stale manifests; it is not an authenticity check. */
static struct { uint64_t location,expected,target; } slot_bindings[4096];
static unsigned nslot_bindings;
static uint64_t binding_fingerprint(struct kernel *k) {
    uint64_t h=UINT64_C(1469598103934665603);
    for(size_t i=0;i<k->len;i++){h^=k->data[i];h*=UINT64_C(1099511628211);}
    return h;
}
static void load_bindings(const char *path,struct kernel *src,struct kernel *dst) {
    FILE *f=fopen(path,"r");if(!f){perror(path);exit(1);}
    char header[64];unsigned long long sl,sh,dl,dh;
    if(!fgets(header,sizeof(header),f) || strcmp(header,"KEXTPORT_BINDINGS_V1\n") ||
       fscanf(f,"%llx %llx %llx %llx",&sl,&sh,&dl,&dh)!=4 ||
       sl!=src->len || dl!=dst->len || sh!=binding_fingerprint(src) || dh!=binding_fingerprint(dst)) {
        fprintf(stderr,"Binding manifest does not match both kernel inputs\n");
        fprintf(stderr,"  expected: src len=%llx hash=%llx ; dst len=%llx hash=%llx\n",
                (unsigned long long)src->len,(unsigned long long)binding_fingerprint(src),
                (unsigned long long)dst->len,(unsigned long long)binding_fingerprint(dst));
        exit(1);
    }
    char kind;unsigned long long a,b,c;
    while(fscanf(f," %c",&kind)==1) {
        if(kind=='V') {
            if(fscanf(f,"%llx %llx",&a,&b)!=2 || nbindings==4096) { fprintf(stderr,"bind.h:%d\n",__LINE__); exit(1); }
            for(unsigned j=0;j<nbindings;j++)if(bindings[j].src==a && bindings[j].dst!=b){fprintf(stderr,"Conflicting manifest binding\n");exit(1);}
            bindings[nbindings].src=a;bindings[nbindings++].dst=b;
        } else if(kind=='S') {
            if(fscanf(f,"%llx %llx %llx",&a,&b,&c)!=3 || nslot_bindings==4096) { fprintf(stderr,"bind.h:%d\n",__LINE__); exit(1); }
            int64_t off=vm_to_fileoff(src,a);
            if(off<0 || src->len-(uint64_t)off<8 || u64(src->data+off)!=b){fprintf(stderr,"Slot binding expectation failed\n");exit(1);}
            slot_bindings[nslot_bindings].location=a;slot_bindings[nslot_bindings].expected=b;
            slot_bindings[nslot_bindings++].target=c;
        } else {fprintf(stderr,"Unknown binding record\n");exit(1);}
    }
    if(ferror(f) || fclose(f)){fprintf(stderr,"Binding manifest read failed\n");exit(1);}
    printf("Loaded %u value and %u contextual slot bindings\n",nbindings,nslot_bindings);
}
static bool bound_slot(uint64_t location,uint64_t expected,uint64_t *target) {
    bool found=false;
    for(unsigned i=0;i<nslot_bindings;i++)if(slot_bindings[i].location==location) {
        if(slot_bindings[i].expected!=expected || (found && *target!=slot_bindings[i].target)) { fprintf(stderr,"bind.h:%d\n",__LINE__); exit(1); }
        *target=slot_bindings[i].target;found=true;
    }
    return found;
}
