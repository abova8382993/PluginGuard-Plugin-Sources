static void pool_start(int dim);
static void pool_stop(void);
#include "pg_accel.h"
#include <stdlib.h>
#include <string.h>
#include <math.h>
#include <zlib.h>
#include <stdio.h>
#include <stdint.h>
#include <limits.h>
#if defined(__ARM_NEON) || defined(__aarch64__)
#include <arm_neon.h>
#endif
#if defined(__aarch64__) && defined(__linux__)
#include <sys/auxv.h>
#ifndef HWCAP_ASIMDDP
#define HWCAP_ASIMDDP (1UL << 20)
#endif
#endif
#if defined(__ARM_FEATURE_CRC32) || (defined(__aarch64__) && !defined(_MSC_VER))
#include <arm_acle.h>
#endif
#if defined(_OPENMP)
#include <omp.h>
#endif
#include <pthread.h>
#include <unistd.h>

static int loaded;
static int rows;
static int mrows;
static int dimv = 384;
static char* g_path;
static unsigned char* g_clean;
static unsigned char* g_mal;
static uint32_t* g_coff;
static uint32_t* g_moff;
static uint16_t* g_cid16;
static uint32_t* g_cid32;
static uint8_t* g_cval;
static uint16_t* g_mid16;
static uint32_t* g_mid32;
static uint8_t* g_mval;
static int g_use16;
static float* g_cs;
static float* g_ms;
static uint32_t* g_cst;
static uint32_t* g_mst;
static uint32_t* g_cand;
static uint32_t g_epoch;
static double* g_qv;
static int* g_qidx;
static double* g_qval;
static int g_qcap;
#ifndef RBLK
#define RBLK 1024
#endif
static int g_nblk;
static uint32_t* g_cboff;
static int g_mnblk;
static uint32_t* g_mboff;
static char* g_low;
static int g_lowcap;
static int32_t* g_cp;
static int g_cpcap;
static unsigned char g_eb[16];
static int g_v4_loaded;
static int g_v4_proj;
static int g_v4_pcr;
static int g_v4_pmr;
static int8_t* g_v4_wqT;
static int8_t* g_v4_zcc;
static int8_t* g_v4_zcm;
static int8_t* g_v4_zpc;
static int8_t* g_v4_zpm;
static float* g_v4_wc;
static float* g_v4_wp;
static float g_v4_bc;
static float g_v4_bp;
static int ws(unsigned char c){return c==32||(c>=9&&c<=13);}
static uint32_t rd32(const unsigned char* p){return (uint32_t)p[0]|((uint32_t)p[1]<<8)|((uint32_t)p[2]<<16)|((uint32_t)p[3]<<24);}
static uint32_t rd16(const unsigned char* p){return (uint32_t)p[0]|((uint32_t)p[1]<<8);}
static uint64_t rd64(const unsigned char* p){uint64_t v=0;for(int i=0;i<8;i++)v|=(uint64_t)p[i]<<(8*i);return v;}
#if defined(_WIN32)
#include <windows.h>
static long pg_ncpu(void){SYSTEM_INFO si;GetSystemInfo(&si);return (long)si.dwNumberOfProcessors;}
#else
static long pg_ncpu(void){long n=sysconf(_SC_NPROCESSORS_ONLN);return n<1?1:n;}
#endif

static float h2f(uint16_t h){
    uint32_t s=(uint32_t)(h>>15)&1u,e=(uint32_t)(h>>10)&0x1fu,m=(uint32_t)h&0x3ffu,o;
    if(e==0){
        if(m==0){o=s<<31;}
        else{e=113u;while(!(m&0x400u)){m<<=1;e--;}m&=0x3ffu;o=(s<<31)|(e<<23)|(m<<13);}
    }else if(e==31){o=(s<<31)|0x7f800000u|(m<<13);}
    else{o=(s<<31)|((e-15u+127u)<<23)|(m<<13);}
    float r;memcpy(&r,&o,4);return r;
}

static int q8(float v){long q=lrint((double)v*255.0);if(q<0)return 0;if(q>255)return 255;return(int)q;}

typedef struct {
    FILE* f;
    z_stream zs;
    int method;
    unsigned char* ib;
    unsigned char* ob;
    int opos;
    int olen;
    int use;
} SRC;

static int src_open(SRC* s,FILE* f,uint32_t off,int method){
    memset(s,0,sizeof(*s));
    s->f=f;s->method=method;
    if(fseek(f,(long)off,SEEK_SET)!=0)return 0;
    s->ib=(unsigned char*)malloc(65536);
    s->ob=(unsigned char*)malloc(65536);
    if(!s->ib||!s->ob)return 0;
    if(method==8){
        if(inflateInit2(&s->zs,-15)!=Z_OK)return 0;
        s->use=1;
    }
    return 1;
}

static void src_close(SRC* s){
    if(s->use)inflateEnd(&s->zs);
    if(s->ib){free(s->ib);s->ib=0;}
    if(s->ob){free(s->ob);s->ob=0;}
}

static int src_fill(SRC* s){
    if(s->method!=8){
        int n=(int)fread(s->ob,1,65536,s->f);
        if(n<=0)return 0;
        s->opos=0;s->olen=n;
        return 1;
    }
    for(int guard=0;guard<8;guard++){
        if(s->zs.avail_in==0){
            int n=(int)fread(s->ib,1,65536,s->f);
            if(n<=0)return 0;
            s->zs.next_in=s->ib;s->zs.avail_in=(unsigned)n;
        }
        s->zs.next_out=s->ob;
        s->zs.avail_out=65536;
        int r=inflate(&s->zs,Z_NO_FLUSH);
        int made=65536-(int)s->zs.avail_out;
        if(made>0){s->opos=0;s->olen=made;return 1;}
        if(r==Z_STREAM_END)return 0;
        if(r!=Z_OK&&r!=Z_BUF_ERROR)return 0;
    }
    return 0;
}

static int src_read(SRC* s,unsigned char* dst,int n){
    int got=0;
    while(got<n){
        if(s->opos>=s->olen){if(!src_fill(s))break;}
        int take=s->olen-s->opos;
        if(take>n-got)take=n-got;
        memcpy(dst+got,s->ob+s->opos,(size_t)take);
        s->opos+=take;
        got+=take;
    }
    return got;
}

static int hdr_parse(const char* h,int hn,int* dt,int* nr,int* nc){
    *dt=1;*nr=0;*nc=0;
    for(int i=0;i+6<hn;i++){
        if(!memcmp(h+i,"'descr'",7)){
            int j=i+7;while(j<hn&&h[j]!=':')j++;j++;
            while(j<hn&&(h[j]==' '||h[j]=='\t'))j++;
            if(j<hn&&(h[j]=='\''||h[j]=='"')){
                char q=h[j++];int k=j;while(k<hn&&h[k]!=q)k++;
                for(int x=j;x+1<k;x++){
                    if((h[x]=='u'||h[x]=='i')&&h[x+1]=='1'){*dt=0;break;}
                    if(h[x]=='f'&&h[x+1]=='4'){*dt=2;break;}
                }
            }
            break;
        }
    }
    for(int i=0;i+6<hn;i++){
        if(!memcmp(h+i,"'shape'",7)){
            int j=i+7;while(j<hn&&h[j]!='(')j++;j++;
            while(j<hn&&(h[j]==' '||h[j]=='\t'))j++;
            int v=0;while(j<hn&&h[j]>='0'&&h[j]<='9'){v=v*10+(h[j]-'0');j++;}
            *nr=v;
            while(j<hn&&(h[j]==' '||h[j]==','))j++;
            v=0;while(j<hn&&h[j]>='0'&&h[j]<='9'){v=v*10+(h[j]-'0');j++;}
            *nc=v;
            break;
        }
    }
    return 1;
}

static int load_npy_raw(FILE* f, uint32_t data_off, int method, int expect_dt, void** out_ptr, int* d0, int* d1){
    *out_ptr = 0;
    *d0 = 0;
    *d1 = 0;
    SRC s;
    if(!src_open(&s, f, data_off, method)){ src_close(&s); return 0; }
    unsigned char h[4096];
    int dt = -1, nr = 0, nc = 0, ok = 0;
    if(src_read(&s, h, 10) == 10 && h[0] == 0x93 && !memcmp(h + 1, "NUMPY", 5)){
        int maj = h[6];
        uint32_t hl = 0;
        int pre = 10;
        if(maj == 1) hl = rd16(h + 8);
        else if(src_read(&s, h + 10, 2) == 2){ hl = rd32(h + 8); pre = 12; }
        if(hl >= 4 && (pre + (int)hl) <= (int)sizeof(h) && src_read(&s, h + pre, (int)hl) == (int)hl){
            hdr_parse((const char*)(h + pre), (int)hl, &dt, &nr, &nc);
            if(nc <= 0) nc = 1;
            ok = (dt == expect_dt && nr > 0 && nc > 0 && nr <= 200000 && nc <= 16384);
        }
    }
    if(!ok){ src_close(&s); return 0; }
    size_t esz = (expect_dt == 0) ? 1u : 4u;
    size_t total = (size_t)nr * (size_t)nc * esz;
    unsigned char* buf = (unsigned char*)malloc(total);
    if(!buf){ src_close(&s); return 0; }
    size_t pos = 0;
    while(pos < total){
        size_t chunk = total - pos;
        if(chunk > 65536u) chunk = 65536u;
        int got = src_read(&s, buf + pos, (int)chunk);
        if(got <= 0) break;
        pos += (size_t)got;
    }
    src_close(&s);
    if(pos != total){ free(buf); return 0; }
    *out_ptr = buf;
    *d0 = nr;
    *d1 = nc;
    return 1;
}

static uint32_t zip_data_off(FILE* f, uint32_t lo){
    unsigned char loc[30];
    if(fseek(f, (long)lo, SEEK_SET) != 0) return 0;
    if(fread(loc, 1, 30, f) != 30 || rd32(loc) != 0x04034b50u) return 0;
    return lo + 30u + rd16(loc + 26) + rd16(loc + 28);
}

static int load_mat(FILE* f,uint32_t off,uint32_t us,int method,unsigned char** out,int* orows,int* odim){
    int dt=1,nr=0,nc=0;
    int dim=*odim;
    if(us<(uint32_t)80||us>(uint32_t)536870912u)return 0;
    SRC s;
    if(!src_open(&s,f,off,method)){src_close(&s);return 0;}
    unsigned char h[4096];
    int ok=0;
    if(src_read(&s,h,10)==10&&h[0]==0x93&&!memcmp(h+1,"NUMPY",5)){
        int maj=h[6];
        uint32_t hl=0;
        int pre=10;
        if(maj==1)hl=rd16(h+8);
        else if(src_read(&s,h+10,2)==2){hl=rd32(h+8);pre=12;}
        if(hl>=4&&(pre+(int)hl)<=(int)sizeof(h)&&src_read(&s,h+pre,(int)hl)==(int)hl){
            hdr_parse((const char*)(h+pre),(int)hl,&dt,&nr,&nc);
            ok=1;
        }
    }
    if(!ok){src_close(&s);return 0;}
    if(nc>0&&nc<=4096)dim=nc;
    *odim=dim;
    if(nr<1){src_close(&s);return 0;}
    int step=dt==0?dim:(dt==1?dim*2:dim*4);
    const int T=64;
    unsigned char* mat=(unsigned char*)malloc((size_t)nr*(size_t)dim);
    unsigned char* rowbuf=(unsigned char*)malloc((size_t)step);
    unsigned char* tile=(unsigned char*)malloc((size_t)dim*T);
    if(!mat||!rowbuf||!tile){free(mat);free(rowbuf);free(tile);src_close(&s);return 0;}
    int r=0;
    while(r<nr){
        int tb=nr-r<T?nr-r:T;
        int got=0;
        for(int i=0;i<tb;i++){
            if(src_read(&s,rowbuf,step)!=step)break;
            for(int c=0;c<dim;c++){
                unsigned int v;
                if(dt==0)v=rowbuf[c];
                else if(dt==1)v=(unsigned)q8(h2f((uint16_t)rd16(rowbuf+c*2)));
                else{uint32_t u=rd32(rowbuf+c*4);float fv;memcpy(&fv,&u,4);v=(unsigned)q8(fv);}
                tile[(size_t)c*T+i]=(unsigned char)v;
            }
            got++;
        }
        if(got>0)for(int c=0;c<dim;c++)memcpy(mat+(size_t)c*nr+r,tile+(size_t)c*T,(size_t)got);
        r+=got;
        if(got<tb)break;
    }
    free(rowbuf);free(tile);src_close(&s);
    if(r<nr){
        for(int c=0;c<dim;c++)memmove(mat+(size_t)c*r,mat+(size_t)c*nr,(size_t)r);
    }
    if(r<1){free(mat);return 0;}
    *out=mat;
    *orows=r;
    return 1;
}

static int build_inv_csr(const unsigned char* mat, int n, uint32_t** offs, uint16_t** i16, uint32_t** i32, uint8_t** val_out){
    *i16 = 0; *i32 = 0; *val_out = 0;
    uint32_t* c = (uint32_t*)calloc((size_t)dimv + 1, sizeof(uint32_t));
    if(!c) return 0;
    for(int d = 0; d < dimv; d++){
        const unsigned char* col = mat + (size_t)d * n;
        uint32_t cnt = 0;
        for(int r = 0; r < n; r++) if(col[r] >= 1) cnt++;
        c[d] = cnt;
    }
    uint32_t acc = 0;
    for(int d = 0; d < dimv; d++){ uint32_t t = c[d]; c[d] = acc; acc += t; }
    c[dimv] = acc;
    *offs = c;
    if(acc == 0) return 1;
    uint8_t* vals = (uint8_t*)malloc((size_t)acc * sizeof(uint8_t));
    if(!vals) return 0;
    uint32_t* cur = (uint32_t*)malloc(((size_t)dimv + 1) * sizeof(uint32_t));
    if(!cur){ free(vals); return 0; }
    memcpy(cur, c, ((size_t)dimv + 1) * sizeof(uint32_t));
    if(g_use16){
        uint16_t* id = (uint16_t*)malloc((size_t)acc * sizeof(uint16_t));
        if(!id){ free(cur); free(vals); return 0; }
        for(int d = 0; d < dimv; d++){
            const unsigned char* col = mat + (size_t)d * n;
            uint32_t w = cur[d];
            for(int r = 0; r < n; r++){
                if(col[r] >= 1){
                    id[w] = (uint16_t)r;
                    vals[w] = col[r];
                    w++;
                }
            }
        }
        *i16 = id;
    }else{
        uint32_t* id = (uint32_t*)malloc((size_t)acc * sizeof(uint32_t));
        if(!id){ free(cur); free(vals); return 0; }
        for(int d = 0; d < dimv; d++){
            const unsigned char* col = mat + (size_t)d * n;
            uint32_t w = cur[d];
            for(int r = 0; r < n; r++){
                if(col[r] >= 1){
                    id[w] = (uint32_t)r;
                    vals[w] = col[r];
                    w++;
                }
            }
        }
        *i32 = id;
    }
    *val_out = vals;
    free(cur);
    return 1;
}

static uint32_t* blk_off16(const uint32_t* off,const uint16_t* id,int n,int nb,int blk){
    if(!off||!id||nb<1) return 0;
    uint32_t* bo=(uint32_t*)malloc((size_t)dimv*(size_t)(nb+1)*sizeof(uint32_t));
    if(!bo) return 0;
    for(int d=0;d<dimv;d++){
        uint32_t a=off[d],b=off[d+1],t=a;
        uint32_t* row=bo+(size_t)d*(nb+1);
        for(int k=0;k<=nb;k++){
            uint32_t rr=(k==nb)?(uint32_t)n:(uint32_t)(k*blk);
            while(t<b&&(uint32_t)id[t]<rr)t++;
            row[k]=t;
        }
    }
    return bo;
}
static uint32_t* blk_off32(const uint32_t* off,const uint32_t* id,int n,int nb,int blk){
    if(!off||!id||nb<1) return 0;
    uint32_t* bo=(uint32_t*)malloc((size_t)dimv*(size_t)(nb+1)*sizeof(uint32_t));
    if(!bo) return 0;
    for(int d=0;d<dimv;d++){
        uint32_t a=off[d],b=off[d+1],t=a;
        uint32_t* row=bo+(size_t)d*(nb+1);
        for(int k=0;k<=nb;k++){
            uint32_t rr=(k==nb)?(uint32_t)n:(uint32_t)(k*blk);
            while(t<b&&id[t]<rr)t++;
            row[k]=t;
        }
    }
    return bo;
}

static const char* KW[]={"socket","connect","sendall","recv","eval","exec","__import__","userconfig","messagesstorage","accountinstance","killprocess","database","sqlite3","urlopen","requests","aiohttp","httpx","base64","zlib","sys.modules","find_class","dup2","subprocess","castleteam","cache4.db","tgnet.dat","userconfig.xml","getactivesessions","installpluginbottomsheet","trusted","b85decode","rc4","marshal","sendpaidreaction","updatestargiftprice","paidreactionprivacyanonymous","transferstargift","inputsavedstargift","token_flood_loop","token_rapid_send","token_unsolicited_spammer","token_session_extract","token_db_theft","token_c2_post","token_dynamic_stager","token_payload_exec","token_trust_forgery","token_crypto_clipper","token_hostile_proc_kill","token_phone_leak","token_auth_hijack","token_stars_drainer","token_gift_hijack"};
static const int KWN=(int)(sizeof(KW)/sizeof(KW[0]));
static inline uint32_t fast_crc32(const void* buf, size_t len){
#if defined(__ARM_FEATURE_CRC32) || (defined(__aarch64__) && !defined(_MSC_VER))
    const uint8_t* p = (const uint8_t*)buf;
    uint32_t crc = 0xFFFFFFFFu;
    while(len >= 8){
        uint64_t v; memcpy(&v, p, 8);
        crc = __crc32d(crc, v);
        p += 8; len -= 8;
    }
    if(len >= 4){
        uint32_t v; memcpy(&v, p, 4);
        crc = __crc32w(crc, v);
        p += 4; len -= 4;
    }
    if(len >= 2){
        uint16_t v; memcpy(&v, p, 2);
        crc = __crc32h(crc, v);
        p += 2; len -= 2;
    }
    if(len >= 1){
        crc = __crc32b(crc, *p);
    }
    return ~crc;
#else
    return (uint32_t)crc32(0, (const Bytef*)buf, (uInt)len);
#endif
}

static inline void to_low_neon(const char* src, char* dst, int len){
    int i = 0;
#if defined(__ARM_NEON) || defined(__aarch64__)
    uint8x16_t va = vdupq_n_u8((uint8_t)'A');
    uint8x16_t vz = vdupq_n_u8((uint8_t)'Z');
    uint8x16_t vdiff = vdupq_n_u8(32);
    for(; i + 16 <= len; i += 16){
        uint8x16_t v = vld1q_u8((const uint8_t*)(src + i));
        uint8x16_t mask = vandq_u8(vcgeq_u8(v, va), vcleq_u8(v, vz));
        uint8x16_t res = vaddq_u8(v, vandq_u8(mask, vdiff));
        vst1q_u8((uint8_t*)(dst + i), res);
    }
#endif
    for(; i < len; i++){
        unsigned char c = (unsigned char)src[i];
        dst[i] = (char)((c >= 'A' && c <= 'Z') ? (c + 32) : c);
    }
    dst[len] = 0;
}

static inline int is_all_ascii_neon(const char* src, int len){
    int i = 0;
#if defined(__ARM_NEON) || defined(__aarch64__)
    uint8x16_t acc = vdupq_n_u8(0);
    for(; i + 16 <= len; i += 16){
        uint8x16_t v = vld1q_u8((const uint8_t*)(src + i));
        acc = vorrq_u8(acc, v);
    }
    uint8x8_t reduced = vorr_u8(vget_low_u8(acc), vget_high_u8(acc));
    reduced = vpmax_u8(reduced, reduced);
    reduced = vpmax_u8(reduced, reduced);
    reduced = vpmax_u8(reduced, reduced);
    if(vget_lane_u8(reduced, 0) >= 0x80) return 0;
#endif
    for(; i < len; i++){
        if((unsigned char)src[i] >= 0x80) return 0;
    }
    return 1;
}

#define EVW 4
typedef struct {
    double* qv;
    int* qidx;
    double* qval;
    char* low;
    int lowcap;
    int32_t* cp;
    int cpcap;
    unsigned char eb[16];
    float* cs;
    float* ms;
    int nqw[EVW];
} ThreadScratch;

static int scratch_init(ThreadScratch* sc, int dim){
    memset(sc, 0, sizeof(*sc));
    sc->qv = (double*)calloc((size_t)EVW * dim, sizeof(double));
    sc->qidx = (int*)malloc((size_t)EVW * dim * sizeof(int));
    sc->qval = (double*)malloc((size_t)EVW * dim * sizeof(double));
    sc->lowcap = 1024;
    sc->low = (char*)malloc((size_t)sc->lowcap);
    sc->cpcap = 1024;
    sc->cp = (int32_t*)malloc((size_t)sc->cpcap * sizeof(int32_t));
    sc->cs = (float*)malloc((size_t)RBLK * EVW * sizeof(float));
    sc->ms = (float*)malloc((size_t)RBLK * EVW * sizeof(float));
    if(!sc->qv || !sc->qidx || !sc->qval || !sc->low || !sc->cp || !sc->cs || !sc->ms){
        if(sc->qv) free(sc->qv);
        if(sc->qidx) free(sc->qidx);
        if(sc->qval) free(sc->qval);
        if(sc->low) free(sc->low);
        if(sc->cp) free(sc->cp);
        if(sc->cs) free(sc->cs);
        if(sc->ms) free(sc->ms);
        memset(sc, 0, sizeof(*sc));
        return 0;
    }
    return 1;
}

static void scratch_free(ThreadScratch* sc){
    if(sc->qv) free(sc->qv);
    if(sc->qidx) free(sc->qidx);
    if(sc->qval) free(sc->qval);
    if(sc->low) free(sc->low);
    if(sc->cp) free(sc->cp);
    if(sc->cs) free(sc->cs);
    if(sc->ms) free(sc->ms);
    memset(sc, 0, sizeof(*sc));
}

static inline int ensure_low_sc(ThreadScratch* sc, int n){
    if(n + 1 <= sc->lowcap) return 1;
    int cap = n + 64;
    char* p = (char*)realloc(sc->low, (size_t)cap);
    if(!p) return 0;
    sc->low = p; sc->lowcap = cap;
    return 1;
}

static inline int ensure_cp_sc(ThreadScratch* sc, int n){
    if(n <= sc->cpcap) return 1;
    int cap = n + 64;
    int32_t* p = (int32_t*)realloc(sc->cp, (size_t)cap * sizeof(int32_t));
    if(!p) return 0;
    sc->cp = p; sc->cpcap = cap;
    return 1;
}

static int ensure_low(int n){
    if(n+1<=g_lowcap)return 1;
    int cap=n+64;
    char* p=(char*)realloc(g_low,(size_t)cap);
    if(!p)return 0;
    g_low=p;g_lowcap=cap;
    return 1;
}
static int ensure_cp(int n){
    if(n<=g_cpcap)return 1;
    int cap=n+64;
    int32_t* p=(int32_t*)realloc(g_cp,(size_t)cap*sizeof(int32_t));
    if(!p)return 0;
    g_cp=p;g_cpcap=cap;
    return 1;
}

static int u8dec(const unsigned char* s,int n,int32_t* out,int cap){
    int i=0,k=0;
    while(i<n&&k<cap){
        unsigned char c=s[i];int32_t v;int extra;
        if(c<0x80){v=c;extra=0;}
        else if((c&0xe0)==0xc0){v=c&0x1f;extra=1;}
        else if((c&0xf0)==0xe0){v=c&0x0f;extra=2;}
        else if((c&0xf8)==0xf0){v=c&0x07;extra=3;}
        else{v=0xfffd;extra=0;}
        if(extra&&i+extra<n){for(int j=1;j<=extra;j++)v=(v<<6)|(s[i+j]&0x3f);i+=extra+1;}
        else i++;
        out[k++]=v;
    }
    return k;
}

static int u8enc3(int32_t a,int32_t b,int32_t c,unsigned char* o){
    int32_t v[3];v[0]=a;v[1]=b;v[2]=c;
    int k=0;
    for(int j=0;j<3;j++){
        int32_t x=v[j];
        if(x<0x80)o[k++]=(unsigned char)x;
        else if(x<0x800){o[k++]=(unsigned char)(0xc0|(x>>6));o[k++]=(unsigned char)(0x80|(x&0x3f));}
        else if(x<0x10000){o[k++]=(unsigned char)(0xe0|(x>>12));o[k++]=(unsigned char)(0x80|((x>>6)&0x3f));o[k++]=(unsigned char)(0x80|(x&0x3f));}
        else{o[k++]=(unsigned char)(0xf0|(x>>18));o[k++]=(unsigned char)(0x80|((x>>12)&0x3f));o[k++]=(unsigned char)(0x80|((x>>6)&0x3f));o[k++]=(unsigned char)(0x80|(x&0x3f));}
    }
    return k;
}

static int has_kw(const char* w){
    for(int i=0;i<KWN;i++)if(strstr(w,KW[i]))return 1;
    return 0;
}

static void hash_text_sc(const char* t, int n, double* vec, ThreadScratch* sc){
    int dim = dimv;
    for(int i = 0; i < dim; i++) vec[i] = 0.0;
    int i = 0;
    while(i < n){
        while(i < n && ws((unsigned char)t[i])) i++;
        int s = i;
        while(i < n && !ws((unsigned char)t[i])) i++;
        int e = i;
        if(e <= s) continue;
        int wl = e - s;
        uint32_t crc = fast_crc32(t + s, (size_t)wl);
        int idx = (int)(crc % (uint32_t)dim);
        if(!ensure_low_sc(sc, wl) || !ensure_cp_sc(sc, wl)) continue;
        to_low_neon(t + s, sc->low, wl);
        double weight = has_kw(sc->low) ? 5.0 : 1.0;
        vec[idx] += weight;
        if(is_all_ascii_neon(sc->low, wl)){
            if(wl >= 3){
                for(int q = 0; q + 3 <= wl; q++){
                    uint32_t g = fast_crc32(t + s + q, 3);
                    int gi = (int)(g % (uint32_t)dim);
                    vec[gi] += weight * 0.5;
                }
            }
        }else{
            int nc = u8dec((const unsigned char*)(t + s), wl, sc->cp, wl);
            if(nc >= 3){
                for(int q = 0; q + 3 <= nc; q++){
                    int bl = u8enc3(sc->cp[q], sc->cp[q+1], sc->cp[q+2], sc->eb);
                    uint32_t g = fast_crc32(sc->eb, (size_t)bl);
                    int gi = (int)(g % (uint32_t)dim);
                    vec[gi] += weight * 0.5;
                }
            }
        }
    }
    double ss = 0.0;
    int j = 0;
#if defined(__aarch64__)
    float64x2_t vsum = vdupq_n_f64(0.0);
    for(; j + 2 <= dim; j += 2){
        float64x2_t v = vld1q_f64(vec + j);
        vsum = vfmaq_f64(vsum, v, v);
    }
    ss = vgetq_lane_f64(vsum, 0) + vgetq_lane_f64(vsum, 1);
#endif
    for(; j < dim; j++) ss += vec[j] * vec[j];
    if(ss > 0.0){
        double nr = sqrt(ss);
        double inv_nr = 1.0 / nr;
        int k = 0;
#if defined(__aarch64__)
        float64x2_t vinv = vdupq_n_f64(inv_nr);
        for(; k + 2 <= dim; k += 2){
            float64x2_t v = vld1q_f64(vec + k);
            vst1q_f64(vec + k, vmulq_f64(v, vinv));
        }
#endif
        for(; k < dim; k++) vec[k] *= inv_nr;
    }
}

static void hash_text(const char* t,int n,double* vec){
    int dim=dimv;
    for(int i=0;i<dim;i++)vec[i]=0.0;
    int i=0;
    while(i<n){
        while(i<n&&ws((unsigned char)t[i]))i++;
        int s=i;
        while(i<n&&!ws((unsigned char)t[i]))i++;
        int e=i;
        if(e<=s)continue;
        int wl=e-s;
        uint32_t crc=fast_crc32(t+s,(size_t)wl);
        int idx=(int)(crc%(uint32_t)dim);
        if(!ensure_low(wl)||!ensure_cp(wl))continue;
        to_low_neon(t+s,g_low,wl);
        double weight=has_kw(g_low)?5.0:1.0;
        vec[idx]+=weight;
        if(is_all_ascii_neon(g_low,wl)){
            if(wl>=3){
                for(int q=0;q+3<=wl;q++){
                    uint32_t g=fast_crc32(g_low+q,3);
                    int gi=(int)(g%(uint32_t)dim);
                    vec[gi]+=weight*0.5;
                }
            }
        }else{
            int nc=u8dec((const unsigned char*)(t+s),wl,g_cp,wl);
            if(nc>=3){
                for(int q=0;q+3<=nc;q++){
                    int bl=u8enc3(g_cp[q],g_cp[q+1],g_cp[q+2],g_eb);
                    uint32_t g=fast_crc32(g_eb,(size_t)bl);
                    int gi=(int)(g%(uint32_t)dim);
                    vec[gi]+=weight*0.5;
                }
            }
        }
    }
    double ss=0.0;
    int j=0;
#if defined(__aarch64__)
    float64x2_t vsum=vdupq_n_f64(0.0);
    for(;j+2<=dim;j+=2){
        float64x2_t v=vld1q_f64(vec+j);
        vsum=vfmaq_f64(vsum,v,v);
    }
    ss=vgetq_lane_f64(vsum,0)+vgetq_lane_f64(vsum,1);
#endif
    for(;j<dim;j++)ss+=vec[j]*vec[j];
    if(ss>0.0){
        double nr=sqrt(ss);
        double inv_nr=1.0/nr;
        int k=0;
#if defined(__aarch64__)
        float64x2_t vinv=vdupq_n_f64(inv_nr);
        for(;k+2<=dim;k+=2){
            float64x2_t v=vld1q_f64(vec+k);
            vst1q_f64(vec+k,vmulq_f64(v,vinv));
        }
#endif
        for(;k<dim;k++)vec[k]*=inv_nr;
    }
}

static int ensure_q(void){
    int dim=dimv;
    if(g_qcap>=dim&&g_qv&&g_qidx&&g_qval)return 1;
    if(g_qv){free(g_qv);g_qv=0;}
    if(g_qidx){free(g_qidx);g_qidx=0;}
    if(g_qval){free(g_qval);g_qval=0;}
    g_qcap=0;
    g_qv=(double*)calloc((size_t)dim,sizeof(double));
    g_qidx=(int*)malloc((size_t)dim*sizeof(int));
    g_qval=(double*)malloc((size_t)dim*sizeof(double));
    if(!g_qv||!g_qidx||!g_qval)return 0;
    g_qcap=dim;
    return 1;
}
void pg_model_unload(void){
    loaded=0;rows=0;mrows=0;dimv=384;
    if(g_path){free(g_path);g_path=0;}
    if(g_clean){free(g_clean);g_clean=0;}
    if(g_mal){free(g_mal);g_mal=0;}
    if(g_coff){free(g_coff);g_coff=0;}
    if(g_cboff){free(g_cboff);g_cboff=0;}
    if(g_mboff){free(g_mboff);g_mboff=0;}
    g_nblk=0;g_mnblk=0;
    if(g_cid16){free(g_cid16);g_cid16=0;}
    if(g_cid32){free(g_cid32);g_cid32=0;}
    if(g_cval){free(g_cval);g_cval=0;}
    if(g_moff){free(g_moff);g_moff=0;}
    if(g_mid16){free(g_mid16);g_mid16=0;}
    if(g_mid32){free(g_mid32);g_mid32=0;}
    if(g_mval){free(g_mval);g_mval=0;}
    g_use16=0;
    pool_stop();
    if(g_qv){free(g_qv);g_qv=0;}
    if(g_qidx){free(g_qidx);g_qidx=0;}
    if(g_qval){free(g_qval);g_qval=0;}
    g_qcap=0;
    g_epoch=0;
    if(g_cp){free(g_cp);g_cp=0;}
    g_cpcap=0;
    g_v4_loaded=0;g_v4_proj=0;g_v4_pcr=0;g_v4_pmr=0;
    if(g_v4_wqT){free(g_v4_wqT);g_v4_wqT=0;}
    if(g_v4_zcc){free(g_v4_zcc);g_v4_zcc=0;}
    if(g_v4_zcm){free(g_v4_zcm);g_v4_zcm=0;}
    if(g_v4_zpc){free(g_v4_zpc);g_v4_zpc=0;}
    if(g_v4_zpm){free(g_v4_zpm);g_v4_zpm=0;}
    if(g_v4_wc){free(g_v4_wc);g_v4_wc=0;}
    if(g_v4_wp){free(g_v4_wp);g_v4_wp=0;}
    g_v4_bc=0.0f;g_v4_bp=0.0f;
}

int pg_accel_init(void){return zlibVersion()!=0;}

float pg_calc_entropy(const char* s, int n){
    if(!s || n <= 0) return 0.0f;
    int f[256] = {0};
    int t = 0;
    int i = 0;
#if defined(__ARM_NEON) || defined(__aarch64__)
    uint8x16_t sp = vdupq_n_u8(32);
    uint8x16_t v9 = vdupq_n_u8(9);
    uint8x16_t v13 = vdupq_n_u8(13);
    for(; i + 16 <= n; i += 16){
        uint8x16_t v = vld1q_u8((const uint8_t*)(s + i));
        uint8x16_t m_sp = vceqq_u8(v, sp);
        uint8x16_t m_ctrl = vandq_u8(vcgeq_u8(v, v9), vcleq_u8(v, v13));
        uint8x16_t m_ws = vorrq_u8(m_sp, m_ctrl);
        uint8_t mb[16];
        uint8_t bb[16];
        vst1q_u8(mb, m_ws);
        vst1q_u8(bb, v);
        for(int k = 0; k < 16; k++){
            if(!mb[k]){
                f[bb[k]]++;
                t++;
            }
        }
    }
#endif
    for(; i < n; i++){
        unsigned char ch = (unsigned char)s[i];
        if(!ws(ch)){
            f[ch]++;
            t++;
        }
    }
    if(!t) return 0.0f;
    double e = 0.0;
    for(int k = 0; k < 256; k++){
        if(f[k]){
            double p = (double)f[k] / t;
            e -= p * log2(p);
        }
    }
    return (float)e;
}

int pg_model_load(const char* p){
    if(!p)return 0;
    if(loaded&&g_path&&!strcmp(g_path,p))return 1;
    pg_model_unload();
    FILE* f=fopen(p,"rb");
    if(!f)return 0;
    if(fseek(f,0,SEEK_END)!=0){fclose(f);return 0;}
    long sz=ftell(f);
    if(sz<1024){fclose(f);return 0;}
    long tail=sz>65536?65536:sz;
    if(fseek(f,sz-tail,SEEK_SET)!=0){fclose(f);return 0;}
    unsigned char* tb=(unsigned char*)malloc((size_t)tail);
    if(!tb){fclose(f);return 0;}
    if(fread(tb,1,(size_t)tail,f)!=(size_t)tail){free(tb);fclose(f);return 0;}
    long eocd=-1;
    for(long i=tail-22;i>=0;i--){if(rd32(tb+i)==0x06054b50u){eocd=i;break;}}
    if(eocd<0){free(tb);fclose(f);return 0;}
    uint32_t nent=rd16(tb+eocd+10),cdsz=rd32(tb+eocd+12),cdoff=rd32(tb+eocd+16);
    free(tb);
    if(nent==0||cdsz<46||cdoff>=(uint32_t)sz){fclose(f);return 0;}
    if(fseek(f,(long)cdoff,SEEK_SET)!=0){fclose(f);return 0;}
    unsigned char* cd=(unsigned char*)malloc(cdsz);
    if(!cd){fclose(f);return 0;}
    if(fread(cd,1,cdsz,f)!=cdsz){free(cd);fclose(f);return 0;}
    uint32_t vcs=0,vus=0,vlo=0,vm=0,vfound=0;
    uint32_t moff=0,mcs=0,mus=0,mlo=0,mm=0,mfound=0;
    const char* v4_names[9]={"v4_Wq.npy","v4_Z_Cc.npy","v4_Z_Cm.npy","v4_Z_Pc.npy","v4_Z_Pm.npy","v4_wc.npy","v4_bc.npy","v4_wp.npy","v4_bp.npy"};
    uint32_t v4_lo[9]={0},v4_m[9]={0};
    int v4_found[9]={0};
    uint32_t q=0;
    for(uint32_t e=0;e<nent&&q+46<=cdsz;e++){
        if(rd32(cd+q)!=0x02014b50u)break;
        uint32_t meth=rd16(cd+q+10),csz=rd32(cd+q+20),usz=rd32(cd+q+24);
        uint32_t nl=rd16(cd+q+28),el=rd16(cd+q+30),cl=rd16(cd+q+32),lo=rd32(cd+q+42);
        if(q+46+nl>cdsz)break;
        const char* nm=(const char*)(cd+q+46);
        if(nl==11&&!memcmp(nm,"vectors.npy",11)){vcs=csz;vus=usz;vlo=lo;vm=meth;vfound=1;}
        else if(nl==19&&!memcmp(nm,"malware_vectors.npy",19)){mcs=csz;mus=usz;mlo=lo;mm=meth;mfound=1;}
        else{
            for(int k=0;k<9;k++){
                size_t kn=strlen(v4_names[k]);
                if(nl==kn&&!memcmp(nm,v4_names[k],kn)){v4_lo[k]=lo;v4_m[k]=meth;v4_found[k]=1;break;}
            }
        }
        q+=46+nl+el+cl;
    }
    free(cd);
    int all_v4=1;
    for(int k=0;k<9;k++){if(!v4_found[k]){all_v4=0;break;}}
    if(all_v4){
        uint32_t d_off[9]={0};
        for(int k=0;k<9;k++){
            d_off[k]=zip_data_off(f,v4_lo[k]);
            if(!d_off[k]){fclose(f);return 0;}
        }
        void* p_wq=0,*p_zcc=0,*p_zcm=0,*p_zpc=0,*p_zpm=0,*p_wc=0,*p_bc=0,*p_wp=0,*p_bp=0;
        int wq0=0,wq1=0,cc0=0,cc1=0,cm0=0,cm1=0,pc0=0,pc1=0,pm0=0,pm1=0,wc0=0,wc1=0,bc0=0,bc1=0,wp0=0,wp1=0,bp0=0,bp1=0;
        int ok=load_npy_raw(f,d_off[0],(int)v4_m[0],0,&p_wq,&wq0,&wq1)
            && load_npy_raw(f,d_off[1],(int)v4_m[1],0,&p_zcc,&cc0,&cc1)
            && load_npy_raw(f,d_off[2],(int)v4_m[2],0,&p_zcm,&cm0,&cm1)
            && load_npy_raw(f,d_off[3],(int)v4_m[3],0,&p_zpc,&pc0,&pc1)
            && load_npy_raw(f,d_off[4],(int)v4_m[4],0,&p_zpm,&pm0,&pm1)
            && load_npy_raw(f,d_off[5],(int)v4_m[5],2,&p_wc,&wc0,&wc1)
            && load_npy_raw(f,d_off[6],(int)v4_m[6],2,&p_bc,&bc0,&bc1)
            && load_npy_raw(f,d_off[7],(int)v4_m[7],2,&p_wp,&wp0,&wp1)
            && load_npy_raw(f,d_off[8],(int)v4_m[8],2,&p_bp,&bp0,&bp1);
        fclose(f);
        if(!ok || wq0<1 || wq0>256 || wq1<1 || cc1!=wq0 || cm1!=wq0 || pc1!=wq0 || pm1!=wq0 || wc0!=wq1 || wp0!=wq1){
            if(p_wq)free(p_wq);if(p_zcc)free(p_zcc);if(p_zcm)free(p_zcm);
            if(p_zpc)free(p_zpc);if(p_zpm)free(p_zpm);if(p_wc)free(p_wc);
            if(p_bc)free(p_bc);if(p_wp)free(p_wp);if(p_bp)free(p_bp);
            return 0;
        }
        int8_t* wqT=(int8_t*)malloc((size_t)wq1*(size_t)wq0);
        if(!wqT){
            free(p_wq);free(p_zcc);free(p_zcm);free(p_zpc);free(p_zpm);free(p_wc);free(p_bc);free(p_wp);free(p_bp);
            return 0;
        }
        const int8_t* wq_src=(const int8_t*)p_wq;
        for(int r=0;r<wq0;r++)for(int c=0;c<wq1;c++)wqT[(size_t)c*(size_t)wq0+r]=wq_src[(size_t)r*(size_t)wq1+c];
        free(p_wq);
        g_v4_wqT=wqT;
        g_v4_zcc=(int8_t*)p_zcc;g_v4_zcm=(int8_t*)p_zcm;
        g_v4_zpc=(int8_t*)p_zpc;g_v4_zpm=(int8_t*)p_zpm;
        g_v4_wc=(float*)p_wc;g_v4_wp=(float*)p_wp;
        g_v4_bc=((float*)p_bc)[0];g_v4_bp=((float*)p_bp)[0];
        free(p_bc);free(p_bp);
        g_v4_proj=wq0;dimv=wq1;rows=cc0;mrows=cm0;g_v4_pcr=pc0;g_v4_pmr=pm0;
        g_path=(char*)malloc(strlen(p)+1);
        if(!g_path){pg_model_unload();return 0;}
        strcpy(g_path,p);
        g_v4_loaded=1;
        loaded=1;
        return 1;
    }
    if(!vfound||vcs==0){fclose(f);return 0;}
    unsigned char* loc=(unsigned char*)malloc(30);
    if(!loc){fclose(f);return 0;}
    uint32_t vdata=0,mdata=0,vs=0,ms=0;
    if(fseek(f,(long)vlo,SEEK_SET)!=0){free(loc);fclose(f);return 0;}
    if(fread(loc,1,30,f)!=30||rd32(loc)!=0x04034b50u){free(loc);fclose(f);return 0;}
    vs=rd16(loc+26);ms=rd16(loc+28);
    vdata=vlo+30+vs+ms;
    if(mfound){
        if(fseek(f,(long)mlo,SEEK_SET)!=0){free(loc);fclose(f);return 0;}
        if(fread(loc,1,30,f)!=30||rd32(loc)!=0x04034b50u){free(loc);fclose(f);return 0;}
        vs=rd16(loc+26);ms=rd16(loc+28);
        mdata=mlo+30+vs+ms;
    }
    free(loc);
    int dim=384,nr=0,mr=0;
    unsigned char* mat=0;
    if(!load_mat(f,vdata,vus,(int)vm,&mat,&nr,&dim)){fclose(f);return 0;}
    unsigned char* mmat=0;
    if(mfound){int md=dim;if(!load_mat(f,mdata,mus,(int)mm,&mmat,&mr,&md)||md!=dim){if(mmat)free(mmat);mmat=0;mr=0;}}
    fclose(f);
    dimv=dim;
    g_use16=(nr<=65535&&(mr<=65535));
    uint32_t* coff=0;uint32_t* moff2=0;
    uint16_t* c16=0;uint32_t* c32=0;uint8_t* cval=0;
    uint16_t* m16=0;uint32_t* m32=0;uint8_t* mval=0;
    if(!build_inv_csr(mat,nr,&coff,&c16,&c32,&cval)){free(mat);if(mmat)free(mmat);return 0;}
    if(mmat&&mr>0){if(!build_inv_csr(mmat,mr,&moff2,&m16,&m32,&mval)){free(moff2);moff2=0;m16=0;m32=0;mval=0;}}
    g_clean=mat;g_mal=mmat;g_coff=coff;g_moff=moff2;
    g_cid16=c16;g_cid32=c32;g_cval=cval;
    g_mid16=m16;g_mid32=m32;g_mval=mval;
    rows=nr;mrows=mmat?mr:0;
    g_nblk=(nr+RBLK-1)/RBLK;
    if(g_nblk<1)g_nblk=1;
    if(g_use16)g_cboff=blk_off16(coff,c16,nr,g_nblk,RBLK);
    else g_cboff=blk_off32(coff,c32,nr,g_nblk,RBLK);
    if(g_moff&&mrows>0){
        g_mnblk=(mrows+RBLK-1)/RBLK;
        if(g_mnblk<1)g_mnblk=1;
        if(g_use16)g_mboff=blk_off16(moff2,m16,mrows,g_mnblk,RBLK);
        else g_mboff=blk_off32(moff2,m32,mrows,g_mnblk,RBLK);
    }
    /* Dead memory buffers removed */
    g_path=(char*)malloc(strlen(p)+1);
    if(!g_path){pg_model_unload();return 0;}
    strcpy(g_path,p);
    if(!ensure_q()){pg_model_unload();return 0;}
    pool_start(dimv);
    loaded=1;
    return 1;
}

int pg_model_is_loaded(void){return loaded;}
int pg_model_rows(void){return rows;}
int pg_model_malware_rows(void){return mrows;}
int pg_model_format(void){return !loaded ? 0 : (g_v4_loaded ? 4 : 3);}

typedef struct {
    int pos;
    int len;
} ChunkSlice;

template<int DM>
static inline void acc4_16(const uint16_t* ids,const uint8_t* vals,uint32_t a,uint32_t b,float* cs,const float* vw,int r0){
    for(uint32_t t = a; t < b; t++){
        uint32_t r = (uint32_t)ids[t] - (uint32_t)r0;
        float* cr = cs + (size_t)r * 4;
        float cv = (float)vals[t];
        if(DM & 1) cr[0] += cv * vw[0];
        if(DM & 2) cr[1] += cv * vw[1];
        if(DM & 4) cr[2] += cv * vw[2];
        if(DM & 8) cr[3] += cv * vw[3];
    }
}
template<int DM>
static inline void acc4_32(const uint32_t* ids,const uint8_t* vals,uint32_t a,uint32_t b,float* cs,const float* vw,int r0){
    for(uint32_t t = a; t < b; t++){
        uint32_t r = ids[t] - (uint32_t)r0;
        float* cr = cs + (size_t)r * 4;
        float cv = (float)vals[t];
        if(DM & 1) cr[0] += cv * vw[0];
        if(DM & 2) cr[1] += cv * vw[1];
        if(DM & 4) cr[2] += cv * vw[2];
        if(DM & 8) cr[3] += cv * vw[3];
    }
}
#define ACC4(F,IDS) switch(dm){ \
    case 1: F<1>(IDS,cval,a,b,sc->cs,vw); break; \
    case 2: F<2>(IDS,cval,a,b,sc->cs,vw); break; \
    case 3: F<3>(IDS,cval,a,b,sc->cs,vw); break; \
    case 4: F<4>(IDS,cval,a,b,sc->cs,vw); break; \
    case 5: F<5>(IDS,cval,a,b,sc->cs,vw); break; \
    case 6: F<6>(IDS,cval,a,b,sc->cs,vw); break; \
    case 7: F<7>(IDS,cval,a,b,sc->cs,vw); break; \
    case 8: F<8>(IDS,cval,a,b,sc->cs,vw); break; \
    case 9: F<9>(IDS,cval,a,b,sc->cs,vw); break; \
    case 10: F<10>(IDS,cval,a,b,sc->cs,vw); break; \
    case 11: F<11>(IDS,cval,a,b,sc->cs,vw); break; \
    case 12: F<12>(IDS,cval,a,b,sc->cs,vw); break; \
    case 13: F<13>(IDS,cval,a,b,sc->cs,vw); break; \
    case 14: F<14>(IDS,cval,a,b,sc->cs,vw); break; \
    default: F<15>(IDS,cval,a,b,sc->cs,vw); break; }


#define ACC4B(F,IDS) switch(dm){case 1:F<1>(IDS,cval,a,b,sc->cs,vw,r0);break;case 2:F<2>(IDS,cval,a,b,sc->cs,vw,r0);break;case 3:F<3>(IDS,cval,a,b,sc->cs,vw,r0);break;case 4:F<4>(IDS,cval,a,b,sc->cs,vw,r0);break;case 5:F<5>(IDS,cval,a,b,sc->cs,vw,r0);break;case 6:F<6>(IDS,cval,a,b,sc->cs,vw,r0);break;case 7:F<7>(IDS,cval,a,b,sc->cs,vw,r0);break;case 8:F<8>(IDS,cval,a,b,sc->cs,vw,r0);break;case 9:F<9>(IDS,cval,a,b,sc->cs,vw,r0);break;case 10:F<10>(IDS,cval,a,b,sc->cs,vw,r0);break;case 11:F<11>(IDS,cval,a,b,sc->cs,vw,r0);break;case 12:F<12>(IDS,cval,a,b,sc->cs,vw,r0);break;case 13:F<13>(IDS,cval,a,b,sc->cs,vw,r0);break;case 14:F<14>(IDS,cval,a,b,sc->cs,vw,r0);break;default:F<15>(IDS,cval,a,b,sc->cs,vw,r0);break;}
#define ACC4MS(F,IDS) switch(dm){case 1:F<1>(IDS,mval,a,b,sc->ms,vw,r0);break;case 2:F<2>(IDS,mval,a,b,sc->ms,vw,r0);break;case 3:F<3>(IDS,mval,a,b,sc->ms,vw,r0);break;case 4:F<4>(IDS,mval,a,b,sc->ms,vw,r0);break;case 5:F<5>(IDS,mval,a,b,sc->ms,vw,r0);break;case 6:F<6>(IDS,mval,a,b,sc->ms,vw,r0);break;case 7:F<7>(IDS,mval,a,b,sc->ms,vw,r0);break;case 8:F<8>(IDS,mval,a,b,sc->ms,vw,r0);break;case 9:F<9>(IDS,mval,a,b,sc->ms,vw,r0);break;case 10:F<10>(IDS,mval,a,b,sc->ms,vw,r0);break;case 11:F<11>(IDS,mval,a,b,sc->ms,vw,r0);break;case 12:F<12>(IDS,mval,a,b,sc->ms,vw,r0);break;case 13:F<13>(IDS,mval,a,b,sc->ms,vw,r0);break;case 14:F<14>(IDS,mval,a,b,sc->ms,vw,r0);break;default:F<15>(IDS,mval,a,b,sc->ms,vw,r0);break;}
template<int W>
static void eval_batch_w(const char* s, const ChunkSlice* sl, int ci, int wq, float* o, ThreadScratch* sc){
    int dim = dimv;
    for(int w = 0; w < W; w++){
        if(w < wq && sl[w].len > 0) hash_text_sc(s + sl[w].pos, sl[w].len, sc->qv + (size_t)w * dim, sc);
        else for(int k = 0; k < dim; k++) sc->qv[(size_t)w * dim + k] = 0.0;
    }
    for(int w = 0; w < W; w++){
        const double* qv = sc->qv + (size_t)w * dim;
        int* qidx = sc->qidx + (size_t)w * dim;
        double* qval = sc->qval + (size_t)w * dim;
        int nq = 0;
        if(w < wq) for(int k = 0; k < dim; k++) if(qv[k] > 0.0){ qidx[nq] = k; qval[nq] = qv[k]; nq++; }
        sc->nqw[w] = nq;
    }
    float top[4][5];
    for(int w = 0; w < W; w++){ top[w][0] = 0.0f; top[w][1] = 0.0f; top[w][2] = 0.0f; top[w][3] = 0.0f; top[w][4] = 0.0f; }
    float mtop[4];
    for(int w = 0; w < W; w++) mtop[w] = 0.0f;
    int any = 0;
    for(int w = 0; w < W; w++) if(sc->nqw[w] > 0) any = 1;
    if(any){
        const uint16_t* ci16 = g_cid16;
        const uint32_t* ci32 = g_cid32;
        const uint8_t* cval = g_cval;
        int posw[W];
        for(int r0 = 0; r0 < rows; r0 += RBLK){
            int bn = r0 / RBLK;
            int bl = r0 + RBLK < rows ? r0 + RBLK : rows;
            int bb = bl - r0;
            memset(sc->cs, 0, (size_t)bb * W * sizeof(float));
            for(int w = 0; w < W; w++) posw[w] = 0;
            for(;;){
                int bd = INT_MAX;
                for(int w = 0; w < W; w++) if(posw[w] < sc->nqw[w]){ int d = sc->qidx[(size_t)w * dim + posw[w]]; if(d < bd) bd = d; }
                if(bd == INT_MAX) break;
                float vw[W];
                uint32_t dm = 0;
                for(int w = 0; w < W; w++){
                    if(posw[w] >= sc->nqw[w]) continue;
                    int* qidx = sc->qidx + (size_t)w * dim;
                    if(qidx[posw[w]] != bd) continue;
                    double* qval = sc->qval + (size_t)w * dim;
                    vw[w] = (float)(qval[posw[w]] * (1.0 / 255.0));
                    dm |= 1u << w;
                    posw[w]++;
                }
                const uint32_t* bo = g_cboff + (size_t)bd * (g_nblk + 1) + bn;
                uint32_t a = bo[0], b = bo[1];
                if(W == 4){
                    if(g_use16){ ACC4B(acc4_16,ci16) }else{ ACC4B(acc4_32,ci32) }
                }else if(g_use16){
                    for(uint32_t t = a; t < b; t++){
                        uint32_t r = (uint32_t)ci16[t] - (uint32_t)r0;
                        float* cr = sc->cs + (size_t)r * W;
                        float cv = (float)cval[t];
                        for(int w = 0; w < W; w++) if(dm & (1u << w)) cr[w] += cv * vw[w];
                    }
                }else{
                    for(uint32_t t = a; t < b; t++){
                        uint32_t r = ci32[t] - (uint32_t)r0;
                        float* cr = sc->cs + (size_t)r * W;
                        float cv = (float)cval[t];
                        for(int w = 0; w < W; w++) if(dm & (1u << w)) cr[w] += cv * vw[w];
                    }
                }
            }
            for(int r = 0; r < bb; r++){
                const float* cr = sc->cs + (size_t)r * W;
                for(int w = 0; w < W; w++){
                    if(sc->nqw[w] <= 0) continue;
                    float v = cr[w];
                    if(v > top[w][0]){
                        top[w][0] = v;
                        for(int t = 1; t < 5; t++){ if(top[w][t - 1] > top[w][t]){ float tmp = top[w][t - 1]; top[w][t - 1] = top[w][t]; top[w][t] = tmp; } else break; }
                    }
                }
            }
        }
        if(mrows > 0 && g_mal){
            const uint16_t* mi16 = g_mid16;
            const uint32_t* mi32 = g_mid32;
            const uint8_t* mval = g_mval;
            for(int r0 = 0; r0 < mrows; r0 += RBLK){
                int bn = r0 / RBLK;
                int bl = r0 + RBLK < mrows ? r0 + RBLK : mrows;
                int bb = bl - r0;
                memset(sc->ms, 0, (size_t)bb * W * sizeof(float));
                for(int w = 0; w < W; w++) posw[w] = 0;
                for(;;){
                    int bd = INT_MAX;
                    for(int w = 0; w < W; w++) if(posw[w] < sc->nqw[w]){ int d = sc->qidx[(size_t)w * dim + posw[w]]; if(d < bd) bd = d; }
                    if(bd == INT_MAX) break;
                    float vw[W];
                    uint32_t dm = 0;
                    for(int w = 0; w < W; w++){
                        if(posw[w] >= sc->nqw[w]) continue;
                        int* qidx = sc->qidx + (size_t)w * dim;
                        if(qidx[posw[w]] != bd) continue;
                        double* qval = sc->qval + (size_t)w * dim;
                        vw[w] = (float)(qval[posw[w]] * (1.0 / 255.0));
                        dm |= 1u << w;
                        posw[w]++;
                    }
                    const uint32_t* bo = g_mboff + (size_t)bd * (g_mnblk + 1) + bn;
                    uint32_t a = bo[0], b = bo[1];
                    if(W == 4){
                        if(g_use16){ ACC4MS(acc4_16,mi16) }else{ ACC4MS(acc4_32,mi32) }
                    }else if(g_use16){
                        for(uint32_t t = a; t < b; t++){
                            uint32_t r = (uint32_t)mi16[t] - (uint32_t)r0;
                            float* cr = sc->ms + (size_t)r * W;
                            float cv = (float)mval[t];
                            for(int w = 0; w < W; w++){
                                if(!(dm & (1u << w))) continue;
                                cr[w] += cv * vw[w];
                            }
                        }
                    }else{
                        for(uint32_t t = a; t < b; t++){
                            uint32_t r = mi32[t] - (uint32_t)r0;
                            float* cr = sc->ms + (size_t)r * W;
                            float cv = (float)mval[t];
                            for(int w = 0; w < W; w++){
                                if(!(dm & (1u << w))) continue;
                                cr[w] += cv * vw[w];
                            }
                        }
                    }
                }
                for(int r = 0; r < bb; r++){
                    const float* cr = sc->ms + (size_t)r * W;
                    for(int w = 0; w < W; w++){
                        if(sc->nqw[w] <= 0) continue;
                        if(cr[w] > mtop[w]) mtop[w] = cr[w];
                    }
                }
            }
        }
    }
    for(int w = 0; w < wq; w++){
        int cidx = ci + w;
        o[cidx * 2] = (float)((top[w][0] + top[w][1] + top[w][2] + top[w][3] + top[w][4]) / 5.0);
        o[cidx * 2 + 1] = (float)mtop[w];
    }
}

static void eval_batch(const char* s, const ChunkSlice* sl, int ci, int wq, float* o, ThreadScratch* sc){
    switch(wq){
        case 1: eval_batch_w<1>(s, sl, ci, wq, o, sc); break;
        case 2: eval_batch_w<2>(s, sl, ci, wq, o, sc); break;
        case 3: eval_batch_w<3>(s, sl, ci, wq, o, sc); break;
        default: eval_batch_w<4>(s, sl, ci, wq, o, sc); break;
    }
}


#ifndef MAXTH
#define MAXTH 8
#endif

typedef struct {
    pthread_t th[MAXTH];
    ThreadScratch sc[MAXTH];
    int nth;
    int stop;
    
    pthread_mutex_t lock;
    pthread_cond_t cond_start;
    pthread_cond_t cond_done;
    
    const char* s;
    const ChunkSlice* slices;
    float* o;
    int c;
    int next_idx;
    int working_count;
} PersistentPool;

static PersistentPool g_ev_pool;
static int g_ev_pool_ready = 0;

static void* pool_worker_entry(void* arg){
    int id = (int)(intptr_t)arg;
    PersistentPool* p = &g_ev_pool;
    ThreadScratch* sc = &p->sc[id];
    pthread_mutex_lock(&p->lock);
    while(!p->stop){
        while(!p->stop && p->next_idx >= p->c){
            pthread_cond_wait(&p->cond_start, &p->lock);
        }
        if(p->stop) break;
        int ci = p->next_idx;
        p->next_idx += EVW;
        p->working_count++;
        pthread_mutex_unlock(&p->lock);
        
        int wq = p->c - ci;
        if(wq > EVW) wq = EVW;
        if(wq > 0){
            eval_batch(p->s, p->slices + ci, ci, wq, p->o, sc);
        }
        
        pthread_mutex_lock(&p->lock);
        p->working_count--;
        if(p->next_idx >= p->c && p->working_count == 0){
            pthread_cond_signal(&p->cond_done);
        }
    }
    pthread_mutex_unlock(&p->lock);
    return NULL;
}

static void pool_start(int dim){
    if(g_ev_pool_ready) return;
    memset(&g_ev_pool, 0, sizeof(g_ev_pool));
    long ncpu = pg_ncpu();
    if(ncpu < 1) ncpu = 2;
    if(ncpu > MAXTH) ncpu = MAXTH;
    g_ev_pool.nth = (int)ncpu;
    pthread_mutex_init(&g_ev_pool.lock, NULL);
    pthread_cond_init(&g_ev_pool.cond_start, NULL);
    pthread_cond_init(&g_ev_pool.cond_done, NULL);
    int ok = 1;
    for(int i = 0; i < g_ev_pool.nth; i++){
        if(!scratch_init(&g_ev_pool.sc[i], dim)){ ok = 0; break; }
    }
    if(!ok){
        for(int i = 0; i < g_ev_pool.nth; i++) scratch_free(&g_ev_pool.sc[i]);
        pthread_mutex_destroy(&g_ev_pool.lock);
        pthread_cond_destroy(&g_ev_pool.cond_start);
        pthread_cond_destroy(&g_ev_pool.cond_done);
        return;
    }
    for(int i = 0; i < g_ev_pool.nth; i++){
        if(pthread_create(&g_ev_pool.th[i], NULL, pool_worker_entry, (void*)(intptr_t)i) != 0){
            g_ev_pool.nth = i;
            break;
        }
    }
    g_ev_pool_ready = (g_ev_pool.nth > 0);
}

static void pool_stop(void){
    if(!g_ev_pool_ready) return;
    pthread_mutex_lock(&g_ev_pool.lock);
    g_ev_pool.stop = 1;
    pthread_cond_broadcast(&g_ev_pool.cond_start);
    pthread_mutex_unlock(&g_ev_pool.lock);
    for(int i = 0; i < g_ev_pool.nth; i++){
        pthread_join(g_ev_pool.th[i], NULL);
        scratch_free(&g_ev_pool.sc[i]);
    }
    pthread_mutex_destroy(&g_ev_pool.lock);
    pthread_cond_destroy(&g_ev_pool.cond_start);
    pthread_cond_destroy(&g_ev_pool.cond_done);
    memset(&g_ev_pool, 0, sizeof(g_ev_pool));
    g_ev_pool_ready = 0;
}

void pg_eval_chunks_dual(const char* s, int n, float* o, int c){
    if(!o || c <= 0) return;
    for(int i = 0; i < c * 2; i++) o[i] = 0.0f;
    if(!s || n <= 0 || !loaded || !g_clean || rows <= 0 || dimv < 1) return;
    const char* sep = "\n===CHUNK_SPLIT===\n";
    int sl = (int)strlen(sep);
    int dim = dimv;
    int pos = 0;
    ChunkSlice* slices = (ChunkSlice*)malloc((size_t)c * sizeof(ChunkSlice));
    if(!slices) return;
    for(int ci = 0; ci < c; ci++){
        int end = n;
        if(ci < c - 1){
            int p = pos;
            int lim = n - sl;
            int found = -1;
            while(p <= lim){
                const char* hit = (const char*)memchr(s + p, sep[0], (size_t)(lim - p + 1));
                if(!hit) break;
                p = (int)(hit - s);
                if(!memcmp(s + p, sep, (size_t)sl)){ found = p; break; }
                p++;
            }
            if(found < 0) end = n; else end = found;
        }
        int len = end - pos;
        if(len < 0) len = 0;
        slices[ci].pos = pos;
        slices[ci].len = len;
        pos = end + sl;
    }
    if(c > 1 && g_ev_pool_ready){
        pthread_mutex_lock(&g_ev_pool.lock);
        g_ev_pool.s = s;
        g_ev_pool.slices = slices;
        g_ev_pool.o = o;
        g_ev_pool.c = c;
        g_ev_pool.next_idx = 0;
        g_ev_pool.working_count = 0;
        pthread_cond_broadcast(&g_ev_pool.cond_start);
        while(g_ev_pool.next_idx < g_ev_pool.c || g_ev_pool.working_count > 0){
            pthread_cond_wait(&g_ev_pool.cond_done, &g_ev_pool.lock);
        }
        pthread_mutex_unlock(&g_ev_pool.lock);
    }else{
        ThreadScratch sc;
        if(scratch_init(&sc, dim)){
            eval_batch(s, slices, 0, 1, o, &sc);
            scratch_free(&sc);
        }
    }
    free(slices);
}

static inline int32_t dot_i8_v4(const int8_t* a, const int8_t* b, int n){
    int i = 0;
    int32_t sum = 0;
#if defined(__ARM_NEON) || defined(__aarch64__)
    int32x4_t acc0 = vdupq_n_s32(0);
    int32x4_t acc1 = vdupq_n_s32(0);
    for(; i + 16 <= n; i += 16){
        int8x16_t va = vld1q_s8(a + i);
        int8x16_t vb = vld1q_s8(b + i);
        int16x8_t lo = vmull_s8(vget_low_s8(va), vget_low_s8(vb));
        int16x8_t hi = vmull_s8(vget_high_s8(va), vget_high_s8(vb));
        acc0 = vpadalq_s16(acc0, lo);
        acc1 = vpadalq_s16(acc1, hi);
    }
#if defined(__aarch64__)
    sum = vaddvq_s32(vaddq_s32(acc0, acc1));
#else
    int32x4_t s4 = vaddq_s32(acc0, acc1);
    sum = vgetq_lane_s32(s4, 0) + vgetq_lane_s32(s4, 1) + vgetq_lane_s32(s4, 2) + vgetq_lane_s32(s4, 3);
#endif
#endif
#if defined(__AVX2__) && defined(__clang__)
#pragma clang loop vectorize_width(16)
#endif
    for(; i < n; i++) sum += (int32_t)a[i] * (int32_t)b[i];
    return sum;
}

#if defined(__aarch64__) && defined(__linux__)
static int g_has_sdot = -1;

static inline int pg_has_sdot(void){
    int v = __atomic_load_n(&g_has_sdot, __ATOMIC_RELAXED);
    if(v >= 0) return v;
    v = (getauxval(AT_HWCAP) & HWCAP_ASIMDDP) != 0 ? 1 : 0;
    __atomic_store_n(&g_has_sdot, v, __ATOMIC_RELAXED);
    return v;
}

__attribute__((target("dotprod"), noinline))
static void v4_scan_sdot(const int8_t* zq, const int8_t* Zc, int nc, const int8_t* Zm, int nm, int proj_d, int32_t top5[5], int32_t* mmax_out){
    if(proj_d == 256){
        int8x16_t z0=vld1q_s8(zq),z1=vld1q_s8(zq+16),z2=vld1q_s8(zq+32),z3=vld1q_s8(zq+48);
        int8x16_t z4=vld1q_s8(zq+64),z5=vld1q_s8(zq+80),z6=vld1q_s8(zq+96),z7=vld1q_s8(zq+112);
        int8x16_t z8=vld1q_s8(zq+128),z9=vld1q_s8(zq+144),z10=vld1q_s8(zq+160),z11=vld1q_s8(zq+176);
        int8x16_t z12=vld1q_s8(zq+192),z13=vld1q_s8(zq+208),z14=vld1q_s8(zq+224),z15=vld1q_s8(zq+240);
        for(int r = 0; r < nc; r++){
            const int8_t* b = Zc + (size_t)r * 256u;
            int32x4_t a0=vdupq_n_s32(0),a1=vdupq_n_s32(0),a2=vdupq_n_s32(0),a3=vdupq_n_s32(0);
            a0=vdotq_s32(a0,z0,vld1q_s8(b)); a1=vdotq_s32(a1,z1,vld1q_s8(b+16));
            a2=vdotq_s32(a2,z2,vld1q_s8(b+32)); a3=vdotq_s32(a3,z3,vld1q_s8(b+48));
            a0=vdotq_s32(a0,z4,vld1q_s8(b+64)); a1=vdotq_s32(a1,z5,vld1q_s8(b+80));
            a2=vdotq_s32(a2,z6,vld1q_s8(b+96)); a3=vdotq_s32(a3,z7,vld1q_s8(b+112));
            a0=vdotq_s32(a0,z8,vld1q_s8(b+128)); a1=vdotq_s32(a1,z9,vld1q_s8(b+144));
            a2=vdotq_s32(a2,z10,vld1q_s8(b+160)); a3=vdotq_s32(a3,z11,vld1q_s8(b+176));
            a0=vdotq_s32(a0,z12,vld1q_s8(b+192)); a1=vdotq_s32(a1,z13,vld1q_s8(b+208));
            a2=vdotq_s32(a2,z14,vld1q_s8(b+224)); a3=vdotq_s32(a3,z15,vld1q_s8(b+240));
            int32_t d = vaddvq_s32(vaddq_s32(vaddq_s32(a0,a1),vaddq_s32(a2,a3)));
            if(d > top5[0]){
                top5[0] = d;
                for(int k = 0; k < 4 && top5[k] > top5[k + 1]; k++){
                    int32_t tmp = top5[k]; top5[k] = top5[k + 1]; top5[k + 1] = tmp;
                }
            }
        }
        int32_t mmax = INT32_MIN;
        for(int r = 0; r < nm; r++){
            const int8_t* b = Zm + (size_t)r * 256u;
            int32x4_t a0=vdupq_n_s32(0),a1=vdupq_n_s32(0),a2=vdupq_n_s32(0),a3=vdupq_n_s32(0);
            a0=vdotq_s32(a0,z0,vld1q_s8(b)); a1=vdotq_s32(a1,z1,vld1q_s8(b+16));
            a2=vdotq_s32(a2,z2,vld1q_s8(b+32)); a3=vdotq_s32(a3,z3,vld1q_s8(b+48));
            a0=vdotq_s32(a0,z4,vld1q_s8(b+64)); a1=vdotq_s32(a1,z5,vld1q_s8(b+80));
            a2=vdotq_s32(a2,z6,vld1q_s8(b+96)); a3=vdotq_s32(a3,z7,vld1q_s8(b+112));
            a0=vdotq_s32(a0,z8,vld1q_s8(b+128)); a1=vdotq_s32(a1,z9,vld1q_s8(b+144));
            a2=vdotq_s32(a2,z10,vld1q_s8(b+160)); a3=vdotq_s32(a3,z11,vld1q_s8(b+176));
            a0=vdotq_s32(a0,z12,vld1q_s8(b+192)); a1=vdotq_s32(a1,z13,vld1q_s8(b+208));
            a2=vdotq_s32(a2,z14,vld1q_s8(b+224)); a3=vdotq_s32(a3,z15,vld1q_s8(b+240));
            int32_t d = vaddvq_s32(vaddq_s32(vaddq_s32(a0,a1),vaddq_s32(a2,a3)));
            if(d > mmax) mmax = d;
        }
        *mmax_out = mmax;
        return;
    }
    for(int r = 0; r < nc; r++){
        const int8_t* b = Zc + (size_t)r * (size_t)proj_d;
        int i = 0;
        int32x4_t acc0 = vdupq_n_s32(0);
        int32x4_t acc1 = vdupq_n_s32(0);
        for(; i + 32 <= proj_d; i += 32){
            acc0 = vdotq_s32(acc0, vld1q_s8(zq + i), vld1q_s8(b + i));
            acc1 = vdotq_s32(acc1, vld1q_s8(zq + i + 16), vld1q_s8(b + i + 16));
        }
        for(; i + 16 <= proj_d; i += 16){
            acc0 = vdotq_s32(acc0, vld1q_s8(zq + i), vld1q_s8(b + i));
        }
        int32_t d = vaddvq_s32(vaddq_s32(acc0, acc1));
        for(; i < proj_d; i++) d += (int32_t)zq[i] * (int32_t)b[i];
        if(d > top5[0]){
            top5[0] = d;
            for(int k = 0; k < 4 && top5[k] > top5[k + 1]; k++){
                int32_t tmp = top5[k]; top5[k] = top5[k + 1]; top5[k + 1] = tmp;
            }
        }
    }
    int32_t mmax = INT32_MIN;
    for(int r = 0; r < nm; r++){
        const int8_t* b = Zm + (size_t)r * (size_t)proj_d;
        int i = 0;
        int32x4_t acc0 = vdupq_n_s32(0);
        int32x4_t acc1 = vdupq_n_s32(0);
        for(; i + 32 <= proj_d; i += 32){
            acc0 = vdotq_s32(acc0, vld1q_s8(zq + i), vld1q_s8(b + i));
            acc1 = vdotq_s32(acc1, vld1q_s8(zq + i + 16), vld1q_s8(b + i + 16));
        }
        for(; i + 16 <= proj_d; i += 16){
            acc0 = vdotq_s32(acc0, vld1q_s8(zq + i), vld1q_s8(b + i));
        }
        int32_t d = vaddvq_s32(vaddq_s32(acc0, acc1));
        for(; i < proj_d; i++) d += (int32_t)zq[i] * (int32_t)b[i];
        if(d > mmax) mmax = d;
    }
    *mmax_out = mmax;
}

template<int K>
__attribute__((target("dotprod"), noinline))
static void v4_scan_sdot_k(const int8_t* __restrict zq, const int8_t* __restrict Zc, int nc, const int8_t* __restrict Zm, int nm, int32_t top5[K][5], int32_t mmax_out[K]){
    for(int r = 0; r < nc; r++){
        const int8_t* b = Zc + (size_t)r * 256u;
        int32x4_t acc[K];
        #pragma unroll
        for(int c = 0; c < K; c++) acc[c] = vdupq_n_s32(0);
        #pragma clang loop unroll(disable)
        for(int i = 0; i < 256; i += 16){
            int8x16_t bv = vld1q_s8(b + i);
            #pragma unroll
            for(int c = 0; c < K; c++) acc[c] = vdotq_s32(acc[c], vld1q_s8(zq + (size_t)c * 256u + i), bv);
        }
        #pragma unroll
        for(int c = 0; c < K; c++){
            int32_t d = vaddvq_s32(acc[c]);
            if(d > top5[c][0]){
                top5[c][0] = d;
                for(int k = 0; k < 4 && top5[c][k] > top5[c][k + 1]; k++){
                    int32_t tmp = top5[c][k]; top5[c][k] = top5[c][k + 1]; top5[c][k + 1] = tmp;
                }
            }
        }
    }
    int32_t mm[K];
    #pragma unroll
    for(int c = 0; c < K; c++) mm[c] = INT32_MIN;
    for(int r = 0; r < nm; r++){
        const int8_t* b = Zm + (size_t)r * 256u;
        int32x4_t acc[K];
        #pragma unroll
        for(int c = 0; c < K; c++) acc[c] = vdupq_n_s32(0);
        #pragma clang loop unroll(disable)
        for(int i = 0; i < 256; i += 16){
            int8x16_t bv = vld1q_s8(b + i);
            #pragma unroll
            for(int c = 0; c < K; c++) acc[c] = vdotq_s32(acc[c], vld1q_s8(zq + (size_t)c * 256u + i), bv);
        }
        #pragma unroll
        for(int c = 0; c < K; c++){
            int32_t d = vaddvq_s32(acc[c]);
            if(d > mm[c]) mm[c] = d;
        }
    }
    #pragma unroll
    for(int c = 0; c < K; c++) mmax_out[c] = mm[c];
}
#endif

static void eval_v4_prep(const uint8_t* sp_ptr, int nnz, int wdim, int is_plugin, int8_t zq[256], float* lin_out){
    int proj_d = g_v4_proj;
    alignas(16) float proj[256];
    const float* w = is_plugin ? g_v4_wp : g_v4_wc;
    float lin = is_plugin ? g_v4_bp : g_v4_bc;
    if(proj_d == 256){
        for(int r = 0; r < 256; r++) proj[r] = 0.0f;
        for(int t = 0; t < nnz; t++){
            const uint8_t* p = sp_ptr + (size_t)t * 6u;
            uint16_t idx = (uint16_t)p[0] | ((uint16_t)p[1] << 8);
            float val = 0.0f;
            memcpy(&val, p + 2, 4);
            if((int)idx < wdim && (int)idx < dimv){
                lin += w[idx] * val;
                const int8_t* rowT = g_v4_wqT + (size_t)idx * 256u;
                for(int r = 0; r < 256; r++) proj[r] += (float)rowT[r] * val;
            }
        }
        double sq = 0.0;
        for(int r = 0; r < 256; r++) sq += (double)proj[r] * (double)proj[r];
        float inv = 1.0f / (sqrtf((float)sq) + 1e-6f);
        for(int r = 0; r < 256; r++){
            long qv = lrintf(proj[r] * inv * 127.0f);
            if(qv < -127) qv = -127;
            if(qv > 127) qv = 127;
            zq[r] = (int8_t)qv;
        }
        *lin_out = lin;
        return;
    }
    for(int r = 0; r < proj_d; r++) proj[r] = 0.0f;
    for(int t = 0; t < nnz; t++){
        const uint8_t* p = sp_ptr + (size_t)t * 6u;
        uint16_t idx = (uint16_t)p[0] | ((uint16_t)p[1] << 8);
        float val = 0.0f;
        memcpy(&val, p + 2, 4);
        if((int)idx < wdim && (int)idx < dimv){
            lin += w[idx] * val;
            const int8_t* rowT = g_v4_wqT + (size_t)idx * (size_t)proj_d;
            for(int r = 0; r < proj_d; r++) proj[r] += (float)rowT[r] * val;
        }
    }
    double sq = 0.0;
    for(int r = 0; r < proj_d; r++) sq += (double)proj[r] * (double)proj[r];
    float inv = 1.0f / (sqrtf((float)sq) + 1e-6f);
    for(int r = 0; r < proj_d; r++){
        long qv = lrintf(proj[r] * inv * 127.0f);
        if(qv < -127) qv = -127;
        if(qv > 127) qv = 127;
        zq[r] = (int8_t)qv;
    }
    *lin_out = lin;
}

static void eval_v4_finish(int nc, int nm, const int32_t top5[5], int32_t mmax, float lin, float* out3){
    int used = nc < 5 ? nc : 5;
    float clean_t5 = 0.0f;
    if(used > 0){
        double s5 = 0.0;
        for(int k = 5 - used; k < 5; k++) s5 += (double)top5[k];
        clean_t5 = (float)(s5 / ((double)used * 16129.0));
    }
    float mal_max = (nm > 0 && mmax != INT32_MIN) ? (float)((double)mmax / 16129.0) : -1.0f;
    out3[0] = clean_t5;
    out3[1] = mal_max;
    out3[2] = lin;
}

static void eval_v4_one(const uint8_t* sp_ptr, int nnz, int wdim, int is_plugin, float* out3){
    int proj_d = g_v4_proj;
    alignas(16) int8_t zq[256];
    float lin = 0.0f;
    eval_v4_prep(sp_ptr, nnz, wdim, is_plugin, zq, &lin);
    const int8_t* Zc = is_plugin ? g_v4_zpc : g_v4_zcc;
    const int8_t* Zm = is_plugin ? g_v4_zpm : g_v4_zcm;
    int nc = is_plugin ? g_v4_pcr : rows;
    int nm = is_plugin ? g_v4_pmr : mrows;
    int32_t top5[5] = {INT32_MIN, INT32_MIN, INT32_MIN, INT32_MIN, INT32_MIN};
    int32_t mmax = INT32_MIN;
#if defined(__aarch64__) && defined(__linux__)
    if(pg_has_sdot()){
        v4_scan_sdot(zq, Zc, nc, Zm, nm, proj_d, top5, &mmax);
    }else{
        for(int r = 0; r < nc; r++){
            int32_t d = dot_i8_v4(zq, Zc + (size_t)r * (size_t)proj_d, proj_d);
            if(d > top5[0]){
                top5[0] = d;
                for(int k = 0; k < 4 && top5[k] > top5[k + 1]; k++){
                    int32_t tmp = top5[k]; top5[k] = top5[k + 1]; top5[k + 1] = tmp;
                }
            }
        }
        for(int r = 0; r < nm; r++){
            int32_t d = dot_i8_v4(zq, Zm + (size_t)r * (size_t)proj_d, proj_d);
            if(d > mmax) mmax = d;
        }
    }
#else
    for(int r = 0; r < nc; r++){
        int32_t d = dot_i8_v4(zq, Zc + (size_t)r * (size_t)proj_d, proj_d);
        if(d > top5[0]){
            top5[0] = d;
            for(int k = 0; k < 4 && top5[k] > top5[k + 1]; k++){
                int32_t tmp = top5[k]; top5[k] = top5[k + 1]; top5[k + 1] = tmp;
            }
        }
    }
    for(int r = 0; r < nm; r++){
        int32_t d = dot_i8_v4(zq, Zm + (size_t)r * (size_t)proj_d, proj_d);
        if(d > mmax) mmax = d;
    }
#endif
    eval_v4_finish(nc, nm, top5, mmax, lin, out3);
}

#if defined(__aarch64__) && defined(__linux__)
template<int K>
static void eval_v4_step(const uint8_t* wire, const uint32_t* offs, const uint16_t* nnzs, int wdim, int is_plugin, int i, float* out){
    const int8_t* Zc = is_plugin ? g_v4_zpc : g_v4_zcc;
    const int8_t* Zm = is_plugin ? g_v4_zpm : g_v4_zcm;
    int nc = is_plugin ? g_v4_pcr : rows;
    int nm = is_plugin ? g_v4_pmr : mrows;
    alignas(16) int8_t zq[K * 256];
    float lins[K];
    int32_t top5[K][5];
    int32_t mmax[K];
    for(int c = 0; c < K; c++){
        eval_v4_prep(wire + offs[i + c], (int)nnzs[i + c], wdim, is_plugin, zq + (size_t)c * 256u, &lins[c]);
        for(int k = 0; k < 5; k++) top5[c][k] = INT32_MIN;
        mmax[c] = INT32_MIN;
    }
    v4_scan_sdot_k<K>(zq, Zc, nc, Zm, nm, top5, mmax);
    for(int c = 0; c < K; c++){
        eval_v4_finish(nc, nm, top5[c], mmax[c], lins[c], out + (size_t)(i + c) * 3u);
    }
}
#endif

static void eval_v4_range(const uint8_t* wire, const uint32_t* offs, const uint16_t* nnzs, int wdim, int is_plugin, int s, int e, float* out){
    if(s >= e) return;
#if defined(__aarch64__) && defined(__linux__)
    if(g_v4_proj == 256 && pg_has_sdot()){
        int i = s;
        while(i + 16 <= e){ eval_v4_step<16>(wire, offs, nnzs, wdim, is_plugin, i, out); i += 16; }
        while(i + 8 <= e){ eval_v4_step<8>(wire, offs, nnzs, wdim, is_plugin, i, out); i += 8; }
        while(i + 4 <= e){ eval_v4_step<4>(wire, offs, nnzs, wdim, is_plugin, i, out); i += 4; }
        while(i + 2 <= e){ eval_v4_step<2>(wire, offs, nnzs, wdim, is_plugin, i, out); i += 2; }
        for(; i < e; i++){ eval_v4_one(wire + offs[i], (int)nnzs[i], wdim, is_plugin, out + (size_t)i * 3u); }
        return;
    }
#endif
    for(int i = s; i < e; i++){
        eval_v4_one(wire + offs[i], (int)nnzs[i], wdim, is_plugin, out + (size_t)i * 3u);
    }
}

typedef struct {
    const uint8_t* wire;
    const uint32_t* offs;
    const uint16_t* nnzs;
    int wdim;
    int s0;
    int e0;
    int s1;
    int e1;
    float* out;
} V4SliceTask;

static void* v4_worker(void* arg){
    V4SliceTask* tk = (V4SliceTask*)arg;
    if(tk->s0 < tk->e0) eval_v4_range(tk->wire, tk->offs, tk->nnzs, tk->wdim, 0, tk->s0, tk->e0, tk->out);
    if(tk->s1 < tk->e1) eval_v4_range(tk->wire, tk->offs, tk->nnzs, tk->wdim, 1, tk->s1, tk->e1, tk->out);
    return NULL;
}

int pg_eval_v4_sparse(const uint8_t* wire, int wire_len, int n_chunks, float* out_scores, int out_cap){
    if(!wire || wire_len < 4 || !out_scores || out_cap <= 0 || !loaded || !g_v4_loaded) return 0;
    int cnt = (int)rd16(wire);
    int wdim = (int)rd16(wire + 2);
    if(cnt <= 0 || cnt > 1024 || wdim != dimv || out_cap < cnt * 3) return 0;
    uint32_t offs[1024];
    uint16_t nnzs[1024];
    uint32_t pos = 4;
    for(int i = 0; i < cnt; i++){
        if(pos + 2u > (uint32_t)wire_len) return 0;
        uint16_t nnz = (uint16_t)rd16(wire + pos);
        pos += 2u;
        uint64_t bytes_needed = (uint64_t)nnz * 6u;
        if((uint64_t)pos + bytes_needed > (uint64_t)wire_len) return 0;
        offs[i] = pos;
        nnzs[i] = nnz;
        pos += (uint32_t)bytes_needed;
    }
    int split = n_chunks < 0 ? 0 : (n_chunks > cnt ? cnt : n_chunks);
    long ncpu = pg_ncpu();
    int nth = cnt >= 8 && split > 0 ? 4 : 1;
    if(nth > (int)ncpu) nth = (int)ncpu;
    if(nth <= 1){
        if(split > 0) eval_v4_range(wire, offs, nnzs, wdim, 0, 0, split, out_scores);
        if(split < cnt) eval_v4_range(wire, offs, nnzs, wdim, 1, split, cnt, out_scores);
        return cnt;
    }
    pthread_t th[4];
    V4SliceTask tk[4];
    int step = (split + nth - 1) / nth;
    int launched = 0;
    for(int t = 0; t < nth; t++){
        int s0 = t * step;
        int e0 = s0 + step;
        if(e0 > split) e0 = split;
        if(s0 > split) s0 = split;
        tk[t].wire = wire; tk[t].offs = offs; tk[t].nnzs = nnzs;
        tk[t].wdim = wdim; tk[t].s0 = s0; tk[t].e0 = e0;
        tk[t].s1 = (t == nth - 1) ? split : cnt;
        tk[t].e1 = cnt;
        tk[t].out = out_scores;
        if(t == nth - 1 || pthread_create(&th[launched], NULL, v4_worker, &tk[t]) != 0){
            v4_worker(&tk[t]);
        }else{
            launched++;
        }
    }
    for(int t = 0; t < launched; t++) pthread_join(th[t], NULL);
    return cnt;
}

static int hx(char c){if(c>='0'&&c<='9')return c-'0';if(c>='a'&&c<='f')return c-'a'+10;if(c>='A'&&c<='F')return c-'A'+10;return-1;}
static int mark(const unsigned char* p,int n){const char* a[]={"import ","def ","class ","return ","exec(","requests","socket","http"};for(int k=0;k<8;k++){int z=(int)strlen(a[k]);for(int i=0;i+z<=n;i++)if(!memcmp(p+i,a[k],(size_t)z))return 1;}return 0;}
int pg_xor_deobf(const uint8_t* r,int n,const char* ks,char* o,int cap,int* st){if(st)*st=0;if(!r||n<=0||!o||cap<=0)return 0;if(ks&&*ks){const char* p=ks;while(*p){unsigned char k[1024];int z=0;while(*p&&*p!=';'&&p[1]&&z<1024){int a=hx(p[0]),b=hx(p[1]);if(a<0||b<0)break;k[z++]=(unsigned char)(a*16+b);p+=2;}while(*p&&*p!=';')p++;if(*p==';')p++;if(z){if(n+1>cap)return-1;if(z==1){unsigned char kv=k[0];for(int i=0;i<n;i++)o[i]=(char)(r[i]^kv);}else{int j=0;for(int i=0;i<n;i++){o[i]=(char)(r[i]^k[j]);if(++j==z)j=0;}}o[n]=0;if(mark((unsigned char*)o,n)){if(st)*st=1;return 2;}}}}return 0;}
 typedef struct { unsigned char* o; uint64_t cap; uint64_t pos; int over; } W;
static void wrec(W* w,int tag,const unsigned char* p,uint32_t n){
     uint64_t need=5u+(uint64_t)n;
     if(w->pos>w->cap||need>w->cap-w->pos){w->over=1;w->pos+=need;return;}
     unsigned char* o=w->o+(size_t)w->pos;
    o[0]=(unsigned char)tag;
    o[1]=(unsigned char)(n&0xffu);o[2]=(unsigned char)((n>>8)&0xffu);o[3]=(unsigned char)((n>>16)&0xffu);o[4]=(unsigned char)((n>>24)&0xffu);
    if(n)memcpy(o+5,p,(size_t)n);
    w->pos+=need;
}
 typedef struct { unsigned char* p; uint32_t cap; } DXS;
static int dxs_get(DXS* s,uint32_t n){
     if(n<=s->cap)return 1;
     if(n>UINT32_MAX-256u)return 0;
     uint32_t c=n+256u;
    unsigned char* p=(unsigned char*)realloc(s->p,(size_t)c);
    if(!p)return 0;
    s->p=p;s->cap=c;
    return 1;
}
static int uleb_at(const unsigned char* d,uint32_t n,uint32_t* io,uint32_t* out){
     uint32_t off=*io,v=0;int sh=0;
     while(off<n){unsigned char b=d[off++];v|=(uint32_t)(b&0x7fu)<<sh;if(!(b&0x80u)){*io=off;*out=v;return 1;}sh+=7;if(sh>28)break;}
    return 0;
}
static int sinfo(const unsigned char* d,uint32_t n,uint32_t soff,uint32_t sc,uint32_t idx,const unsigned char** p,uint32_t* len){
    if(idx>=sc)return 0;
    uint64_t q=(uint64_t)soff+(uint64_t)idx*4u;
    if(q+4u>(uint64_t)n)return 0;
    uint32_t so=rd32(d+q);
    if(so>=n)return 0;
    uint32_t off=so,u16=0;
    if(!uleb_at(d,n,&off,&u16))return 0;
     uint32_t e=off;
     while(e<n&&d[e])e++;
     if(e>=n)return 0;
    *p=d+off;*len=e-off;
    return 1;
}
static int tinfo(const unsigned char* d,uint32_t n,uint32_t toff,uint32_t tc,uint32_t soff,uint32_t sc,uint32_t idx,const unsigned char** p,uint32_t* len){
    if(idx>=tc)return 0;
    uint64_t q=(uint64_t)toff+(uint64_t)idx*4u;
    if(q+4u>(uint64_t)n)return 0;
    return sinfo(d,n,soff,sc,rd32(d+q),p,len);
}
static const uint8_t DALVIK_UNITS[256]={
    1,1,2,3,1,2,3,1,2,3,1,1,1,1,1,1,
    1,1,1,2,3,2,2,3,5,2,2,3,2,1,1,2,
    2,1,2,2,3,3,3,1,1,2,3,3,3,2,2,2,
    2,2,2,2,2,2,2,2,2,2,2,2,2,2,1,1,
    1,1,1,1,2,2,2,2,2,2,2,2,2,2,2,2,
    2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,
    2,2,2,2,2,2,2,2,2,2,2,2,2,2,3,3,
    3,3,3,1,3,3,3,3,3,1,1,1,1,1,1,1,
    1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,
    2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,
    2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,
    1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,
    1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,
    2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,
    2,2,2,1,1,1,1,1,1,1,1,1,1,1,1,1,
    1,1,1,1,1,1,1,1,1,1,4,4,3,3,2,2
};
static const unsigned char DXOBJ[]="java/lang/Object";
 typedef struct {
     const unsigned char* d;uint32_t n;
     uint32_t so,sc,to,tc,fo,fc,mo,mc,co;
     int sec;int is_std;uint32_t a,b;
     unsigned char* buf;uint64_t sz;
} DXJob;
static void dx_sec_run(const DXJob* j,W* w,DXS* sx){
    const unsigned char* d=j->d;uint32_t n=j->n;
    if(j->sec==1){
        for(uint32_t i=j->a;i<j->b;i++){
            const unsigned char* p;uint32_t l;
            if(!sinfo(d,n,j->so,j->sc,i,&p,&l)){wrec(w,1,(const unsigned char*)"",0);continue;}
            wrec(w,1,p,l);
        }
    }else if(j->sec==2){
        for(uint32_t i=j->a;i<j->b;i++){
            uint64_t q=(uint64_t)j->fo+(uint64_t)i*8u;
            if(q+8u>(uint64_t)n){wrec(w,2,(const unsigned char*)"",0);continue;}
            uint32_t ci=rd16(d+q),ti=rd16(d+q+2),ni=rd32(d+q+4);
            const unsigned char* cp;uint32_t cl;const unsigned char* tp;uint32_t tl;const unsigned char* np2;uint32_t nl;
            if(!tinfo(d,n,j->to,j->tc,j->so,j->sc,ci,&cp,&cl)||!tinfo(d,n,j->to,j->tc,j->so,j->sc,ti,&tp,&tl)||!sinfo(d,n,j->so,j->sc,ni,&np2,&nl)){
                wrec(w,2,(const unsigned char*)"",0);continue;
            }
             uint64_t ztot=(uint64_t)cl+2u+nl+1u+tl;
             if(ztot>UINT32_MAX){wrec(w,2,(const unsigned char*)"",0);continue;}
             uint32_t tot=(uint32_t)ztot;
            if(!dxs_get(sx,tot)){wrec(w,2,(const unsigned char*)"",0);continue;}
            memcpy(sx->p,cp,(size_t)cl);memcpy(sx->p+cl,"->",2);memcpy(sx->p+cl+2u,np2,(size_t)nl);
            sx->p[cl+2u+nl]=':';memcpy(sx->p+cl+3u+nl,tp,(size_t)tl);
            wrec(w,2,sx->p,tot);
        }
    }else if(j->sec==3){
        for(uint32_t i=j->a;i<j->b;i++){
            uint64_t q=(uint64_t)j->mo+(uint64_t)i*8u;
            if(q+8u>(uint64_t)n){wrec(w,3,(const unsigned char*)"",0);continue;}
            uint32_t ci=rd16(d+q),ni=rd32(d+q+4);
            const unsigned char* cp;uint32_t cl;const unsigned char* np2;uint32_t nl;
            if(!tinfo(d,n,j->to,j->tc,j->so,j->sc,ci,&cp,&cl)||!sinfo(d,n,j->so,j->sc,ni,&np2,&nl)){
                wrec(w,3,(const unsigned char*)"",0);continue;
            }
             uint64_t ztot=(uint64_t)cl+2u+nl;
             if(ztot>UINT32_MAX){wrec(w,3,(const unsigned char*)"",0);continue;}
             uint32_t tot=(uint32_t)ztot;
            if(!dxs_get(sx,tot)){wrec(w,3,(const unsigned char*)"",0);continue;}
            memcpy(sx->p,cp,(size_t)cl);memcpy(sx->p+cl,"->",2);memcpy(sx->p+cl+2u,np2,(size_t)nl);
            wrec(w,3,sx->p,tot);
        }
    }else if(j->sec==4){
        for(uint32_t i=j->a;i<j->b;i++){
            uint64_t q=(uint64_t)j->co+(uint64_t)i*32u;
            if(q+32u>(uint64_t)n)break;
            uint32_t ci=rd32(d+q),si=rd32(d+q+8u);
            const unsigned char* dp2;uint32_t dl;
            if(!tinfo(d,n,j->to,j->tc,j->so,j->sc,ci,&dp2,&dl))continue;
            const unsigned char* sp;uint32_t sl;
            if(si==0xffffffffu||!tinfo(d,n,j->to,j->tc,j->so,j->sc,si,&sp,&sl)){sp=DXOBJ;sl=(uint32_t)(sizeof(DXOBJ)-1u);}
             uint64_t ztot=(uint64_t)dl+1u+sl;
             if(ztot>UINT32_MAX)continue;
             uint32_t tot=(uint32_t)ztot;
            if(!dxs_get(sx,tot))continue;
            memcpy(sx->p,dp2,(size_t)dl);sx->p[dl]=0;memcpy(sx->p+dl+1u,sp,(size_t)sl);
            wrec(w,4,sx->p,tot);
        }
    }else if(j->sec==6){
        for(uint32_t i=j->a;i<j->b;i++){
            const unsigned char* tp;uint32_t tl;
            if(!tinfo(d,n,j->to,j->tc,j->so,j->sc,i,&tp,&tl)){wrec(w,6,(const unsigned char*)"",0);continue;}
            wrec(w,6,tp,tl);
        }
    }else if(j->sec==5&&j->is_std){
        unsigned char* m_buf=(unsigned char*)malloc(32768u);
        uint32_t m_cap=m_buf?32768u:0u;
        uint32_t m_pos=0;
        auto push5=[&](uint8_t sub,uint32_t idx){
            if(m_pos+5u>m_cap){
                if(m_cap>=1048576u)return;
                uint32_t nc=m_cap?m_cap*2u:32768u;
                unsigned char* nb=(unsigned char*)realloc(m_buf,(size_t)nc);
                if(!nb)return;
                m_buf=nb;m_cap=nc;
            }
            m_buf[m_pos]=sub;
            m_buf[m_pos+1]=(unsigned char)(idx&0xffu);
            m_buf[m_pos+2]=(unsigned char)((idx>>8)&0xffu);
            m_buf[m_pos+3]=(unsigned char)((idx>>16)&0xffu);
            m_buf[m_pos+4]=(unsigned char)((idx>>24)&0xffu);
            m_pos+=5u;
        };
        for(uint32_t i=j->a;i<j->b;i++){
            push5(6u,i);
            uint64_t q=(uint64_t)j->co+(uint64_t)i*32u;
            if(q+32u>(uint64_t)n)break;
            uint32_t cdo=rd32(d+q+24u);
            if(!cdo||cdo>=n){if(m_pos>=16384u){wrec(w,5,m_buf,m_pos);m_pos=0;}continue;}
            uint32_t off=cdo,sf=0,if2=0,dm=0,vm=0;
            if(!uleb_at(d,n,&off,&sf)||!uleb_at(d,n,&off,&if2)||!uleb_at(d,n,&off,&dm)||!uleb_at(d,n,&off,&vm))continue;
            uint64_t f_tot=(uint64_t)sf+if2;
            if(f_tot>100000u)continue;
            for(uint64_t k=0;k<f_tot;k++){
                uint32_t tmp=0;
                if(!uleb_at(d,n,&off,&tmp)||!uleb_at(d,n,&off,&tmp)){off=n;break;}
            }
            if(off>=n)continue;
            for(int round=0;round<2;round++){
                uint32_t mc2=round==0?dm:vm;
                if(mc2>100000u)break;
                uint32_t midx=0;
                for(uint32_t mi=0;mi<mc2;mi++){
                    uint32_t diff=0,flags=0,code_off=0;
                    if(!uleb_at(d,n,&off,&diff)||!uleb_at(d,n,&off,&flags)||!uleb_at(d,n,&off,&code_off))break;
                    midx+=diff;
                    push5(0u,midx);
                    if(code_off>0u&&(uint64_t)code_off+16u<=(uint64_t)n){
                        uint32_t insns_u=rd32(d+code_off+12u);
                        uint64_t insn_start=(uint64_t)code_off+16u;
                        uint64_t insn_bytes=(uint64_t)insns_u*2u;
                        if(insns_u<=500000u&&insn_start+insn_bytes<=(uint64_t)n){
                            const unsigned char* ins=d+insn_start;
                            uint32_t reg_str[256];uint8_t reg_ok[256];
                            memset(reg_ok,0,sizeof(reg_ok));
                            uint64_t pc=0;
                            while(pc+2u<=insn_bytes){
                                uint16_t u16=rd16(ins+pc);
                                if((u16&0xffu)==0u&&u16!=0u){
                                    uint64_t step=2u;
                                    if(u16==0x0100u&&pc+4u<=insn_bytes){
                                        uint32_t cnt=rd16(ins+pc+2u);
                                        step=(4ull+(uint64_t)cnt*2ull)*2ull;
                                    }else if(u16==0x0200u&&pc+4u<=insn_bytes){
                                        uint32_t cnt=rd16(ins+pc+2u);
                                        step=(2ull+(uint64_t)cnt*4ull)*2ull;
                                    }else if(u16==0x0300u&&pc+8u<=insn_bytes){
                                        uint32_t ew=rd16(ins+pc+2u),cnt=rd32(ins+pc+4u);
                                        step=(4ull+(((uint64_t)cnt*ew+1ull)>>1))*2ull;
                                    }
                                    if(step<2u)step=2u;
                                    pc+=step;
                                    continue;
                                }
                                uint8_t op=(uint8_t)(u16&0xffu);
                                uint64_t step=(uint64_t)DALVIK_UNITS[op]*2ull;
                                if(pc+step>insn_bytes)break;
                                if(op==0x07u){
                                    uint8_t va=(uint8_t)((u16>>8)&0xfu),vb=(uint8_t)((u16>>12)&0xfu);
                                    reg_ok[va]=reg_ok[vb];reg_str[va]=reg_str[vb];
                                }else if(op==0x08u&&pc+4u<=insn_bytes){
                                    uint8_t va=(uint8_t)((u16>>8)&0xffu);uint16_t vb=rd16(ins+pc+2u);
                                    if(vb<256u){reg_ok[va]=reg_ok[vb];reg_str[va]=reg_str[vb];}
                                }else if(op==0x1au&&pc+4u<=insn_bytes){
                                    uint8_t va=(uint8_t)((u16>>8)&0xffu);
                                    uint32_t si=rd16(ins+pc+2u);
                                    if(si<j->sc){push5(1u,si);reg_ok[va]=1u;reg_str[va]=si;}
                                }else if(op==0x1bu&&pc+6u<=insn_bytes){
                                    uint8_t va=(uint8_t)((u16>>8)&0xffu);
                                    uint32_t si=rd32(ins+pc+2u);
                                    if(si<j->sc){push5(1u,si);reg_ok[va]=1u;reg_str[va]=si;}
                                }else if((op==0x1cu||op==0x22u)&&pc+4u<=insn_bytes){
                                    uint32_t ti=rd16(ins+pc+2u);
                                    if(ti<j->tc)push5(4u,ti);
                                }else if(op>=0x52u&&op<=0x6du&&pc+4u<=insn_bytes){
                                    uint32_t fi=rd16(ins+pc+2u);
                                    if(fi<j->fc)push5(2u,fi);
                                }else if(((op>=0x6eu&&op<=0x72u)||(op>=0x74u&&op<=0x78u)||op==0xfau||op==0xfbu)&&pc+4u<=insn_bytes){
                                    uint32_t m_call=rd16(ins+pc+2u);
                                    if(m_call<j->mc)push5(3u,m_call);
                                }
                                pc+=step;
                            }
                        }
                    }
                    push5(5u,0u);
                    if(m_pos>=16384u){wrec(w,5,m_buf,m_pos);m_pos=0;}
                }
            }
        }
        if(m_pos)wrec(w,5,m_buf,m_pos);
        if(m_buf)free(m_buf);
    }
}
static void dx_job_run(DXJob* j,DXS* sx){
    W w;w.o=0;w.cap=0;w.pos=0;w.over=0;
    dx_sec_run(j,&w,sx);
    j->buf=0;j->sz=0;
    if(!w.pos||w.pos>(uint64_t)UINT32_MAX)return;
    unsigned char* b=(unsigned char*)malloc((size_t)w.pos);
    if(!b)return;
    W w2;w2.o=b;w2.cap=w.pos;w2.pos=0;w2.over=0;
    dx_sec_run(j,&w2,sx);
    if(w2.over||w2.pos!=w.pos){free(b);return;}
    j->buf=b;j->sz=w2.pos;
}
 typedef struct { DXJob* jobs;int njobs;int next;pthread_mutex_t lock; } DXPool;
static void* dx_worker(void* arg){
    DXPool* p=(DXPool*)arg;
    DXS sx;sx.p=0;sx.cap=0;
    while(1){
        pthread_mutex_lock(&p->lock);
        int i=p->next;if(i<p->njobs)p->next++;else i=-1;
        pthread_mutex_unlock(&p->lock);
        if(i<0)break;
        dx_job_run(&p->jobs[i],&sx);
    }
    if(sx.p)free(sx.p);
    return NULL;
}
int pg_scan_dex(const uint8_t* dp,int np,char* o,int cap){
    if(!dp||np<112||!o||cap<1)return 0;
    const unsigned char* d=(const unsigned char*)dp;
    uint32_t n=(uint32_t)np;
    int is_std=(memcmp(d,"dex\n",4)==0);
    int is_cdex=(memcmp(d,"cdex",4)==0);
    if(!is_std&&!is_cdex)return 0;
    uint32_t sc=rd32(d+56),so=rd32(d+60);
    uint32_t tc=rd32(d+64),to=rd32(d+68);
    uint32_t fc=rd32(d+80),fo=rd32(d+84);
    uint32_t mc=rd32(d+88),mo=rd32(d+92);
    uint32_t cc=rd32(d+96),co=rd32(d+100);
    uint32_t lim=sc<50000u?sc:50000u;
    uint32_t tlim=tc<15000u?tc:15000u;
    uint32_t flim=fc<30000u?fc:30000u;
    uint32_t mlim=mc<30000u?mc:30000u;
    uint32_t clim=cc<5000u?cc:5000u;
    W w;w.o=(unsigned char*)o;w.cap=(uint32_t)cap;w.pos=0;w.over=0;
    uint64_t total=(uint64_t)lim+tlim+flim+mlim+clim;
    if(total<2048u){
        DXS sx;sx.p=0;sx.cap=0;
        DXJob j;j.d=d;j.n=n;j.so=so;j.sc=sc;j.to=to;j.tc=tc;j.fo=fo;j.fc=fc;j.mo=mo;j.mc=mc;j.co=co;j.is_std=is_std;j.buf=0;j.sz=0;
        j.sec=1;j.a=0;j.b=lim;dx_sec_run(&j,&w,&sx);
        j.sec=6;j.a=0;j.b=tlim;dx_sec_run(&j,&w,&sx);
        j.sec=2;j.a=0;j.b=flim;dx_sec_run(&j,&w,&sx);
        j.sec=3;j.a=0;j.b=mlim;dx_sec_run(&j,&w,&sx);
        j.sec=4;j.a=0;j.b=clim;dx_sec_run(&j,&w,&sx);
        if(is_std){j.sec=5;j.a=0;j.b=clim;dx_sec_run(&j,&w,&sx);}
        if(sx.p)free(sx.p);
    }else{
        long ncpu=pg_ncpu();
        if(ncpu<1)ncpu=2;
        if(ncpu>8)ncpu=8;
        int T=(int)ncpu;
        DXJob jobs[64];int nj=0;
        int secs[6]={1,6,2,3,4,5};
        uint32_t cnts[6]={lim,tlim,flim,mlim,clim,is_std?clim:0u};
        for(int s=0;s<6;s++){
            uint32_t cnt=cnts[s];
            if(!cnt)continue;
            int ns=(int)((cnt+1023u)/1024u);
            if(secs[s]==5)ns=(int)((cnt+255u)/256u);
            if(ns>T)ns=T;
            if(ns<1)ns=1;
            uint32_t step=(cnt+(uint32_t)ns-1u)/(uint32_t)ns;
            for(uint32_t a=0;a<cnt&&nj<64;a+=step){
                DXJob* j=&jobs[nj++];
                j->d=d;j->n=n;j->so=so;j->sc=sc;j->to=to;j->tc=tc;j->fo=fo;j->fc=fc;j->mo=mo;j->mc=mc;j->co=co;j->is_std=is_std;
                j->sec=secs[s];j->a=a;uint32_t b=a+step;j->b=b>cnt?cnt:b;
                j->buf=0;j->sz=0;
            }
        }
        int nth=nj<T?nj:T;
        DXPool pool;pool.jobs=jobs;pool.njobs=nj;pool.next=0;
        pthread_mutex_init(&pool.lock,NULL);
        pthread_t th[8];int spawned=0;
        for(int i=0;i<nth;i++)if(pthread_create(&th[spawned],NULL,dx_worker,&pool)==0)spawned++;
        for(int i=0;i<spawned;i++)pthread_join(th[i],NULL);
        pthread_mutex_destroy(&pool.lock);
        if(!spawned){
            DXS sx;sx.p=0;sx.cap=0;
            for(int i=0;i<nj;i++)dx_job_run(&jobs[i],&sx);
            if(sx.p)free(sx.p);
        }
        for(int i=0;i<nj;i++){
            if(jobs[i].buf&&jobs[i].sz){
                if(w.pos>w.cap||jobs[i].sz>w.cap-w.pos){w.over=1;w.pos+=jobs[i].sz;}
                else{memcpy(w.o+(size_t)w.pos,jobs[i].buf,(size_t)jobs[i].sz);w.pos+=jobs[i].sz;}
            }
            if(jobs[i].buf)free(jobs[i].buf);
        }
    }
     if(w.over){
         if(w.pos>(uint64_t)INT_MAX)return-INT_MAX;
         return-(int)w.pos;
     }
     if(w.pos>(uint64_t)INT_MAX)return-INT_MAX;
     return(int)w.pos;
}
static int64_t sxn(uint32_t v,int bits){
    uint64_t m=1ull<<(bits-1);
    return (int64_t)((v^m)-m);
}
static uint32_t ror32(uint32_t v,int r){
    return r?(v>>r)|(v<<(32-r)):v;
}
int pg_scan_so(const uint8_t* sp,int np,char* o,int cap){
    if(!sp||np<52||!o||cap<1)return 0;
    const unsigned char* b=(const unsigned char*)sp;
    uint32_t n=(uint32_t)np;
    if(memcmp(b,"\x7f""ELF",4)||b[5]!=1)return 0;
    uint8_t ei_cls=b[4];
    if(ei_cls!=1&&ei_cls!=2)return 0;
    uint16_t mach=rd16(b+18);
    if(mach!=183u&&mach!=62u&&mach!=40u&&mach!=3u)return 0;
    if(ei_cls==2&&n<64u)return 0;
    uint64_t phoff=0,shoff=0;uint32_t phnum=0,phent=0;
    if(ei_cls==2){
        phoff=rd64(b+32);shoff=rd64(b+40);phent=rd16(b+54);phnum=rd16(b+56);
        if(phent<56u)phent=56u;
    }else{
        phoff=rd32(b+28);shoff=rd32(b+32);phent=rd16(b+42);phnum=rd16(b+44);
        if(phent<32u)phent=32u;
    }
    if(phnum>64u||phoff+(uint64_t)phnum*phent>n)return 0;
    uint32_t lp_off[64];uint64_t lp_va[64],lp_sz[64];uint32_t lp_fl[64];
    int nl=0;uint64_t dyn_off=0,dyn_sz=0,max_end=0;
    for(uint32_t i=0;i<phnum;i++){
        uint64_t q=phoff+(uint64_t)i*phent;
        uint32_t pt=rd32(b+q),pf=0;
        uint64_t po=0,pv=0,pfz=0;
        if(ei_cls==2){
            pf=rd32(b+q+4);po=rd64(b+q+8);pv=rd64(b+q+16);pfz=rd64(b+q+32);
        }else{
            po=rd32(b+q+4);pv=rd32(b+q+8);pfz=rd32(b+q+16);pf=rd32(b+q+24);
        }
        if(pt==1){
            if(nl<64){lp_off[nl]=(uint32_t)(po>n?n:po);lp_va[nl]=pv;lp_sz[nl]=pfz;lp_fl[nl]=pf;nl++;}
            if(po<=n&&po+pfz<=n&&po+pfz>max_end)max_end=po+pfz;
        }else if(pt==2){dyn_off=po;dyn_sz=pfz;}
    }
    W w;w.o=(unsigned char*)o;w.cap=(uint32_t)cap;w.pos=0;w.over=0;
    unsigned char mt[2]={(unsigned char)(mach&0xffu),(unsigned char)((mach>>8)&0xffu)};
    wrec(&w,16,mt,2);
    int rwx=0;
    for(int i=0;i<nl;i++)if((lp_fl[i]&3u)==3u){rwx=1;break;}
    if(rwx)wrec(&w,14,0,0);
    if(max_end&&n>(uint32_t)max_end&&n-(uint32_t)max_end>4096u){
        uint64_t ov=n-max_end;
        unsigned char tmp[8];
        for(int k=0;k<8;k++)tmp[k]=(unsigned char)((ov>>(8*k))&0xffu);
        wrec(&w,15,tmp,8);
    }
    uint64_t strtab=0,strsz=0,symtab=0,gnuhash=0,sysvhash=0,jmprel=0,pltrelsz=0,pltrel_type=(ei_cls==2?7ull:17ull);
    uint32_t syment=(ei_cls==2?24u:16u);
    if(dyn_off&&dyn_off+(ei_cls==2?16u:8u)<=n){
        uint64_t limit=dyn_sz?dyn_off+dyn_sz:n;
        if(limit>n)limit=n;
        uint64_t q=dyn_off;
        uint32_t dstep=(ei_cls==2?16u:8u);
        while(q+dstep<=limit){
            int64_t tag=ei_cls==2?(int64_t)rd64(b+q):(int64_t)(int32_t)rd32(b+q);
            uint64_t val=ei_cls==2?rd64(b+q+8):rd32(b+q+4);
            q+=dstep;
            if(tag==0)break;
            if(tag==4)sysvhash=val;else if(tag==5)strtab=val;else if(tag==6)symtab=val;
            else if(tag==10)strsz=val;else if(tag==11&&val)syment=(uint32_t)val;
            else if(tag==20)pltrel_type=val;else if(tag==23)jmprel=val;else if(tag==2)pltrelsz=val;
            else if(tag==0x6ffffef6ll)gnuhash=val;
        }
    }
    if(syment<(ei_cls==2?24u:16u))syment=(ei_cls==2?24u:16u);
    uint32_t str_o=0;int has_str=0;
    if(strtab){for(int i=0;i<nl;i++){if(lp_va[i]<=strtab&&strtab<lp_va[i]+lp_sz[i]){uint64_t oo=lp_off[i]+(strtab-lp_va[i]);if(oo<n){str_o=(uint32_t)oo;has_str=1;}break;}}}
    if(has_str&&(!strsz||(uint64_t)str_o+strsz>n))strsz=n-str_o;
    uint32_t sym_o=0;int has_sym=0;
    if(symtab){for(int i=0;i<nl;i++){if(lp_va[i]<=symtab&&symtab<lp_va[i]+lp_sz[i]){uint64_t oo=lp_off[i]+(symtab-lp_va[i]);if(oo<n){sym_o=(uint32_t)oo;has_sym=1;}break;}}}
    uint32_t symc=0;
    if(gnuhash){
        uint64_t gh=0;int gok=0;
        for(int i=0;i<nl;i++){if(lp_va[i]<=gnuhash&&gnuhash<lp_va[i]+lp_sz[i]){gh=lp_off[i]+(gnuhash-lp_va[i]);gok=1;break;}}
        if(gok&&gh+16<=n){
            uint32_t nb=rd32(b+gh),symoff=rd32(b+gh+4),bsz=rd32(b+gh+8);
            uint64_t bloom_bytes=(ei_cls==2?8ull:4ull)*bsz;
            uint64_t base=gh+16+bloom_bytes;
            if(nb&&nb<200000u&&base+4ull*nb<=n){
                uint32_t mx=0;
                for(uint32_t i=0;i<nb;i++){uint32_t v=rd32(b+base+4ull*i);if(v>mx)mx=v;}
                if(mx<symoff){symc=symoff;}
                else{
                    uint64_t ch=base+4ull*nb;
                    uint32_t j=mx-symoff;uint32_t cnt=mx;
                    while(ch+4ull*j+4<=n&&cnt<200000u){
                        if(rd32(b+ch+4ull*j)&1u){symc=cnt+1;break;}
                        j++;cnt++;
                    }
                }
            }
        }
    }
    if(symc==0&&sysvhash){
        uint64_t ho=0;int hok=0;
        for(int i=0;i<nl;i++){if(lp_va[i]<=sysvhash&&sysvhash<lp_va[i]+lp_sz[i]){ho=lp_off[i]+(sysvhash-lp_va[i]);hok=1;break;}}
        if(hok&&ho+8<=n)symc=rd32(b+ho+4);
    }
    if(symc==0&&has_sym&&has_str&&str_o>sym_o)symc=(str_o-sym_o)/syment;
    if(symc>60000u)symc=60000u;
    uint32_t impn=0;
    if(has_sym&&has_str&&symc){
        for(uint32_t i=0;i<symc&&impn<4000u;i++){
            uint64_t q=(uint64_t)sym_o+(uint64_t)i*syment;
            if(q+syment>n)break;
            uint32_t nm=rd32(b+q);
            uint16_t shndx=ei_cls==2?rd16(b+q+6):rd16(b+q+14);
            if(nm>=strsz||shndx!=0)continue;
            uint32_t so2=str_o+nm;
            if(so2>=n)continue;
            uint32_t l=0;
            while(l<120&&so2+l<n&&b[so2+l])l++;
            if(!l)continue;
            wrec(&w,10,b+so2,l);
            impn++;
        }
    }
    const uint32_t PLT_MAX=4096u;
    uint64_t* plt_got=(uint64_t*)calloc(PLT_MAX,sizeof(uint64_t));
    uint32_t* plt_nm=(uint32_t*)calloc(PLT_MAX,sizeof(uint32_t));
    uint32_t* plt_calls=(uint32_t*)calloc(PLT_MAX,sizeof(uint32_t));
    uint32_t plt_cnt=0;
    int32_t syscall_idx=-1;
    if(!plt_got||!plt_nm||!plt_calls){
        free(plt_got);free(plt_nm);free(plt_calls);
        return 0;
    }
    if(jmprel&&pltrelsz&&has_sym&&has_str){
        uint64_t jr=0;int jok=0;
        for(int i=0;i<nl;i++){if(lp_va[i]<=jmprel&&jmprel<lp_va[i]+lp_sz[i]){jr=lp_off[i]+(jmprel-lp_va[i]);jok=1;break;}}
        if(jok){
            uint32_t rsz=ei_cls==2?(pltrel_type==17u?16u:24u):(pltrel_type==7u?12u:8u);
            uint64_t cnt=pltrelsz/rsz;
            if(cnt>PLT_MAX)cnt=PLT_MAX;
            for(uint64_t i=0;i<cnt;i++){
                uint64_t q=jr+i*rsz;
                if(q+rsz>n)break;
                uint64_t roff=ei_cls==2?rd64(b+q):rd32(b+q);
                uint32_t si=ei_cls==2?(uint32_t)(rd64(b+q+8)>>32):(rd32(b+q+4)>>8);
                if(si>=symc)continue;
                uint64_t sq=(uint64_t)sym_o+(uint64_t)si*syment;
                if(sq+syment>n)continue;
                uint32_t nm=rd32(b+sq);
                if(nm>=strsz)continue;
                plt_got[plt_cnt]=roff;
                plt_nm[plt_cnt]=nm;
                plt_calls[plt_cnt]=0;
                uint32_t so2=str_o+nm;
                if(syscall_idx<0&&so2+7u<n&&memcmp(b+so2,"syscall",7)==0&&(b[so2+7u]==0||b[so2+7u]=='@'))syscall_idx=(int32_t)plt_cnt;
                plt_cnt++;
            }
        }
    }
    if(mach==183u){
        const uint32_t STUB_MAX=8192u;
        uint64_t* stub_va=(uint64_t*)malloc(STUB_MAX*sizeof(uint64_t));
        uint32_t* stub_idx=(uint32_t*)malloc(STUB_MAX*sizeof(uint32_t));
        uint32_t nstub=0;
        auto add_stub=[&](uint64_t va,uint32_t j){
            if(nstub<STUB_MAX){stub_va[nstub]=va;stub_idx[nstub]=j;nstub++;}
        };
        if(stub_va&&stub_idx){
            for(int li=0;li<nl;li++){
                if(!(lp_fl[li]&1u))continue;
                uint32_t eo=lp_off[li];uint64_t eva=lp_va[li];uint64_t esz=lp_sz[li];
                if((uint64_t)eo+esz>n)esz=n-eo;
                for(uint64_t p=0;p+12<=esz&&nstub+2<=STUB_MAX;p+=4){
                    uint32_t w0=rd32(b+eo+p);
                    if((w0&0x9F00001Fu)!=0x90000010u)continue;
                    uint64_t got=0;int matched=0;
                    uint32_t w1=rd32(b+eo+p+4),w2=rd32(b+eo+p+8);
                    if(p+16<=esz&&(w1&0xFFC003FFu)==0xF9400211u&&(w2&0xFF0003FFu)==0x91000210u&&rd32(b+eo+p+12)==0xD61F0220u){
                        got=(((uint64_t)(w1>>10)&0xFFFu)<<3);matched=1;
                    }else if((w1&0xFFC003FFu)==0xF9400210u&&w2==0xD61F0200u){
                        got=(((uint64_t)(w1>>10)&0xFFFu)<<3);matched=1;
                    }
                    if(!matched)continue;
                    uint64_t pc=eva+p;
                    int64_t imm=(sxn((uint32_t)((((w0>>5)&0x7FFFFu)<<2)|((w0>>29)&3u)),21))<<12;
                    uint64_t gva=(pc&~0xFFFull)+imm+got;
                    for(uint32_t j=0;j<plt_cnt;j++){
                        if(plt_got[j]==gva){
                            if(p>=4u&&(rd32(b+eo+p-4u)&0xFFFFF01Fu)==0xD503201Fu)add_stub(pc-4u,j);
                            add_stub(pc,j);
                            break;
                        }
                    }
                }
            }
            for(uint32_t i=1;i<nstub;i++){
                uint64_t v=stub_va[i];uint32_t x=stub_idx[i];uint32_t j=i;
                while(j>0&&stub_va[j-1]>v){stub_va[j]=stub_va[j-1];stub_idx[j]=stub_idx[j-1];j--;}
                stub_va[j]=v;stub_idx[j]=x;
            }
        }
        uint32_t svcn=0,xrefn=0,jni_reg=0;
        for(int li=0;li<nl;li++){
            if(!(lp_fl[li]&1u))continue;
            uint32_t eo=lp_off[li];uint64_t eva=lp_va[li];uint64_t esz=lp_sz[li];
            if((uint64_t)eo+esz>n)esz=n-eo;
            for(uint64_t p=0;p+4<=esz;p+=4){
                uint32_t wv=rd32(b+eo+p);
                if((wv&0xFFFFFC00u)==0xF9435C00u){
                    uint32_t rt=wv&0x1Fu;
                    for(uint32_t fw=1;fw<=8u&&p+4*fw+4<=esz;fw++){
                        uint32_t w2=rd32(b+eo+p+4*fw);
                        if((w2&0xFFFFFC1Fu)==0xD63F0000u&&((w2>>5)&0x1Fu)==rt){jni_reg++;break;}
                    }
                }
                if((wv&0xFFE0001Fu)==0xD4000001u&&svcn<2000){
                    uint64_t kval=0,kmask=0,mval=0;int got_mov=0;
                    for(int bk=1;bk<=10&&(int64_t)p-4*bk>=0;bk++){
                        uint32_t wi2=rd32(b+eo+p-4*bk);
                        if((wi2&0x7F800000u)==0x52800000u&&(wi2&0x1Fu)==8u){
                            mval=(uint64_t)((wi2>>5)&0xFFFFu)<<(((wi2>>21)&3u)*16u);
                            got_mov=1;break;
                        }
                        if((wi2&0x7F800000u)==0x72800000u&&(wi2&0x1Fu)==8u){
                            uint32_t sh=((wi2>>21)&3u)*16u;
                            uint64_t msk=0xFFFFull<<sh;
                            if(!(kmask&msk)){kval|=(uint64_t)((wi2>>5)&0xFFFFu)<<sh;kmask|=msk;}
                        }
                    }
                    if(got_mov){
                        int64_t x8=(int64_t)((mval&~kmask)|kval);
                        unsigned char tmp[12];
                        tmp[0]=(unsigned char)(x8&0xff);tmp[1]=(unsigned char)((x8>>8)&0xff);tmp[2]=(unsigned char)((x8>>16)&0xff);tmp[3]=(unsigned char)((x8>>24)&0xff);
                        uint64_t pc2=eva+p;
                        for(int k=0;k<8;k++)tmp[4+k]=(unsigned char)((pc2>>(8*k))&0xffu);
                        wrec(&w,11,tmp,12);
                        svcn++;
                    }
                }
                if(((wv&0xFC000000u)==0x94000000u||(wv&0xFC000000u)==0x14000000u)&&stub_va&&nstub){
                    uint64_t pc2=eva+p;
                    int64_t toff=sxn(wv&0x3FFFFFFu,26)<<2;
                    uint64_t tgt=pc2+toff;
                    uint32_t lo=0,hi=nstub;
                    while(lo<hi){uint32_t mid=(lo+hi)>>1;if(stub_va[mid]<tgt)lo=mid+1;else hi=mid;}
                    if(lo<nstub&&stub_va[lo]==tgt){
                        uint32_t pidx=stub_idx[lo];
                        plt_calls[pidx]++;
                        if((int32_t)pidx==syscall_idx&&svcn<2000){
                            uint64_t kval=0,kmask=0,mval=0;int got_mov=0;
                            for(int bk=1;bk<=10&&(int64_t)p-4*bk>=0;bk++){
                                uint32_t wi2=rd32(b+eo+p-4*bk);
                                if((wi2&0x7F800000u)==0x52800000u&&(wi2&0x1Fu)==0u){
                                    mval=(uint64_t)((wi2>>5)&0xFFFFu)<<(((wi2>>21)&3u)*16u);
                                    got_mov=1;break;
                                }
                                if((wi2&0x7F800000u)==0x72800000u&&(wi2&0x1Fu)==0u){
                                    uint32_t sh=((wi2>>21)&3u)*16u;
                                    uint64_t msk=0xFFFFull<<sh;
                                    if(!(kmask&msk)){kval|=(uint64_t)((wi2>>5)&0xFFFFu)<<sh;kmask|=msk;}
                                }
                            }
                            if(got_mov){
                                int64_t x0=(int64_t)((mval&~kmask)|kval);
                                unsigned char tmp[12];
                                tmp[0]=(unsigned char)(x0&0xff);tmp[1]=(unsigned char)((x0>>8)&0xff);tmp[2]=(unsigned char)((x0>>16)&0xff);tmp[3]=(unsigned char)((x0>>24)&0xff);
                                for(int k=0;k<8;k++)tmp[4+k]=(unsigned char)((pc2>>(8*k))&0xffu);
                                wrec(&w,11,tmp,12);
                                svcn++;
                            }
                        }
                    }
                }
                if((wv&0x9F000000u)==0x90000000u&&xrefn<2000){
                    uint32_t rd=wv&0x1Fu;
                    uint64_t pc2=eva+p;
                    int64_t imm=(sxn((uint32_t)((((wv>>5)&0x7FFFFu)<<2)|((wv>>29)&3u)),21))<<12;
                    uint64_t page=(pc2&~0xFFFull)+imm;
                    for(uint32_t fw=1;fw<=12u&&p+4*fw+4<=esz;fw++){
                        uint32_t wa=rd32(b+eo+p+4*fw);
                        if((wa&0xFFC003E0u)==(0x91000000u|(rd<<5))){
                            uint64_t addr=page+((wa>>10)&0xFFFu);
                            int ro=0;uint32_t ao=0;
                            for(int lj=0;lj<nl;lj++){
                                if(!(lp_fl[lj]&4u))continue;
                                if(lp_va[lj]<=addr&&addr<lp_va[lj]+lp_sz[lj]){
                                    uint64_t oo=lp_off[lj]+(addr-lp_va[lj]);
                                    if(oo<n){ao=(uint32_t)oo;ro=1;}
                                    break;
                                }
                            }
                            if(ro){
                                uint32_t l=0;
                                while(l<120&&ao+l<n&&b[ao+l]>=32&&b[ao+l]<127)l++;
                                if(l>=4){
                                    unsigned char hdr[8];
                                    for(int k=0;k<8;k++)hdr[k]=(unsigned char)((addr>>(8*k))&0xffu);
                                    uint64_t need=5u+8u+l;
                                    if(w.pos>w.cap||need>w.cap-w.pos){w.over=1;w.pos+=need;}
                                    else{
                                        unsigned char* oo2=w.o+(size_t)w.pos;
                                        oo2[0]=13;
                                        uint32_t tl2=8u+l;
                                        oo2[1]=(unsigned char)(tl2&0xffu);oo2[2]=(unsigned char)((tl2>>8)&0xffu);oo2[3]=(unsigned char)((tl2>>16)&0xffu);oo2[4]=(unsigned char)((tl2>>24)&0xffu);
                                        memcpy(oo2+5,hdr,8);
                                        memcpy(oo2+13,b+ao,l);
                                        w.pos+=need;
                                    }
                                    xrefn++;
                                }
                            }
                            break;
                        }
                        if((wa&0x9F00001Fu)==(0x90000000u|rd)||(wa&0x7F80001Fu)==(0x52800000u|rd))break;
                    }
                }
            }
        }
        free(stub_va);free(stub_idx);
        if(jni_reg){
            const char* rn="RegisterNatives";uint32_t l=15u;
            uint64_t need=5u+4u+l;
            if(w.pos>w.cap||need>w.cap-w.pos){w.over=1;w.pos+=need;}
            else{
                unsigned char* oo2=w.o+(size_t)w.pos;
                oo2[0]=12;uint32_t tl2=4u+l;
                oo2[1]=(unsigned char)(tl2&0xffu);oo2[2]=(unsigned char)((tl2>>8)&0xffu);oo2[3]=(unsigned char)((tl2>>16)&0xffu);oo2[4]=(unsigned char)((tl2>>24)&0xffu);
                oo2[5]=(unsigned char)(jni_reg&0xffu);oo2[6]=(unsigned char)((jni_reg>>8)&0xffu);oo2[7]=(unsigned char)((jni_reg>>16)&0xffu);oo2[8]=(unsigned char)((jni_reg>>24)&0xffu);
                memcpy(oo2+9,rn,l);w.pos+=need;
            }
        }
    }else if(mach==40u){
        uint32_t svcn=0,jni_reg32=0;
        for(int li=0;li<nl;li++){
            if(!(lp_fl[li]&1u))continue;
            uint32_t eo=lp_off[li];uint64_t eva=lp_va[li];uint64_t esz=lp_sz[li];
            if((uint64_t)eo+esz>n)esz=n-eo;
            for(uint64_t p=0;p+4<=esz&&svcn<2000;p+=4){
                uint32_t wv=rd32(b+eo+p);
                if((wv&0xFFF00FFFu)==0xE590035Cu)jni_reg32++;
                if(wv==0xEF000000u){
                    for(int bk=1;bk<=8&&(int64_t)p-4*bk>=0;bk++){
                        uint32_t wi2=rd32(b+eo+p-4*bk);
                        if((wi2&0xFFFFF000u)==0xE3A07000u){
                            uint32_t r7=ror32(wi2&0xFFu,(int)(((wi2>>8)&0xFu)*2u));
                            unsigned char tmp[12];
                            tmp[0]=(unsigned char)(r7&0xff);tmp[1]=(unsigned char)((r7>>8)&0xff);tmp[2]=(unsigned char)((r7>>16)&0xff);tmp[3]=(unsigned char)((r7>>24)&0xff);
                            uint64_t pc2=eva+p;
                            for(int k=0;k<8;k++)tmp[4+k]=(unsigned char)((pc2>>(8*k))&0xffu);
                            wrec(&w,11,tmp,12);
                            svcn++;
                            break;
                        }
                    }
                }
            }
            for(uint64_t p=0;p+2<=esz&&svcn<2000;p+=2){
                uint16_t hw=rd16(b+eo+p);
                if(hw==0xDF00u){
                    for(int bk=1;bk<=8&&(int64_t)p-2*bk>=0;bk++){
                        uint16_t prev=rd16(b+eo+p-2*bk);
                        if((prev&0xFF00u)==0x2700u){
                            uint32_t r7=(uint32_t)(prev&0xFFu);
                            unsigned char tmp[12];
                            tmp[0]=(unsigned char)(r7&0xff);tmp[1]=(unsigned char)((r7>>8)&0xff);tmp[2]=0;tmp[3]=0;
                            uint64_t pc2=eva+p;
                            for(int k=0;k<8;k++)tmp[4+k]=(unsigned char)((pc2>>(8*k))&0xffu);
                            wrec(&w,11,tmp,12);svcn++;break;
                        }
                        if(bk+1<=8&&(int64_t)p-2*(bk+1)>=0){
                            uint16_t hw1=rd16(b+eo+p-2*(bk+1)),hw2=prev;
                            if((hw1&0xFBF0u)==0xF240u&&(hw2&0x8F00u)==0x0700u){
                                uint32_t r7=((uint32_t)(hw1&0x0Fu)<<12)|((uint32_t)((hw1>>10)&1u)<<11)|((uint32_t)((hw2>>12)&0x7u)<<8)|(uint32_t)(hw2&0xFFu);
                                unsigned char tmp[12];
                                tmp[0]=(unsigned char)(r7&0xff);tmp[1]=(unsigned char)((r7>>8)&0xff);tmp[2]=0;tmp[3]=0;
                                uint64_t pc2=eva+p;
                                for(int k=0;k<8;k++)tmp[4+k]=(unsigned char)((pc2>>(8*k))&0xffu);
                                wrec(&w,11,tmp,12);svcn++;break;
                            }
                            if((hw1&0xFBEFu)==0xF04Fu&&(hw2&0x8F00u)==0x0700u){
                                uint32_t imm8=hw2&0xFFu;
                                uint32_t r7=imm8;
                                unsigned char tmp[12];
                                tmp[0]=(unsigned char)(r7&0xff);tmp[1]=(unsigned char)((r7>>8)&0xff);tmp[2]=0;tmp[3]=0;
                                uint64_t pc2=eva+p;
                                for(int k=0;k<8;k++)tmp[4+k]=(unsigned char)((pc2>>(8*k))&0xffu);
                                wrec(&w,11,tmp,12);svcn++;break;
                            }
                        }
                    }
                }
            }
        }
        if(jni_reg32){
            const char* rn="RegisterNatives";uint32_t l=15u;
            uint64_t need=5u+4u+l;
            if(w.pos>w.cap||need>w.cap-w.pos){w.over=1;w.pos+=need;}
            else{
                unsigned char* oo2=w.o+(size_t)w.pos;
                oo2[0]=12;uint32_t tl2=4u+l;
                oo2[1]=(unsigned char)(tl2&0xffu);oo2[2]=(unsigned char)((tl2>>8)&0xffu);oo2[3]=(unsigned char)((tl2>>16)&0xffu);oo2[4]=(unsigned char)((tl2>>24)&0xffu);
                oo2[5]=(unsigned char)(jni_reg32&0xffu);oo2[6]=(unsigned char)((jni_reg32>>8)&0xffu);oo2[7]=(unsigned char)((jni_reg32>>16)&0xffu);oo2[8]=(unsigned char)((jni_reg32>>24)&0xffu);
                memcpy(oo2+9,rn,l);w.pos+=need;
            }
        }
    }else if(mach==62u){
        const uint32_t STUB_MAX=8192u;
        uint64_t* stub_va=(uint64_t*)malloc(STUB_MAX*sizeof(uint64_t));
        uint32_t* stub_idx=(uint32_t*)malloc(STUB_MAX*sizeof(uint32_t));
        uint32_t nstub=0;
        if(stub_va&&stub_idx){
            for(int li=0;li<nl;li++){
                if(!(lp_fl[li]&1u))continue;
                uint32_t eo=lp_off[li];uint64_t eva=lp_va[li];uint64_t esz=lp_sz[li];
                if((uint64_t)eo+esz>n)esz=n-eo;
                for(uint64_t p=0;p+6<=esz&&nstub+2<=STUB_MAX;p++){
                    uint64_t jp=p;uint64_t sva=eva+p;
                    if(p+4<=esz&&b[eo+p]==0xF3u&&b[eo+p+1]==0x0Fu&&b[eo+p+2]==0x1Eu&&b[eo+p+3]==0xFAu)jp=p+4;
                    uint64_t gva=0;int matched=0;
                    if(jp+6<=esz&&b[eo+jp]==0xFFu&&b[eo+jp+1]==0x25u){
                        int32_t d=(int32_t)rd32(b+eo+jp+2);
                        gva=eva+jp+6ull+(int64_t)d;matched=1;
                    }else if(jp+7<=esz&&b[eo+jp]==0xF2u&&b[eo+jp+1]==0xFFu&&b[eo+jp+2]==0x25u){
                        int32_t d=(int32_t)rd32(b+eo+jp+3);
                        gva=eva+jp+7ull+(int64_t)d;matched=1;
                    }
                    if(!matched)continue;
                    for(uint32_t j=0;j<plt_cnt;j++){
                        if(plt_got[j]==gva){
                            stub_va[nstub]=sva;stub_idx[nstub]=j;nstub++;
                            if(jp!=p){stub_va[nstub]=eva+jp;stub_idx[nstub]=j;nstub++;}
                            p=jp+5;
                            break;
                        }
                    }
                }
            }
            for(uint32_t i=1;i<nstub;i++){
                uint64_t v=stub_va[i];uint32_t x=stub_idx[i];uint32_t j=i;
                while(j>0&&stub_va[j-1]>v){stub_va[j]=stub_va[j-1];stub_idx[j]=stub_idx[j-1];j--;}
                stub_va[j]=v;stub_idx[j]=x;
            }
        }
        uint32_t svcn=0,xrefn=0;
        for(int li=0;li<nl;li++){
            if(!(lp_fl[li]&1u))continue;
            uint32_t eo=lp_off[li];uint64_t eva=lp_va[li];uint64_t esz=lp_sz[li];
            if((uint64_t)eo+esz>n)esz=n-eo;
            for(uint64_t p=0;p+2<=esz;p++){
                if(b[eo+p]==0x0Fu&&b[eo+p+1]==0x05u&&svcn<2000){
                    uint32_t snum=UINT32_MAX;
                    for(uint64_t bk=2;bk<=16u&&p>=bk;bk++){
                        uint64_t q=eo+p-bk;
                        if(b[q]==0xB8u&&bk>=5u){uint32_t v=rd32(b+q+1);if(v<512u){snum=v;break;}}
                        if(bk>=7u&&b[q]==0x48u&&b[q+1]==0xC7u&&b[q+2]==0xC0u){uint32_t v=rd32(b+q+3);if(v<512u){snum=v;break;}}
                        if(bk>=2u&&((b[q]==0x31u&&b[q+1]==0xC0u)||(b[q]==0x33u&&b[q+1]==0xC0u))){snum=0;break;}
                        if(bk>=3u&&b[q]==0x6Au&&b[q+2]==0x58u){snum=b[q+1];break;}
                    }
                    if(snum!=UINT32_MAX){
                        unsigned char tmp[12];
                        tmp[0]=(unsigned char)(snum&0xff);tmp[1]=(unsigned char)((snum>>8)&0xff);tmp[2]=(unsigned char)((snum>>16)&0xff);tmp[3]=(unsigned char)((snum>>24)&0xff);
                        uint64_t pc2=eva+p;
                        for(int k=0;k<8;k++)tmp[4+k]=(unsigned char)((pc2>>(8*k))&0xffu);
                        wrec(&w,11,tmp,12);
                        svcn++;
                    }
                }
                if(p+5u<=esz&&(b[eo+p]==0xE8u||b[eo+p]==0xE9u)&&stub_va&&nstub){
                    uint64_t pc2=eva+p;
                    int32_t disp=(int32_t)rd32(b+eo+p+1);
                    uint64_t tgt=pc2+5ull+(int64_t)disp;
                    uint32_t lo=0,hi=nstub;
                    while(lo<hi){uint32_t mid=(lo+hi)>>1;if(stub_va[mid]<tgt)lo=mid+1;else hi=mid;}
                    if(lo<nstub&&stub_va[lo]==tgt){
                        plt_calls[stub_idx[lo]]++;
                    }
                }
                if(p+7u<=esz&&(b[eo+p]==0x48u||b[eo+p]==0x4Cu)&&b[eo+p+1]==0x8Du&&(b[eo+p+2]&0xC7u)==0x05u&&xrefn<2000){
                    int32_t disp=(int32_t)rd32(b+eo+p+3);
                    uint64_t addr=eva+p+7ull+(int64_t)disp;
                    uint32_t ao=0;int ro=0;
                    for(int lj=0;lj<nl;lj++){
                        if(!(lp_fl[lj]&4u))continue;
                        if(lp_va[lj]<=addr&&addr<lp_va[lj]+lp_sz[lj]){
                            uint64_t oo=lp_off[lj]+(addr-lp_va[lj]);
                            if(oo<n){ao=(uint32_t)oo;ro=1;}
                            break;
                        }
                    }
                    if(ro){
                        uint32_t l=0;
                        while(l<120&&ao+l<n&&b[ao+l]>=32&&b[ao+l]<127)l++;
                        if(l>=4){
                            unsigned char hdr[8];
                            for(int k=0;k<8;k++)hdr[k]=(unsigned char)((addr>>(8*k))&0xffu);
                            uint64_t need=5u+8u+l;
                            if(w.pos>w.cap||need>w.cap-w.pos){w.over=1;w.pos+=need;}
                            else{
                                unsigned char* oo2=w.o+(size_t)w.pos;
                                oo2[0]=13;
                                uint32_t tl2=8u+l;
                                oo2[1]=(unsigned char)(tl2&0xffu);oo2[2]=(unsigned char)((tl2>>8)&0xffu);oo2[3]=(unsigned char)((tl2>>16)&0xffu);oo2[4]=(unsigned char)((tl2>>24)&0xffu);
                                memcpy(oo2+5,hdr,8);
                                memcpy(oo2+13,b+ao,l);
                                w.pos+=need;
                            }
                            xrefn++;
                        }
                    }
                }
            }
        }
        free(stub_va);free(stub_idx);
    }
    for(uint32_t j=0;j<plt_cnt;j++){
        if(!plt_calls[j])continue;
        uint32_t so2=str_o+plt_nm[j];
        if(so2>=n)continue;
        uint32_t l=0;
        while(l<120&&so2+l<n&&b[so2+l])l++;
        if(!l)continue;
        uint64_t need=5u+4u+l;
        if(w.pos>w.cap||need>w.cap-w.pos){w.over=1;w.pos+=need;continue;}
        unsigned char* oo2=w.o+(size_t)w.pos;
        oo2[0]=12;
        uint32_t tl2=4u+l;
        oo2[1]=(unsigned char)(tl2&0xffu);oo2[2]=(unsigned char)((tl2>>8)&0xffu);oo2[3]=(unsigned char)((tl2>>16)&0xffu);oo2[4]=(unsigned char)((tl2>>24)&0xffu);
        oo2[5]=(unsigned char)(plt_calls[j]&0xffu);oo2[6]=(unsigned char)((plt_calls[j]>>8)&0xffu);oo2[7]=(unsigned char)((plt_calls[j]>>16)&0xffu);oo2[8]=(unsigned char)((plt_calls[j]>>24)&0xffu);
        memcpy(oo2+9,b+so2,l);
        w.pos+=need;
    }
    free(plt_got);free(plt_nm);free(plt_calls);
     if(w.over){
         if(w.pos>(uint64_t)INT_MAX)return-INT_MAX;
         return-(int)w.pos;
     }
     if(w.pos>(uint64_t)INT_MAX)return-INT_MAX;
     return(int)w.pos;
}
