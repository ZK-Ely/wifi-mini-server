/*
 * msvd.c - WiFi 随身设备微型服务器（ARMv7 静态编译，uClibc/glibc 无关）
 *
 * 功能：内嵌 HTTP 服务器 + 登录鉴权 + 状态 + Shell + ADB 开关 + WiFi 扫描/连接/桥接
 * 设计目标：单进程、少内存、无第三方依赖、可直接静态链接进 rootfs 或 userdata。
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <stdarg.h>
#include <unistd.h>
#include <errno.h>
#include <fcntl.h>
#include <time.h>
#include <signal.h>
#include <pthread.h>
#include <poll.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <sys/socket.h>
#include <sys/ioctl.h>
#include <sys/wait.h>
#include <sys/statvfs.h>
#include <sys/un.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>
#include <net/if.h>
#include <dirent.h>

#ifndef MSRV_DIR
#define MSRV_DIR "/mnt/userdata/msrv"
#endif
#ifndef MSRV_PORT
#define MSRV_PORT 80
#endif
#define WPA_CTRL_DIR "/tmp/msrv_wpa"
#define WPA_IFACE "wlan0-vxd"
#define WPA_CONF "/tmp/msrv_wpa.conf"
#define MAX_REQ 131072
#define MAX_BODY 65536
#define SHELL_OUT_MAX 32768
#define SHELL_TIMEOUT_MS 15000

static volatile int g_stop = 0;
static char g_dir[256] = MSRV_DIR;
static int g_port = MSRV_PORT;

/* ---------------- 日志 ---------------- */
static void logmsg(const char *fmt, ...)
{
    FILE *f = fopen("/tmp/msvd.log", "a");
    va_list ap;
    va_start(ap, fmt);
    time_t t = time(NULL);
    char ts[32];
    struct tm *tm = localtime(&t);
    if (tm) strftime(ts, sizeof(ts), "%Y-%m-%d %H:%M:%S", tm); else strcpy(ts, "-");
    if (f) { fprintf(f, "[%s] ", ts); vfprintf(f, fmt, ap); fprintf(f, "\n"); fclose(f); }
    va_end(ap);
}

/* ---------------- SHA-256 ---------------- */
typedef struct { uint32_t h[8]; uint64_t len; unsigned char buf[64]; size_t n; } sha256_ctx;
static const uint32_t K256[64] = {
0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2};
#define ROR32(x,n) (((x)>>(n))|((x)<<(32-(n))))
static void sha256_block(sha256_ctx *c, const unsigned char *p)
{
    uint32_t w[64], a,b,d,e,f,g,h,cc,t1,t2;
    int i;
    for (i=0;i<16;i++) w[i]=((uint32_t)p[i*4]<<24)|((uint32_t)p[i*4+1]<<16)|((uint32_t)p[i*4+2]<<8)|p[i*4+3];
    for (i=16;i<64;i++){ uint32_t s0=ROR32(w[i-15],7)^ROR32(w[i-15],18)^(w[i-15]>>3); uint32_t s1=ROR32(w[i-2],17)^ROR32(w[i-2],19)^(w[i-2]>>10); w[i]=w[i-16]+s0+w[i-7]+s1; }
    a=c->h[0];b=c->h[1];cc=c->h[2];d=c->h[3];e=c->h[4];f=c->h[5];g=c->h[6];h=c->h[7];
    for (i=0;i<64;i++){ uint32_t S1=ROR32(e,6)^ROR32(e,11)^ROR32(e,25); uint32_t ch=(e&f)^((~e)&g); t1=h+S1+ch+K256[i]+w[i]; uint32_t S0=ROR32(a,2)^ROR32(a,13)^ROR32(a,22); uint32_t maj=(a&b)^(a&cc)^(b&cc); t2=S0+maj; h=g;g=f;f=e;e=d+t1;d=cc;cc=b;b=a;a=t1+t2; }
    c->h[0]+=a;c->h[1]+=b;c->h[2]+=cc;c->h[3]+=d;c->h[4]+=e;c->h[5]+=f;c->h[6]+=g;c->h[7]+=h;
}
static void sha256_init(sha256_ctx *c){ c->h[0]=0x6a09e667;c->h[1]=0xbb67ae85;c->h[2]=0x3c6ef372;c->h[3]=0xa54ff53a;c->h[4]=0x510e527f;c->h[5]=0x9b05688c;c->h[6]=0x1f83d9ab;c->h[7]=0x5be0cd19;c->len=0;c->n=0; }
static void sha256_update(sha256_ctx *c, const void *data, size_t len)
{
    const unsigned char *p=data; c->len+=len;
    while(len){ size_t k=64-c->n; if(k>len)k=len; memcpy(c->buf+c->n,p,k); c->n+=k; p+=k; len-=k; if(c->n==64){ sha256_block(c,c->buf); c->n=0; } }
}
static void sha256_final(sha256_ctx *c, unsigned char out[32])
{
    uint64_t bits=c->len*8; unsigned char pad[72]; size_t padn=(c->n<56)?(56-c->n):(120-c->n);
    memset(pad,0,padn); pad[0]=0x80;
    unsigned char lb[8]; for(int i=0;i<8;i++) lb[i]=(unsigned char)(bits>>(56-8*i));
    sha256_update(c,pad,padn); sha256_update(c,lb,8);
    for(int i=0;i<8;i++){ out[i*4]=(unsigned char)(c->h[i]>>24); out[i*4+1]=(unsigned char)(c->h[i]>>16); out[i*4+2]=(unsigned char)(c->h[i]>>8); out[i*4+3]=(unsigned char)c->h[i]; }
}
static void sha256_hex(const void *data, size_t len, char out[65])
{
    sha256_ctx c; unsigned char d[32]; sha256_init(&c); sha256_update(&c,data,len); sha256_final(&c,d);
    static const char hx[]="0123456789abcdef";
    for(int i=0;i<32;i++){ out[i*2]=hx[d[i]>>4]; out[i*2+1]=hx[d[i]&15]; } out[64]=0;
}

/* ---------------- 小工具 ---------------- */
static void rand_hex(char *out, size_t bytes)
{
    unsigned char b[64]; size_t i; int fd=open("/dev/urandom",O_RDONLY);
    if(fd<0){ srand((unsigned)time(NULL)^getpid()); for(i=0;i<bytes;i++) b[i]=(unsigned char)rand(); }
    else { ssize_t r=read(fd,b,bytes); (void)r; close(fd); }
    static const char hx[]="0123456789abcdef";
    for(i=0;i<bytes;i++){ out[i*2]=hx[b[i]>>4]; out[i*2+1]=hx[b[i]&15]; } out[bytes*2]=0;
}
static int file_exists(const char *p){ struct stat st; return stat(p,&st)==0; }
static int read_file(const char *p, char *buf, size_t sz)
{
    FILE *f=fopen(p,"r"); if(!f) return -1; size_t n=fread(buf,1,sz-1,f); buf[n]=0; fclose(f);
    while(n>0 && (buf[n-1]=='\n'||buf[n-1]=='\r')) buf[--n]=0; return (int)n;
}
static int write_file_mode(const char *p, const char *s, int mode)
{
    int fd=open(p,O_WRONLY|O_CREAT|O_TRUNC,mode); if(fd<0) return -1;
    ssize_t n=write(fd,s,strlen(s)); close(fd); return n==(ssize_t)strlen(s)?0:-1;
}
static void json_escape(const char *in, char *out, size_t outsz)
{
    size_t j=0;
    for (const unsigned char *p=(const unsigned char*)in; *p && j+8<outsz; p++) {
        unsigned char c=*p;
        if (c=='"'||c=='\\'){ out[j++]='\\'; out[j++]=c; }
        else if (c=='\n'){ out[j++]='\\'; out[j++]='n'; }
        else if (c=='\r'){ out[j++]='\\'; out[j++]='r'; }
        else if (c=='\t'){ out[j++]='\\'; out[j++]='t'; }
        else if (c<0x20 || c==0x7f){ j+=snprintf(out+j,outsz-j,"\\u%04x",c); }
        else out[j++]=c;
    }
    out[j]=0;
}
/* 从 JSON 字符串中取 key 的字符串值（简化解析，支持 \" \\ \n \t \uXXXX 仅 ASCII） */
static int json_get_str(const char *json, const char *key, char *out, size_t outsz)
{
    char pat[128]; snprintf(pat,sizeof(pat),"\"%s\"",key);
    const char *p=strstr(json,pat); if(!p) return 0;
    p+=strlen(pat); while(*p==' '||*p=='\t'||*p=='\n'||*p=='\r') p++;
    if(*p!=':') return 0; p++; while(*p==' '||*p=='\t'||*p=='\n'||*p=='\r') p++;
    if(*p!='"') return 0; p++;
    size_t j=0;
    while(*p && *p!='"' && j+1<outsz){
        if(*p=='\\' && p[1]){ p++; char c=*p; if(c=='n')c='\n'; else if(c=='r')c='\r'; else if(c=='t')c='\t'; out[j++]=c; p++; }
        else out[j++]=*p++;
    }
    out[j]=0; return 1;
}
static int json_get_int(const char *json, const char *key, long *val)
{
    char pat[128]; snprintf(pat,sizeof(pat),"\"%s\"",key);
    const char *p=strstr(json,pat); if(!p) return 0;
    p+=strlen(pat); while(*p==' '||*p=='\t'||*p=='\n'||*p=='\r') p++;
    if(*p!=':') return 0; p++; while(*p==' '||*p=='\t') p++;
    char *end=NULL; long v=strtol(p,&end,10); if(end==p) return 0; *val=v; return 1;
}

/* ---------------- 命令执行（带超时，捕获 stdout+stderr） ---------------- */
static int run_cmd(const char *cmd, char *out, size_t outsz, int timeout_ms)
{
    int pfd[2]; if(pipe(pfd)!=0) return -1;
    pid_t pid=fork();
    if(pid<0){ close(pfd[0]); close(pfd[1]); return -1; }
    if(pid==0){
        setsid();
        close(pfd[0]);
        dup2(pfd[1],1); dup2(pfd[1],2); close(pfd[1]);
        int dn=open("/dev/null",O_RDONLY); if(dn>=0){ dup2(dn,0); if(dn>2) close(dn); }
        char *argv[]={"/bin/sh","-c",(char*)cmd,NULL};
        char *envp[]={"PATH=/usr/sbin:/usr/bin:/sbin:/bin","HOME=/tmp","TERM=dumb","LD_LIBRARY_PATH=/lib:/usr/lib",NULL};
        execve("/bin/sh",argv,envp);
        _exit(127);
    }
    close(pfd[1]);
    size_t total=0; struct timespec t0,tnow; clock_gettime(CLOCK_MONOTONIC,&t0);
    for(;;){
        struct pollfd p={pfd[0],POLLIN,0};
        int pr=poll(&p,1,200);
        if(pr>0 && (p.revents&(POLLIN|POLLHUP|POLLERR))){
            char buf[2048]; ssize_t n=read(pfd[0],buf,sizeof(buf));
            if(n<=0) break;
            if(out && total+1<outsz){ size_t k=(size_t)n; if(total+k>=outsz) k=outsz-1-total; memcpy(out+total,buf,k); total+=k; }
        }
        clock_gettime(CLOCK_MONOTONIC,&tnow);
        long el=(tnow.tv_sec-t0.tv_sec)*1000+(tnow.tv_nsec-t0.tv_nsec)/1000000;
        if(el>=timeout_ms){ kill(-pid,SIGKILL); kill(pid,SIGKILL); break; }
    }
    if(out && outsz) out[total]=0;
    int st=0; waitpid(pid,&st,0);
    close(pfd[0]);
    if(WIFEXITED(st)) return WEXITSTATUS(st);
    if(WIFSIGNALED(st)) return 128+WTERMSIG(st);
    return -1;
}

/* ---------------- 配置 / 会话 ---------------- */
#define MAX_SESS 32
typedef struct { char tok[65]; time_t exp; } sess_t;
static sess_t g_sess[MAX_SESS];
static pthread_mutex_t g_sess_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t g_op_mu = PTHREAD_MUTEX_INITIALIZER; /* 串行化 shell/wifi 操作 */
static char g_salt[65], g_hash[65];
static int g_fails=0; static time_t g_lock_until=0;

static int cfg_load(void)
{
    char p[300], line[256]; snprintf(p,sizeof(p),"%s/config",g_dir);
    g_salt[0]=g_hash[0]=0;
    FILE *f=fopen(p,"r"); if(!f) return -1;
    while(fgets(line,sizeof(line),f)){
        char *nl=strchr(line,'\n'); if(nl)*nl=0;
        if(strncmp(line,"salt=",5)==0) snprintf(g_salt,sizeof(g_salt),"%s",line+5);
        else if(strncmp(line,"hash=",5)==0) snprintf(g_hash,sizeof(g_hash),"%s",line+5);
    }
    fclose(f); return (g_salt[0]&&g_hash[0])?0:-1;
}
static int cfg_save(void)
{
    char p[300], tmp[320], buf[512]; snprintf(p,sizeof(p),"%s/config",g_dir); snprintf(tmp,sizeof(tmp),"%s/config.tmp",g_dir);
    snprintf(buf,sizeof(buf),"salt=%s\nhash=%s\n",g_salt,g_hash);
    if(write_file_mode(tmp,buf,0600)!=0) return -1;
    return rename(tmp,p);
}
static void pass_hash(const char *salt, const char *pw, char out[65])
{
    size_t n=strlen(salt)+1+strlen(pw); char *b=malloc(n+1); snprintf(b,n+1,"%s:%s",salt,pw); sha256_hex(b,n,out); free(b);
}
static void pass_init_if_needed(void)
{
    if(cfg_load()==0) return;
    char pw[16], raw[32]; rand_hex(raw,6); /* 12 hex chars */
    snprintf(pw,sizeof(pw),"%s",raw);
    char salt[33]; rand_hex(salt,8); snprintf(g_salt,sizeof(g_salt),"%s",salt);
    pass_hash(g_salt,pw,g_hash);
    cfg_save();
    char p[300]; snprintf(p,sizeof(p),"%s/initial_password",g_dir);
    write_file_mode(p,pw,0600);
    logmsg("initial password generated: %s",pw);
}
static int sess_create(char tok[65])
{
    pthread_mutex_lock(&g_sess_mu);
    time_t now=time(NULL); int slot=-1;
    for(int i=0;i<MAX_SESS;i++){ if(g_sess[i].tok[0] && g_sess[i].exp<now) g_sess[i].tok[0]=0; if(slot<0 && !g_sess[i].tok[0]) slot=i; }
    if(slot<0){ /* 淘汰最早过期 */ time_t min=0; for(int i=0;i<MAX_SESS;i++) if(!min||g_sess[i].exp<min){ min=g_sess[i].exp; slot=i; } }
    char raw[33]; rand_hex(raw,16); snprintf(tok,65,"%s",raw);
    snprintf(g_sess[slot].tok,65,"%s",tok); g_sess[slot].exp=now+8*3600;
    pthread_mutex_unlock(&g_sess_mu); return 0;
}
static int sess_valid(const char *tok)
{
    if(!tok||!*tok) return 0; int ok=0; time_t now=time(NULL);
    pthread_mutex_lock(&g_sess_mu);
    for(int i=0;i<MAX_SESS;i++) if(g_sess[i].tok[0] && strcmp(g_sess[i].tok,tok)==0 && g_sess[i].exp>=now){ ok=1; break; }
    pthread_mutex_unlock(&g_sess_mu); return ok;
}
static void sess_destroy(const char *tok)
{
    if(!tok) return; pthread_mutex_lock(&g_sess_mu);
    for(int i=0;i<MAX_SESS;i++) if(g_sess[i].tok[0] && strcmp(g_sess[i].tok,tok)==0) g_sess[i].tok[0]=0;
    pthread_mutex_unlock(&g_sess_mu);
}

/* ---------------- 配置项：WiFi/桥接/ADB/移动网络 ---------------- */
#define CFG_WIFI "/etc_rw/wifi/hostapd.conf"
#define CFG_WPA_TEMPLATE "/etc_rw/wifi/wpa_supplicant.conf"

typedef struct {
    int adb_usb;          /* USB adbd 开关 */
    int ap_enabled;       /* 软 AP 开关 */
    int mobile_off;       /* 关闭移动网络（4G/基带省电） */
    int sta_enabled;      /* STA 中继开关 */
    int bridge_mode;      /* 1 = AP 与 STA 桥接到 br0；0 = 纯 STA */
    int ip_forward;       /* NAT 转发 */
    char sta_ssid[128];
    char sta_psk[128];
    char ap_ssid[128];
    char ap_psk[128];
} msrv_cfg_t;
static msrv_cfg_t g_cfg;
static pthread_mutex_t g_cfg_mu = PTHREAD_MUTEX_INITIALIZER;

static void cfg_defaults(msrv_cfg_t *c)
{
    memset(c,0,sizeof(*c));
    c->adb_usb=1; c->ap_enabled=1; c->mobile_off=1; c->sta_enabled=0; c->bridge_mode=1; c->ip_forward=1;
}
static void msrv_cfg_load(void)
{
    cfg_defaults(&g_cfg);
    char p[300], line[512]; snprintf(p,sizeof(p),"%s/settings",g_dir);
    FILE *f=fopen(p,"r"); if(!f) return;
    while(fgets(line,sizeof(line),f)){
        char *nl=strchr(line,'\n'); if(nl)*nl=0;
        char *eq=strchr(line,'='); if(!eq) continue; *eq=0;
        const char *k=line,*v=eq+1;
        if(!strcmp(k,"adb_usb")) g_cfg.adb_usb=atoi(v);
        else if(!strcmp(k,"ap_enabled")) g_cfg.ap_enabled=atoi(v);
        else if(!strcmp(k,"mobile_off")) g_cfg.mobile_off=atoi(v);
        else if(!strcmp(k,"sta_enabled")) g_cfg.sta_enabled=atoi(v);
        else if(!strcmp(k,"bridge_mode")) g_cfg.bridge_mode=atoi(v);
        else if(!strcmp(k,"ip_forward")) g_cfg.ip_forward=atoi(v);
        else if(!strcmp(k,"sta_ssid")) snprintf(g_cfg.sta_ssid,sizeof(g_cfg.sta_ssid),"%s",v);
        else if(!strcmp(k,"sta_psk")) snprintf(g_cfg.sta_psk,sizeof(g_cfg.sta_psk),"%s",v);
        else if(!strcmp(k,"ap_ssid")) snprintf(g_cfg.ap_ssid,sizeof(g_cfg.ap_ssid),"%s",v);
        else if(!strcmp(k,"ap_psk")) snprintf(g_cfg.ap_psk,sizeof(g_cfg.ap_psk),"%s",v);
    }
    fclose(f);
}
static int msrv_cfg_save(void)
{
    char p[300], tmp[320]; snprintf(p,sizeof(p),"%s/settings",g_dir); snprintf(tmp,sizeof(tmp),"%s/settings.tmp",g_dir);
    FILE *f=fopen(tmp,"w"); if(!f) return -1;
    fprintf(f,"adb_usb=%d\nap_enabled=%d\nmobile_off=%d\nsta_enabled=%d\nbridge_mode=%d\nip_forward=%d\n",g_cfg.adb_usb,g_cfg.ap_enabled,g_cfg.mobile_off,g_cfg.sta_enabled,g_cfg.bridge_mode,g_cfg.ip_forward);
    fprintf(f,"sta_ssid=%s\nsta_psk=%s\nap_ssid=%s\nap_psk=%s\n",g_cfg.sta_ssid,g_cfg.sta_psk,g_cfg.ap_ssid,g_cfg.ap_psk);
    fclose(f); chmod(tmp,0600); return rename(tmp,p);
}
/* 从 hostapd.conf 读取当前 AP 的 ssid/密码 */
static void ap_cfg_read_current(void)
{
    FILE *f=fopen(CFG_WIFI,"r"); if(!f) return; char line[512];
    while(fgets(line,sizeof(line),f)){
        char *nl=strchr(line,'\n'); if(nl)*nl=0;
        if(strncmp(line,"ssid=",5)==0) snprintf(g_cfg.ap_ssid,sizeof(g_cfg.ap_ssid),"%s",line+5);
        else if(strncmp(line,"wpa_passphrase=",15)==0) snprintf(g_cfg.ap_psk,sizeof(g_cfg.ap_psk),"%s",line+15);
    }
    fclose(f);
}
/* 更新 hostapd.conf 中 ssid / wpa_passphrase（其余保持不变） */
static int ap_cfg_write(const char *ssid, const char *psk)
{
    char orig[8192]; int n=read_file(CFG_WIFI,orig,sizeof(orig)); if(n<0) return -1;
    char *out=malloc(sizeof(orig)+1024); size_t o=0; int done_s=0,done_p=0;
    char *p=orig;
    while(*p){
        char *nl=strchr(p,'\n'); size_t len=nl?(size_t)(nl-p):strlen(p);
        if(len>=5 && strncmp(p,"ssid=",5)==0){ o+=snprintf(out+o,sizeof(orig)+1024-o,"ssid=%s\n",ssid); done_s=1; }
        else if(len>=15 && strncmp(p,"wpa_passphrase=",15)==0){ o+=snprintf(out+o,sizeof(orig)+1024-o,"wpa_passphrase=%s\n",psk); done_p=1; }
        else { memcpy(out+o,p,len); o+=len; out[o++]='\n'; }
        if(!nl) break; p=nl+1;
    }
    if(!done_s) o+=snprintf(out+o,sizeof(orig)+1024-o,"ssid=%s\n",ssid);
    if(!done_p) o+=snprintf(out+o,sizeof(orig)+1024-o,"wpa_passphrase=%s\n",psk);
    out[o]=0;
    /* 校验 SSID/PSK 长度 */
    if(strlen(ssid)==0||strlen(ssid)>32||strlen(psk)<8||strlen(psk)>63){ free(out); return -2; }
    int r=write_file_mode(CFG_WIFI,out,0644); free(out); return r;
}

/* ---------------- WiFi：wpa_ctrl ---------------- */
static int wpa_cmd(const char *iface, const char *cmd, char *reply, size_t rsz)
{
    if(reply&&rsz) reply[0]=0;
    int fd=socket(AF_UNIX,SOCK_DGRAM,0); if(fd<0) return -1;
    struct sockaddr_un local,dest; memset(&local,0,sizeof(local)); local.sun_family=AF_UNIX;
    snprintf(local.sun_path,sizeof(local.sun_path),"%s/c_%d_%ld",WPA_CTRL_DIR,(int)getpid(),(long)pthread_self());
    unlink(local.sun_path);
    if(bind(fd,(struct sockaddr*)&local,sizeof(local))!=0){ close(fd); return -1; }
    memset(&dest,0,sizeof(dest)); dest.sun_family=AF_UNIX;
    snprintf(dest.sun_path,sizeof(dest.sun_path),"%s/%s",WPA_CTRL_DIR,iface);
    struct timeval tv={2,0}; setsockopt(fd,SOL_SOCKET,SO_RCVTIMEO,&tv,sizeof(tv)); setsockopt(fd,SOL_SOCKET,SO_SNDTIMEO,&tv,sizeof(tv));
    int ok=-1;
    if(connect(fd,(struct sockaddr*)&dest,sizeof(dest))==0){
        if(send(fd,cmd,strlen(cmd),0)>0){ ssize_t n=recv(fd,reply,rsz-1,0); if(n>0){ reply[n]=0; ok=0; } }
    }
    close(fd); unlink(local.sun_path); return ok;
}
static int iface_ipv4(const char *ifname, char *ip, size_t ipsz)
{
    ip[0]=0; int fd=socket(AF_INET,SOCK_DGRAM,0); if(fd<0) return -1;
    struct ifreq ifr; memset(&ifr,0,sizeof(ifr)); snprintf(ifr.ifr_name,sizeof(ifr.ifr_name),"%s",ifname);
    int r=ioctl(fd,SIOCGIFADDR,&ifr); close(fd); if(r!=0) return -1;
    struct sockaddr_in *sin=(struct sockaddr_in*)&ifr.ifr_addr; inet_ntop(AF_INET,&sin->sin_addr,ip,(socklen_t)ipsz); return 0;
}
static int iface_up(const char *ifname)
{
    int fd=socket(AF_INET,SOCK_DGRAM,0); if(fd<0) return -1;
    struct ifreq ifr; memset(&ifr,0,sizeof(ifr)); snprintf(ifr.ifr_name,sizeof(ifr.ifr_name),"%s",ifname);
    if(ioctl(fd,SIOCGIFFLAGS,&ifr)!=0){ close(fd); return -1; }
    ifr.ifr_flags |= IFF_UP; int r=ioctl(fd,SIOCSIFFLAGS,&ifr); close(fd); return r;
}
/* 启动 wpa_supplicant STA（wlan0-vxd） */
static int wifi_sta_start(void)
{
    char cfg[1024];
    if(!g_cfg.sta_ssid[0]) return -1;
    int fd=open(WPA_CONF,O_WRONLY|O_CREAT|O_TRUNC,0600); if(fd<0) return -1;
    int n=snprintf(cfg,sizeof(cfg),"ctrl_interface=%s\nupdate_config=0\nnetwork={\n    ssid=\"%s\"\n",WPA_CTRL_DIR,g_cfg.sta_ssid);
    if(g_cfg.sta_psk[0]) n+=snprintf(cfg+n,sizeof(cfg)-n,"    psk=\"%s\"\n",g_cfg.sta_psk);
    else n+=snprintf(cfg+n,sizeof(cfg)-n,"    key_mgmt=NONE\n");
    n+=snprintf(cfg+n,sizeof(cfg)-n,"    scan_ssid=1\n}\n");
    (void)write(fd,cfg,(size_t)n); close(fd); chmod(WPA_CONF,0600);
    run_cmd("killall wpa_supplicant 2>/dev/null; mkdir -p " WPA_CTRL_DIR "; ifconfig " WPA_IFACE " up 2>/dev/null; sleep 1", NULL, 0, 4000);
    run_cmd("/bin/wpa_supplicant -B -D nl80211 -i " WPA_IFACE " -c " WPA_CONF " 2>/dev/null || true", NULL, 0, 5000);
    logmsg("wifi_sta_start ssid=%s", g_cfg.sta_ssid);
    return 0;
}
static void wifi_sta_stop(void)
{
    run_cmd("killall wpa_supplicant 2>/dev/null; ifconfig " WPA_IFACE " down 2>/dev/null", NULL, 0, 4000);
    /* 清理 NAT/转发规则 */
    run_cmd("iptables -t nat -D POSTROUTING -o " WPA_IFACE " -j MASQUERADE 2>/dev/null; iptables -D FORWARD -i br0 -o " WPA_IFACE " -j ACCEPT 2>/dev/null; iptables -D FORWARD -i " WPA_IFACE " -o br0 -j ACCEPT 2>/dev/null", NULL, 0, 4000);
}
/* 配置桥接与 NAT：bridge_mode=1 时 AP 热点与 STA 都进 br0（同一子网），否则只 STA 走 NAT */
static void wifi_apply_bridge(void)
{
    if(g_cfg.sta_enabled && g_cfg.bridge_mode){
        run_cmd("brctl show br0 2>/dev/null | grep -q " WPA_IFACE " || brctl addif br0 " WPA_IFACE " 2>/dev/null; echo 1 > /proc/sys/net/ipv4/ip_forward", NULL, 0, 3000);
    } else if(g_cfg.sta_enabled && g_cfg.ip_forward){
        run_cmd("brctl delif br0 " WPA_IFACE " 2>/dev/null; echo 1 > /proc/sys/net/ipv4/ip_forward; iptables -t nat -C POSTROUTING -o " WPA_IFACE " -j MASQUERADE 2>/dev/null || iptables -t nat -A POSTROUTING -o " WPA_IFACE " -j MASQUERADE; iptables -C FORWARD -i br0 -o " WPA_IFACE " -j ACCEPT 2>/dev/null || iptables -I FORWARD 1 -i br0 -o " WPA_IFACE " -j ACCEPT; iptables -C FORWARD -i " WPA_IFACE " -o br0 -j ACCEPT 2>/dev/null || iptables -I FORWARD 1 -i " WPA_IFACE " -o br0 -j ACCEPT", NULL, 0, 4000);
    }
}
/* 获取 STA 的 IP（udhcpc 回调在脚本里；这里简化为 udhcpc 自带 -s 脚本或直接用 udhcpc -i 默认脚本） */
static void wifi_sta_dhcp(void)
{
    char cmd[512]; snprintf(cmd,sizeof(cmd),"udhcpc -i " WPA_IFACE " -b -t 3 -T 2 -A 3 >/dev/null 2>&1");
    run_cmd(cmd, NULL, 0, 12000);
}
static void wifi_scan_json(char *out, size_t outsz)
{
    size_t o=0; out[o++]= '['; int first=1;
    /* 触发一次扫描 */
    wpa_cmd(WPA_IFACE,"SCAN",NULL,0);
    usleep(2500000);
    char res[8192];
    if(wpa_cmd(WPA_IFACE,"SCAN_RESULTS",res,sizeof(res))!=0){ out[o++]=']'; out[o]=0; return; }
    char *line=strchr(res,'\n');
    while(line){
        line++;
        char *nl=strchr(line,'\n'); if(nl)*nl=0;
        /* 格式: bssid / frequency / signal level / flags / ssid */
        char *p=line; char *f1=strchr(p,'\t'); if(!f1) break;
        char *f2=strchr(f1+1,'\t'); if(!f2) break;
        char *f3=strchr(f2+1,'\t'); if(!f3) break;
        char *f4=strchr(f3+1,'\t'); if(!f4) break;
        *f1=0; *f2=0; *f3=0; *f4=0;
        char *bssid=p,*freq=f1+1,*sig=f2+1,*flags=f3+1,*ssid=f4+1;
        char esc[260]; json_escape(ssid,esc,sizeof(esc));
        if(ssid[0]){
            if(!first) out[o++]=',';
            first=0;
            o+=snprintf(out+o,outsz-o,"{\"ssid\":\"%s\",\"bssid\":\"%s\",\"freq\":%s,\"signal\":%s,\"wpa\":%s}",esc,bssid,atoi(freq)?freq:"0",sig,strstr(flags,"WPA")?"true":"false");
            if(o+300>=outsz) break;
        }
        line=nl;
    }
    out[o++]=']'; out[o]=0;
}

/* ---------------- 移动网络关闭（基带省电） ---------------- */
/* 不用 AT：直接停 4G 拨号接口与相关进程，必要时通过 mini HTTP 9090 下发 AT+CFUN=0 */
static int at_send(const char *cmd, char *out, size_t outsz)
{
    if(out&&outsz) out[0]=0;
    char enc[512]; size_t j=0;
    for(const unsigned char *p=(const unsigned char*)cmd; *p && j+4<sizeof(enc); p++){
        if((*p>='A'&&*p<='Z')||(*p>='a'&&*p<='z')||(*p>='0'&&*p<='9')||*p=='_'||*p=='.'||*p=='-') enc[j++]=*p;
        else j+=snprintf(enc+j,sizeof(enc)-j,"%%%02X",*p);
    }
    enc[j]=0;
    char c[900];
    snprintf(c,sizeof(c),"printf 'GET /goform/goform_set_cmd_process?goformId=EXECUTE_AT_COMMAND&at_cmd=%s HTTP/1.0\\r\\n\\r\\n' | /bin/busybox nc 127.0.0.1 9090 2>/dev/null | sed -n '5,$p'",enc);
    int r=run_cmd(c,out,outsz,6000);
    return r;
}
static void mobile_off_apply(int off)
{
    if(off){
        run_cmd("ifconfig wan1 down 2>/dev/null; ifconfig wan0 down 2>/dev/null; killall tw_cloudc zte_cloudc 2>/dev/null", NULL, 0, 4000);
        char r[256]; at_send("AT+CFUN=0",r,sizeof(r));
        logmsg("mobile_off applied: %.80s", r);
    } else {
        char r[256]; at_send("AT+CFUN=1",r,sizeof(r));
        logmsg("mobile_off released: %.80s", r);
    }
}

/* ---------------- ADB 开关（USB only） ---------------- */
static int proc_running(const char *name)
{
    char cmd[256], out[2048]; snprintf(cmd,sizeof(cmd),"ps | grep -v grep | grep '%s'",name);
    run_cmd(cmd,out,sizeof(out),3000); return out[0]!=0;
}
static void adb_apply(int on)
{
    if(on){
        if(!proc_running("adbd")) run_cmd("/bin/adbd >/dev/null 2>&1 &", NULL, 0, 3000);
        /* 确保 USB 功能里包含 adb（如果系统有 android_usb 节点） */
        if(file_exists("/sys/devices/virtual/android_usb/android0/functions")){
            char cur[256]=""; read_file("/sys/devices/virtual/android_usb/android0/functions",cur,sizeof(cur));
            if(!strstr(cur,"adb")){
                char nw[300]; snprintf(nw,sizeof(nw),"%s%sadb",cur,cur[0]?",":"");
                write_file_mode("/sys/devices/virtual/android_usb/android0/functions",nw,0644);
                write_file_mode("/sys/devices/virtual/android_usb/android0/enable","0",0644);
                write_file_mode("/sys/devices/virtual/android_usb/android0/enable","1",0644);
            }
        }
        logmsg("adb enabled");
    } else {
        run_cmd("killall adbd 2>/dev/null", NULL, 0, 3000);
        if(file_exists("/sys/devices/virtual/android_usb/android0/functions")){
            char cur[256]=""; read_file("/sys/devices/virtual/android_usb/android0/functions",cur,sizeof(cur));
            /* 去掉 adb 项 */
            char nw[256]; size_t o=0; char *save=NULL,*tok=strtok_r(cur,",",&save);
            while(tok){ if(strcmp(tok,"adb")!=0){ if(o) nw[o++]=','; o+=snprintf(nw+o,sizeof(nw)-o,"%s",tok); } tok=strtok_r(NULL,",",&save); }
            nw[o]=0;
            write_file_mode("/sys/devices/virtual/android_usb/android0/functions",nw,0644);
            write_file_mode("/sys/devices/virtual/android_usb/android0/enable","0",0644);
            write_file_mode("/sys/devices/virtual/android_usb/android0/enable","1",0644);
        }
        logmsg("adb disabled");
    }
}

/* ---------------- 状态采集 ---------------- */
static void json_system(char *out, size_t outsz)
{
    char host[64]="", up[64]="", mem[256]="", loadavg[64]="";
    read_file("/proc/sys/kernel/hostname",host,sizeof(host));
    read_file("/proc/uptime",up,sizeof(up));
    read_file("/proc/loadavg",loadavg,sizeof(loadavg));
    long uptime_s=(long)atof(up);
    long memtotal=0,memfree=0,memavail=0,memavailable=0;
    FILE *f=fopen("/proc/meminfo","r");
    if(f){ char line[256]; while(fgets(line,sizeof(line),f)){
        if(strncmp(line,"MemTotal:",9)==0) memtotal=atol(line+9);
        else if(strncmp(line,"MemFree:",8)==0) memfree=atol(line+8);
        else if(strncmp(line,"MemAvailable:",13)==0) memavailable=atol(line+13);
    } fclose(f); }
    if(!memavailable) memavailable=memfree;
    char br0ip[32]="", staip[32]="", usblan_ip[32]="";
    iface_ipv4("br0",br0ip,sizeof(br0ip)); iface_ipv4(WPA_IFACE,staip,sizeof(staip)); iface_ipv4("usblan0",usblan_ip,sizeof(usblan_ip));
    char wpa_state[64]="", wpa_ssid[128]="", wpa_bssid[32]="", wpa_ip[32]="";
    char st[1024]="";
    if(g_cfg.sta_enabled && wpa_cmd(WPA_IFACE,"STATUS",st,sizeof(st))==0){
        char *p;
        if((p=strstr(st,"wpa_state="))) sscanf(p,"wpa_state=%63s",wpa_state);
        if((p=strstr(st,"ssid="))) sscanf(p,"ssid=%127s",wpa_ssid);
        if((p=strstr(st,"bssid="))) sscanf(p,"bssid=%31s",wpa_bssid);
    }
    snprintf(out,outsz,
      "{\"hostname\":\"%s\",\"uptime\":%ld,\"loadavg\":\"%.40s\",\"mem_total_kb\":%ld,\"mem_free_kb\":%ld,\"mem_avail_kb\":%ld,"
      "\"br0_ip\":\"%s\",\"sta_ip\":\"%s\",\"usblan_ip\":\"%s\",\"sta_state\":\"%s\",\"sta_ssid\":\"%s\",\"sta_bssid\":\"%s\"}",
      host,uptime_s,loadavg,memtotal,memfree,memavailable,br0ip,staip,usblan_ip,wpa_state,wpa_ssid,wpa_bssid);
}
static void json_status(char *out, size_t outsz)
{
    char sys[1024]; json_system(sys,sizeof(sys));
    int adb_running=proc_running("adbd");
    int goahead_running=proc_running("/bin/goahead");
    int wss_running=proc_running("wss_client");
    snprintf(out,outsz,"{\"ok\":true,\"system\":%s,\"adb_usb\":%d,\"adb_running\":%d,\"ap_enabled\":%d,\"mobile_off\":%d,\"sta_enabled\":%d,\"bridge_mode\":%d,\"ip_forward\":%d,\"ap_ssid\":\"%s\",\"goahead\":%d,\"wss_running\":%d}",
        sys,g_cfg.adb_usb,adb_running,g_cfg.ap_enabled,g_cfg.mobile_off,g_cfg.sta_enabled,g_cfg.bridge_mode,g_cfg.ip_forward,g_cfg.ap_ssid,goahead_running,wss_running);
}

/* ---------------- HTTP 基础 ---------------- */
static const char *status_text(int code)
{
    switch(code){ case 200:return "OK"; case 204:return "No Content"; case 400:return "Bad Request"; case 401:return "Unauthorized"; case 403:return "Forbidden"; case 404:return "Not Found"; case 405:return "Method Not Allowed"; case 413:return "Payload Too Large"; case 429:return "Too Many Requests"; case 500:return "Internal Server Error"; default:return "OK"; }
}
static void send_resp(int fd, int code, const char *ctype, const char *extra_headers, const void *body, size_t len)
{
    char hdr[1024];
    int n=snprintf(hdr,sizeof(hdr),"HTTP/1.1 %d %s\r\nContent-Type: %s\r\nContent-Length: %zu\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\nReferrer-Policy: no-referrer\r\nConnection: close\r\n%s\r\n",code,status_text(code),ctype,len,extra_headers?extra_headers:"");
    send(fd,hdr,(size_t)n,0); if(len) send(fd,body,len,0);
}
static void send_json(int fd, int code, const char *json){ send_resp(fd,code,"application/json; charset=utf-8",NULL,json,strlen(json)); }
static void send_err(int fd, int code, const char *msg)
{
    char b[512],e[300]; json_escape(msg,e,sizeof(e)); snprintf(b,sizeof(b),"{\"ok\":false,\"error\":\"%s\"}",e); send_json(fd,code,b);
}

/* ---------------- 路由 ---------------- */
typedef struct {
    int fd;
    char method[8];
    char path[256];
    char query[512];
    char cookie[1024];
    char body[MAX_BODY+1];
    size_t body_len;
    char ip[48];
} req_t;

static int get_cookie(const req_t *r, const char *name, char *out, size_t outsz)
{
    char pat[96]; snprintf(pat,sizeof(pat),"%s=",name); const char *p=r->cookie; out[0]=0;
    while((p=strstr(p,pat))){ if(p==r->cookie || p[-1]==';' || p[-1]==' '){ p+=strlen(pat); size_t j=0; while(*p && *p!=';' && j+1<outsz) out[j++]=*p++; out[j]=0; return 1; } p++; }
    return 0;
}
static void url_decode(const char *in, char *out, size_t outsz)
{
    size_t j=0;
    for(const char *p=in; *p && j+1<outsz; p++){
        if(*p=='+') out[j++]=' ';
        else if(*p=='%' && p[1] && p[2]){ char h[3]={p[1],p[2],0}; out[j++]=(char)strtol(h,NULL,16); p+=2; }
        else out[j++]=*p;
    }
    out[j]=0;
}
/* 从 query 或 form body 中取字段 */
static int get_field(const req_t *r, const char *key, char *out, size_t outsz)
{
    const char *src=strstr(r->method,"POST")?r->body:r->query;
    out[0]=0;
    /* JSON body：{"password":"..."} 形式 */
    const char *b=r->body;
    while(*b==' '||*b=='\t'||*b=='\r'||*b=='\n') b++;
    if(strstr(r->method,"POST") && *b=='{'){
        char pat[96]; snprintf(pat,sizeof(pat),"\"%s\"",key); const char *p=strstr(b,pat);
        if(!p) return 0;
        p+=strlen(pat); while(*p==' '||*p=='\t'||*p=='\r'||*p=='\n') p++;
        if(*p!=':') return 0; p++; while(*p==' '||*p=='\t') p++;
        if(*p!='"') return 0; p++;
        size_t j=0;
        while(*p && *p!='"' && j+1<outsz){
            if(*p=='\\' && p[1]){ p++; char c=*p; if(c=='n') c='\n'; else if(c=='r') c='\r'; else if(c=='t') c='\t'; out[j++]=c; p++; }
            else out[j++]=*p++;
        }
        out[j]=0; return j>0 ? 1 : 0;
    }
    char pat[96]; snprintf(pat,sizeof(pat),"%s=",key); size_t pl=strlen(pat);
    const char *p=src;
    while(*p){ if(strncmp(p,pat,pl)==0){ const char *v=p+pl; size_t j=0; while(*v && *v!='&' && j+1<outsz) out[j++]=*v++; out[j]=0; char dec[512]; url_decode(out,dec,sizeof(dec)); snprintf(out,outsz,"%s",dec); return 1; } p=strchr(p,'&'); if(!p) break; p++; }
    return 0;
}

static void handle_login(req_t *r)
{
    char pw[256],user[128];
    if(!get_field(r,"password",pw,sizeof(pw))){ send_err(r->fd,400,"missing password"); return; }
    get_field(r,"username",user,sizeof(user));
    pthread_mutex_lock(&g_sess_mu); time_t now=time(NULL);
    if(g_lock_until>now){ pthread_mutex_unlock(&g_sess_mu); send_err(r->fd,429,"too many attempts, locked"); return; }
    pthread_mutex_unlock(&g_sess_mu);
    char h[65]; pass_hash(g_salt,pw,h);
    if(strcmp(h,g_hash)==0){
        char tok[65]; sess_create(tok);
        pthread_mutex_lock(&g_sess_mu); g_fails=0; pthread_mutex_unlock(&g_sess_mu);
        char ck[256]; snprintf(ck,sizeof(ck),"Set-Cookie: msid=%s; Path=/; HttpOnly; SameSite=Strict; Max-Age=28800\r\n",tok);
        char b[256]; snprintf(b,sizeof(b),"{\"ok\":true,\"token\":\"%s\"}",tok);
        send_resp(r->fd,200,"application/json; charset=utf-8",ck,b,strlen(b));
        logmsg("login ok from %s",r->ip);
    } else {
        pthread_mutex_lock(&g_sess_mu); g_fails++;
        if(g_fails>=5){ g_lock_until=now+60; g_fails=0; }
        pthread_mutex_unlock(&g_sess_mu);
        logmsg("login fail from %s",r->ip);
        send_err(r->fd,401,"invalid password");
    }
}
static void handle_logout(req_t *r)
{
    char tok[65]; if(get_cookie(r,"msid",tok,sizeof(tok))) sess_destroy(tok);
    send_resp(r->fd,200,"application/json; charset=utf-8","Set-Cookie: msid=; Path=/; HttpOnly; Max-Age=0\r\n","{\"ok\":true}",9);
}
static void handle_passwd(req_t *r)
{
    char old[256],nw[256];
    if(!get_field(r,"old",old,sizeof(old))||!get_field(r,"new",nw,sizeof(nw))){ send_err(r->fd,400,"missing fields"); return; }
    if(strlen(nw)<8){ send_err(r->fd,400,"new password too short (min 8)"); return; }
    char h[65]; pass_hash(g_salt,old,h);
    if(strcmp(h,g_hash)!=0){ send_err(r->fd,403,"old password wrong"); return; }
    char salt[33]; rand_hex(salt,8); snprintf(g_salt,sizeof(g_salt),"%s",salt); pass_hash(g_salt,nw,g_hash); cfg_save();
    char p[300]; snprintf(p,sizeof(p),"%s/initial_password",g_dir); unlink(p);
    send_resp(r->fd,200,"application/json; charset=utf-8",NULL,"{\"ok\":true}",11);
}
static void handle_status(req_t *r)
{
    char b[2048]; json_status(b,sizeof(b)); send_json(r->fd,200,b);
}
static void handle_scan(req_t *r)
{
    char b[16384]; wifi_scan_json(b,sizeof(b)); char o[16400]; snprintf(o,sizeof(o),"{\"ok\":true,\"results\":%s}",b); send_json(r->fd,200,o);
}
static void handle_settings_get(req_t *r)
{
    char b[2048]; snprintf(b,sizeof(b),"{\"ok\":true,\"adb_usb\":%d,\"ap_enabled\":%d,\"mobile_off\":%d,\"sta_enabled\":%d,\"bridge_mode\":%d,\"ip_forward\":%d,\"sta_ssid\":\"%s\",\"ap_ssid\":\"%s\"}",
        g_cfg.adb_usb,g_cfg.ap_enabled,g_cfg.mobile_off,g_cfg.sta_enabled,g_cfg.bridge_mode,g_cfg.ip_forward,g_cfg.sta_ssid,g_cfg.ap_ssid);
    send_json(r->fd,200,b);
}
static void handle_settings_post(req_t *r)
{
    char v[256]; int changed_adb=0,changed_ap=0,changed_mobile=0,changed_sta=0;
    int old_adb=g_cfg.adb_usb,old_ap=g_cfg.ap_enabled,old_mobile=g_cfg.mobile_off,old_sta=g_cfg.sta_enabled;
    if(get_field(r,"adb_usb",v,sizeof(v))){ g_cfg.adb_usb=atoi(v)?1:0; changed_adb=(g_cfg.adb_usb!=old_adb); }
    if(get_field(r,"ap_enabled",v,sizeof(v))){ g_cfg.ap_enabled=atoi(v)?1:0; changed_ap=(g_cfg.ap_enabled!=old_ap); }
    if(get_field(r,"mobile_off",v,sizeof(v))){ g_cfg.mobile_off=atoi(v)?1:0; changed_mobile=(g_cfg.mobile_off!=old_mobile); }
    if(get_field(r,"sta_enabled",v,sizeof(v))){ g_cfg.sta_enabled=atoi(v)?1:0; changed_sta=(g_cfg.sta_enabled!=old_sta); }
    if(get_field(r,"bridge_mode",v,sizeof(v))) g_cfg.bridge_mode=atoi(v)?1:0;
    if(get_field(r,"ip_forward",v,sizeof(v))) g_cfg.ip_forward=atoi(v)?1:0;
    if(get_field(r,"sta_ssid",v,sizeof(v))) snprintf(g_cfg.sta_ssid,sizeof(g_cfg.sta_ssid),"%s",v);
    if(get_field(r,"sta_psk",v,sizeof(v))) snprintf(g_cfg.sta_psk,sizeof(g_cfg.sta_psk),"%s",v);
    if(get_field(r,"ap_ssid",v,sizeof(v))) snprintf(g_cfg.ap_ssid,sizeof(g_cfg.ap_ssid),"%s",v);
    if(get_field(r,"ap_psk",v,sizeof(v))) snprintf(g_cfg.ap_psk,sizeof(g_cfg.ap_psk),"%s",v);
    msrv_cfg_save();
    if(changed_adb) adb_apply(g_cfg.adb_usb);
    if(changed_mobile) mobile_off_apply(g_cfg.mobile_off);
    if(changed_ap && g_cfg.ap_ssid[0] && g_cfg.ap_psk[0]) ap_cfg_write(g_cfg.ap_ssid,g_cfg.ap_psk);
    if(changed_sta){
        if(g_cfg.sta_enabled){ wifi_sta_start(); wifi_apply_bridge(); wifi_sta_dhcp(); }
        else wifi_sta_stop();
    }
    if(changed_ap){
        run_cmd(g_cfg.ap_enabled ? "ifconfig wlan0 up 2>/dev/null; /bin/hostapd -B /etc_rw/wifi/hostapd.conf 2>/dev/null" : "killall hostapd 2>/dev/null; ifconfig wlan0 down 2>/dev/null", NULL, 0, 4000);
    }
    handle_settings_get(r);
}
/* ---------------- WOL 魔术包 ---------------- */
static int normalize_mac(const char *in, unsigned char out[6], char txt[18])
{
    unsigned char b[6]; int n=0; const char *p=in;
    for(; *p && n<6; ){
        while(*p==':'||*p=='-'||*p==' ') p++;
        if(!p[0]||!p[1]) return -1;
        int h,l;
        char c0=p[0], c1=p[1];
        h = (c0>='0'&&c0<='9')?c0-'0':(c0>='a'&&c0<='f')?c0-'a'+10:(c0>='A'&&c0<='F')?c0-'A'+10:-1;
        l = (c1>='0'&&c1<='9')?c1-'0':(c1>='a'&&c1<='f')?c1-'a'+10:(c1>='A'&&c1<='F')?c1-'A'+10:-1;
        if(h<0||l<0) return -1;
        b[n++]=(unsigned char)((h<<4)|l); p+=2;
    }
    if(n!=6) return -1;
    for(; *p; p++) if(*p!=':'&&*p!='-'&&*p!=' ') return -1;
    memcpy(out,b,6);
    if(txt) snprintf(txt,18,"%02x:%02x:%02x:%02x:%02x:%02x",b[0],b[1],b[2],b[3],b[4],b[5]);
    return 0;
}
static int wol_send_iface(const char *ifname, const unsigned char mac[6], char *detail, size_t dsz)
{
    unsigned char pkt[102]; memset(pkt,0xFF,6);
    for(int i=0;i<16;i++) memcpy(pkt+6+i*6,mac,6);
    int fd=socket(AF_INET,SOCK_DGRAM,0); if(fd<0){ snprintf(detail,dsz,"socket fail"); return -1; }
    int one=1; setsockopt(fd,SOL_SOCKET,SO_BROADCAST,&one,sizeof(one));
    struct sockaddr_in bcast; memset(&bcast,0,sizeof(bcast)); bcast.sin_family=AF_INET; bcast.sin_port=htons(9); bcast.sin_addr.s_addr=htonl(INADDR_BROADCAST);
    int ctl=socket(AF_INET,SOCK_DGRAM,0);
    if(ctl>=0){
        struct ifreq ifr; memset(&ifr,0,sizeof(ifr)); snprintf(ifr.ifr_name,sizeof(ifr.ifr_name),"%s",ifname);
        if(ioctl(ctl,SIOCGIFADDR,&ifr)==0){
            struct in_addr ip=((struct sockaddr_in*)&ifr.ifr_addr)->sin_addr;
            if(ioctl(ctl,SIOCGIFNETMASK,&ifr)==0){
                struct in_addr mask=((struct sockaddr_in*)&ifr.ifr_addr)->sin_addr;
                bcast.sin_addr.s_addr=(ip.s_addr & mask.s_addr) | ~mask.s_addr;
            }
        } else { close(ctl); close(fd); snprintf(detail,dsz,"iface %s not found",ifname); return -1; }
        close(ctl);
    }
    int ok=0;
    for(int i=0;i<3;i++){ ssize_t n=sendto(fd,pkt,sizeof(pkt),0,(struct sockaddr*)&bcast,sizeof(bcast)); if(n==(ssize_t)sizeof(pkt)) ok++; usleep(50000); }
    close(fd);
    if(ok>0){ snprintf(detail,dsz,"sent on %s (%s)",ifname,inet_ntoa(bcast.sin_addr)); return 0; }
    snprintf(detail,dsz,"send on %s failed: %s",ifname,strerror(errno)); return -1;
}
static void handle_wake(req_t *r)
{
    char mac_in[64], mac_txt[18], detail[256]=""; unsigned char mac[6];
    if(!get_field(r,"mac",mac_in,sizeof(mac_in)) || normalize_mac(mac_in,mac,mac_txt)!=0){ send_err(r->fd,400,"invalid mac"); return; }
    /* 依次尝试 br0、wlan0-vxd、wlan0；任一接口成功即返回 200 */
    const char *ifs[] = {"br0","wlan0-vxd","wlan0",NULL}; int ok=0;
    for(int i=0; ifs[i]; i++){ if(wol_send_iface(ifs[i],mac,detail,sizeof(detail))==0){ ok=1; break; } }
    char b[400];
    if(ok) snprintf(b,sizeof(b),"{\"ok\":true,\"mac\":\"%s\",\"detail\":\"%s\"}",mac_txt,detail);
    else snprintf(b,sizeof(b),"{\"ok\":false,\"error\":\"no interface succeeded\",\"detail\":\"%s\"}",detail);
    send_json(r->fd,ok?200:502,b);
}

static void handle_shell(req_t *r)
{
    char cmd[4096];
    if(!get_field(r,"cmd",cmd,sizeof(cmd)) || !cmd[0]){ send_err(r->fd,400,"missing cmd"); return; }
    if(strlen(cmd)>4000){ send_err(r->fd,400,"cmd too long"); return; }
    char *out=malloc(SHELL_OUT_MAX+16); if(!out){ send_err(r->fd,500,"oom"); return; }
    pthread_mutex_lock(&g_op_mu);
    int rc=run_cmd(cmd,out,SHELL_OUT_MAX,SHELL_TIMEOUT_MS);
    pthread_mutex_unlock(&g_op_mu);
    char *esc=malloc(SHELL_OUT_MAX*2+64); if(!esc){ free(out); send_err(r->fd,500,"oom"); return; }
    json_escape(out,esc,SHELL_OUT_MAX*2+64);
    char *json=malloc(SHELL_OUT_MAX*2+256);
    snprintf(json,SHELL_OUT_MAX*2+256,"{\"ok\":true,\"rc\":%d,\"output\":\"%s\"}",rc,esc);
    send_json(r->fd,200,json);
    free(json); free(esc); free(out);
}
static void handle_wifi_sta(req_t *r)
{
    char act[32]; get_field(r,"action",act,sizeof(act));
    if(!strcmp(act,"connect")){
        char ssid[128],psk[128]; if(!get_field(r,"ssid",ssid,sizeof(ssid))||!ssid[0]){ send_err(r->fd,400,"missing ssid"); return; }
        get_field(r,"psk",psk,sizeof(psk));
        snprintf(g_cfg.sta_ssid,sizeof(g_cfg.sta_ssid),"%s",ssid); snprintf(g_cfg.sta_psk,sizeof(g_cfg.sta_psk),"%s",psk);
        g_cfg.sta_enabled=1; msrv_cfg_save();
        pthread_mutex_lock(&g_op_mu); wifi_sta_start(); wifi_apply_bridge(); wifi_sta_dhcp(); pthread_mutex_unlock(&g_op_mu);
        handle_status(r);
    } else if(!strcmp(act,"disconnect")){
        g_cfg.sta_enabled=0; msrv_cfg_save(); wifi_sta_stop(); handle_status(r);
    } else if(!strcmp(act,"reconnect")){
        pthread_mutex_lock(&g_op_mu); wifi_sta_stop(); wifi_sta_start(); wifi_apply_bridge(); wifi_sta_dhcp(); pthread_mutex_unlock(&g_op_mu);
        handle_status(r);
    } else send_err(r->fd,400,"unknown action");
}

/* ---------------- 前端页面（由 build 嵌入） ---------------- */
#include "web_assets.h"

/* ---------------- 请求处理线程 ---------------- */
static void *conn_thread(void *arg)
{
    int fd=(int)(intptr_t)arg;
    struct timeval tv={10,0}; setsockopt(fd,SOL_SOCKET,SO_RCVTIMEO,&tv,sizeof(tv)); setsockopt(fd,SOL_SOCKET,SO_SNDTIMEO,&tv,sizeof(tv));
    int one=1; setsockopt(fd,IPPROTO_TCP,TCP_NODELAY,&one,sizeof(one));
    char *buf=malloc(MAX_REQ+1); if(!buf){ close(fd); return NULL; }
    size_t len=0; ssize_t n; int hdr_end=-1;
    while(len<MAX_REQ){
        n=recv(fd,buf+len,MAX_REQ-len,0); if(n<=0) break; len+=(size_t)n; buf[len]=0;
        char *p=strstr(buf,"\r\n\r\n"); if(p){ hdr_end=(int)(p-buf)+4; break; }
    }
    if(hdr_end<0){ free(buf); close(fd); return NULL; }
    req_t *r=calloc(1,sizeof(req_t)); if(!r){ free(buf); close(fd); return NULL; }
    r->fd=fd;
    /* 解析请求行 */
    char *line_end=strstr(buf,"\r\n"); if(!line_end){ free(r); free(buf); close(fd); return NULL; }
    *line_end=0;
    sscanf(buf,"%7s %255s",r->method,r->path);
    char *q=strchr(r->path,'?'); if(q){ *q=0; snprintf(r->query,sizeof(r->query),"%s",q+1); }
    /* 头 */
    char *hp=line_end+2; char *cookie=NULL;
    while(hp<buf+hdr_end && *hp){
        char *e=strstr(hp,"\r\n"); if(!e||e==hp) break;
        *e=0;
        if(!strncasecmp(hp,"Cookie:",7)) cookie=hp+7;
        else if(!strncasecmp(hp,"Content-Length:",15)) r->body_len=(size_t)atol(hp+15);
        hp=e+2;
    }
    if(cookie){ while(*cookie==' ') cookie++; snprintf(r->cookie,sizeof(r->cookie),"%s",cookie); }
    if(r->body_len>MAX_BODY){ send_err(fd,413,"body too large"); free(r); free(buf); close(fd); return NULL; }
    /* 读 body */
    size_t have=(size_t)(buf+len-(buf+hdr_end)); if(have>r->body_len) have=r->body_len;
    if(have) memcpy(r->body,buf+hdr_end,have);
    while(have<r->body_len){ n=recv(fd,r->body+have,r->body_len-have,0); if(n<=0) break; have+=(size_t)n; }
    r->body[r->body_len]=0;
    struct sockaddr_in peer; socklen_t pl=sizeof(peer); if(getpeername(fd,(struct sockaddr*)&peer,&pl)==0) inet_ntop(AF_INET,&peer.sin_addr,r->ip,sizeof(r->ip));
    /* 路由 */
    const char *p=r->path;
    if(!strcmp(p,"/") || !strcmp(p,"/index.html")){
        if(!strcmp(r->method,"GET")||!strcmp(r->method,"HEAD")) send_resp(fd,200,"text/html; charset=utf-8","Content-Security-Policy: default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'\r\n",INDEX_HTML,INDEX_HTML_LEN);
        else send_err(fd,405,"method not allowed");
    }
    else if(!strcmp(p,"/api/login") && !strcmp(r->method,"POST")) handle_login(r);
    else if(!strcmp(p,"/api/logout") && !strcmp(r->method,"POST")) handle_logout(r);
    else if(!strcmp(p,"/api/ping")) send_json(fd,200,"{\"ok\":true}");
    else {
        /* 需要登录的 API */
        char tok[65]; int ok=0;
        if(get_cookie(r,"msid",tok,sizeof(tok)) && sess_valid(tok)) ok=1;
        if(!ok){ char auth[256]; if(get_field(r,"token",auth,sizeof(auth)) && sess_valid(auth)) ok=1; }
        if(!ok){ send_err(fd,401,"unauthorized"); }
        else if(!strcmp(p,"/api/status") && !strcmp(r->method,"GET")) handle_status(r);
        else if(!strcmp(p,"/api/scan") && !strcmp(r->method,"GET")) handle_scan(r);
        else if(!strcmp(p,"/api/settings") && !strcmp(r->method,"GET")) handle_settings_get(r);
        else if(!strcmp(p,"/api/settings") && !strcmp(r->method,"POST")) handle_settings_post(r);
        else if(!strcmp(p,"/api/shell") && !strcmp(r->method,"POST")) handle_shell(r);
        else if(!strcmp(p,"/api/passwd") && !strcmp(r->method,"POST")) handle_passwd(r);
        else if(!strcmp(p,"/api/wake") && !strcmp(r->method,"POST")) handle_wake(r);
        else if(!strcmp(p,"/api/wifi/sta") && !strcmp(r->method,"POST")) handle_wifi_sta(r);
        else if(!strcmp(p,"/api/adb") && !strcmp(r->method,"POST")){
            char v[16]; get_field(r,"on",v,sizeof(v)); g_cfg.adb_usb=atoi(v)?1:0; msrv_cfg_save(); adb_apply(g_cfg.adb_usb); handle_status(r);
        }
        else if(!strcmp(p,"/api/mobile") && !strcmp(r->method,"POST")){
            char v[16]; get_field(r,"off",v,sizeof(v)); g_cfg.mobile_off=atoi(v)?1:0; msrv_cfg_save(); mobile_off_apply(g_cfg.mobile_off); handle_status(r);
        }
        else if(!strcmp(p,"/api/ap") && !strcmp(r->method,"POST")){
            char v[16]; get_field(r,"on",v,sizeof(v)); g_cfg.ap_enabled=atoi(v)?1:0; msrv_cfg_save();
            run_cmd(g_cfg.ap_enabled ? "ifconfig wlan0 up 2>/dev/null; /bin/hostapd -B /etc_rw/wifi/hostapd.conf 2>/dev/null" : "killall hostapd 2>/dev/null; ifconfig wlan0 down 2>/dev/null", NULL, 0, 4000);
            handle_status(r);
        }
        else if(!strcmp(p,"/api/ap/config") && !strcmp(r->method,"POST")){
            char ssid[128],psk[128]; if(!get_field(r,"ssid",ssid,sizeof(ssid))||!get_field(r,"psk",psk,sizeof(psk))){ send_err(fd,400,"missing ssid/psk"); }
            else if(strlen(ssid)<1||strlen(ssid)>32||strlen(psk)<8||strlen(psk)>63){ send_err(fd,400,"invalid ssid/psk length"); }
            else {
                if(ap_cfg_write(ssid,psk)!=0) send_err(fd,500,"write hostapd.conf failed");
                else {
                    snprintf(g_cfg.ap_ssid,sizeof(g_cfg.ap_ssid),"%s",ssid); snprintf(g_cfg.ap_psk,sizeof(g_cfg.ap_psk),"%s",psk); msrv_cfg_save();
                    run_cmd("killall hostapd 2>/dev/null; sleep 1; ifconfig wlan0 up 2>/dev/null; /bin/hostapd -B /etc_rw/wifi/hostapd.conf 2>/dev/null", NULL, 0, 5000);
                    handle_status(r);
                }
            }
        }
        else send_err(fd,404,"not found");
    }
    free(r); free(buf); close(fd); return NULL;
}

/* ---------------- main ---------------- */
static void on_sig(int sig){(void)sig; g_stop=1;}
int main(int argc, char **argv)
{
    int daemonize=0;
    for(int i=1;i<argc;i++){
        if(!strcmp(argv[i],"-d")) daemonize=1;
        else if(!strcmp(argv[i],"-p") && i+1<argc) g_port=atoi(argv[++i]);
        else if(!strcmp(argv[i],"--dir") && i+1<argc) snprintf(g_dir,sizeof(g_dir),"%s",argv[++i]);
        else if(!strcmp(argv[i],"-h")){ printf("usage: %s [-d] [-p port] [--dir dir]\n",argv[0]); return 0; }
    }
    if(daemonize && daemon(0,0)!=0) return 1;
    signal(SIGPIPE,SIG_IGN); signal(SIGTERM,on_sig); signal(SIGINT,on_sig);
    mkdir(g_dir,0700);
    pass_init_if_needed();
    msrv_cfg_load();
    ap_cfg_read_current();
    logmsg("msvd starting port=%d dir=%s",g_port,g_dir);
    /* 应用初始状态 */
    if(g_cfg.mobile_off) mobile_off_apply(1);
    if(g_cfg.adb_usb) adb_apply(1);
    int srv=socket(AF_INET,SOCK_STREAM,0); if(srv<0){ logmsg("socket fail"); return 1; }
    int one=1; setsockopt(srv,SOL_SOCKET,SO_REUSEADDR,&one,sizeof(one));
    struct sockaddr_in sa; memset(&sa,0,sizeof(sa)); sa.sin_family=AF_INET; sa.sin_port=htons((uint16_t)g_port); sa.sin_addr.s_addr=htonl(INADDR_ANY);
    if(bind(srv,(struct sockaddr*)&sa,sizeof(sa))!=0 || listen(srv,16)!=0){ logmsg("bind/listen %d fail: %s",g_port,strerror(errno)); return 1; }
    logmsg("listening on %d",g_port);
    while(!g_stop){
        struct pollfd p={srv,POLLIN,0}; int pr=poll(&p,1,500); if(pr<=0) continue;
        int c=accept(srv,NULL,NULL); if(c<0) continue;
        pthread_t th; pthread_attr_t at; pthread_attr_init(&at); pthread_attr_setdetachstate(&at,PTHREAD_CREATE_DETACHED); pthread_attr_setstacksize(&at,64*1024);
        if(pthread_create(&th,&at,conn_thread,(void*)(intptr_t)c)!=0){ close(c); }
        pthread_attr_destroy(&at);
    }
    close(srv); logmsg("msvd stop"); return 0;
}
