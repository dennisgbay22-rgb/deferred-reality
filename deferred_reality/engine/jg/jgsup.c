/* jgsup: the metadata supervisor's per-action handler in C (Manuscript 16, second pass). Same contract as
   supervisor.py's Sup: for every trapped path-based metadata call it reads the path once from the action's memory,
   resolves it itself in the action's mount namespace with the action's credentials, performs the call on the
   descriptor it resolved, writes the result back, maps owner ids through the action's uid_map/gid_map, and logs
   "M <resolved path>" (and, for a missing name, the directory it was looked up in). Started by the resident
   supervisor:  jgsup LISTENER_FD LOGFILE   (host PID namespace; /proc is the host's procfs)                       */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#include <poll.h>
#include <sched.h>
#include <sys/ioctl.h>
#include <sys/syscall.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <linux/seccomp.h>
#include <linux/capability.h>
#include <grp.h>
#include <stdint.h>
#include <sys/file.h>
#include <sys/socket.h>
#include <linux/fs.h>
#include <linux/landlock.h>
#include <linux/openat2.h>
#include <sys/un.h>
#include <sys/prctl.h>
#include <dirent.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#define NOREPLY (-1000000L)
#define CONTINUE (-1000001L)
static FILE*lg; static int procfd, entered, nmap_u, nmap_g; static long umap[16][3], gmap[16][3]; static pid_t me;
static int readmaps(pid_t pid,const char*name,long m[16][3]){
  char p[64],b[1024]; snprintf(p,sizeof p,"%d/%s",pid,name); int fd=openat(procfd,p,O_RDONLY); if(fd<0)return -1;
  int n=read(fd,b,sizeof b-1); close(fd); if(n<0)return -1; b[n]=0; int k=0; char*s=b;
  while(k<16&&sscanf(s,"%ld %ld %ld",&m[k][0],&m[k][1],&m[k][2])==3){k++; s=strchr(s,'\n'); if(!s)break; s++;}
  if(k==1&&m[0][0]==0&&m[0][1]==0&&m[0][2]==4294967295L)return 0;
  return k;
}
static unsigned mapid(long m[16][3],int n,unsigned x){ if(!n)return x; for(int i=0;i<n;i++) if(x>=m[i][1]&&x<m[i][1]+m[i][2]) return m[i][0]+(x-m[i][1]); return 65534; }
static int field(pid_t pid,const char*key,long v[4]){
  char p[64],b[4096]; snprintf(p,sizeof p,"%d/status",pid); int fd=openat(procfd,p,O_RDONLY); if(fd<0)return -1;
  int n=read(fd,b,sizeof b-1); close(fd); b[n>0?n:0]=0; char*s=strstr(b,key); if(!s)return -1;
  s+=strlen(key); int k=0; while(k<4&&sscanf(s,"%ld",&v[k])==1){k++; while(*s&&*s!='\t'&&*s!='\n')s++; if(*s!='\t')break; s++;} return k;
}
static int enter(pid_t pid){
  long u[4],g[4]; if(field(pid,"\nUid:\t",u)<3||field(pid,"\nGid:\t",g)<3)return -1;
  nmap_u=readmaps(pid,"uid_map",umap); nmap_g=readmaps(pid,"gid_map",gmap); if(nmap_u<0)nmap_u=0; if(nmap_g<0)nmap_g=0;
  char p[64]; snprintf(p,sizeof p,"%d/ns/mnt",pid); int fd=openat(procfd,p,O_RDONLY); if(fd<0||setns(fd,CLONE_NEWNS))return -1; close(fd);
  gid_t gr[1]={(gid_t)g[0]}; setgroups(1,gr);
  if(setresgid(g[0],g[1],g[2])||setresuid(u[0],u[1],u[2]))return -1;
  struct __user_cap_header_struct h={_LINUX_CAPABILITY_VERSION_3,0}; struct __user_cap_data_struct d[2]; memset(d,0,sizeof d);
  if(syscall(SYS_capset,&h,d))return -1;
  entered=1; return 0;
}
static int rdpath(pid_t pid,unsigned long addr,char*out,size_t n){
  struct iovec l={out,n-1},r={(void*)addr,n-1}; ssize_t k=process_vm_readv(pid,&l,1,&r,1,0);
  if(k<=0){ /* the string may end just before an unmapped page: read page by page */
    size_t got=0; while(got<n-1){ size_t chunk=4096-((addr+got)&4095); if(chunk>n-1-got)chunk=n-1-got;
      struct iovec a={out+got,chunk},b={(void*)(addr+got),chunk}; ssize_t m=process_vm_readv(pid,&a,1,&b,1,0); if(m<=0)break; got+=m;
      if(memchr(out+got-m,0,m))break; } k=got; }
  if(k<=0)return -EFAULT; out[k]=0; if(!memchr(out,0,k)&&(size_t)k>=n-1)return -ENAMETOOLONG; return 0;
}
static void nsids(pid_t pid,long*tg,long*tid){ long v[4]; int k=field(pid,"\nNStgid:\t",v); *tg=k>0?v[k-1]:pid; k=field(pid,"\nNSpid:\t",v); *tid=k>0?v[k-1]:pid; }
static int resolve(pid_t pid,int dirfd,const char*path,int nofollow,int empty){
  char p[64]; if(dirfd==AT_FDCWD)snprintf(p,sizeof p,"%d/cwd",pid); else snprintf(p,sizeof p,"%d/fd/%d",pid,dirfd);
  int base=openat(procfd,p,O_PATH|O_CLOEXEC); if(base<0)return -errno;
  if(!path[0]){ if(!empty){close(base);return -ENOENT;} return base; }
  int fd=openat(base,path,O_PATH|O_CLOEXEC|(nofollow?O_NOFOLLOW:0)); int e=errno; close(base); return fd<0?-e:fd;
}
static void logfd(int fd){ char p[64],t[4096]; snprintf(p,sizeof p,"%d/fd/%d",me,fd); ssize_t n=readlinkat(procfd,p,t,sizeof t-1); if(n>0){t[n]=0; fprintf(lg,"M %s\n",t);} }
/* Manuscript 17, reflex tier: calls that could change a file are trapped. The name's parent directory is resolved in
   the action's root; inside the private /tmp or /dev the call continues (the kernel then performs it, under Landlock and
   the read-only root); anywhere else it is refused with EROFS and logged "W <path>", which sends the action to the
   full tier. Continuing is safe even if the action rewrites the path after this check: the kernel still refuses every
   write outside the scratch mounts. */
static int scratch(const char*p){ return !strcmp(p,"/tmp")||!strncmp(p,"/tmp/",5)||!strcmp(p,"/dev")||!strncmp(p,"/dev/",5); }
static int parent_in_scratch(pid_t pid,int dfd,const char*path,char*shown,size_t ns){
  char d[4200]; snprintf(d,sizeof d,"%s",path); size_t L=strlen(d); while(L>1&&d[L-1]=='/')d[--L]=0;
  char*sl=strrchr(d,'/'); if(sl){ if(sl==d)sl[1]=0; else *sl=0; } else strcpy(d,".");
  snprintf(shown,ns,"%s",path); int fd=resolve(pid,dfd,d,0,0); if(fd<0)return 0;
  char p[64],t[4200]; snprintf(p,sizeof p,"%d/fd/%d",me,fd); ssize_t n=readlinkat(procfd,p,t,sizeof t-1); close(fd);
  if(n<=0)return 0; t[n]=0; const char*b=strrchr(path,'/'); snprintf(shown,ns,"%s/%s",strcmp(t,"/")?t:"",b?b+1:path); return scratch(t);
}
static long handle_write(struct seccomp_notif*q,int lis){
  pid_t pid=q->pid; unsigned long*a=(unsigned long*)q->data.args; int nr=q->data.nr; long d[2]={AT_FDCWD,AT_FDCWD}; unsigned long pa[2]={0,0}; int k=1;
  switch(nr){
    case 2: case 85: case 76: case 83: case 84: case 87: case 90: case 92: case 94: case 133: case 132: case 235:
    case 188: case 189: case 197: case 198: pa[0]=a[0]; break;                                  /* open creat truncate mkdir rmdir unlink chmod chown lchown mknod utime(s) xattrs */
    case 257: case 437: case 258: case 263: case 268: case 452: case 260: case 259: case 280: case 261:
      d[0]=(int)a[0]; pa[0]=a[1]; if(!pa[0])return CONTINUE; break;                             /* *at forms; a NULL path acts on a descriptor */
    case 82: pa[0]=a[0]; pa[1]=a[1]; k=2; break;                                               /* rename */
    case 264: case 316: d[0]=(int)a[0]; pa[0]=a[1]; d[1]=(int)a[2]; pa[1]=a[3]; k=2; break;    /* renameat, renameat2 */
    case 86: pa[0]=a[1]; break;                                                                /* link: the new name */
    case 265: d[0]=(int)a[2]; pa[0]=a[3]; break;                                               /* linkat */
    case 88: pa[0]=a[1]; break;                                                                /* symlink: the link's name */
    case 266: d[0]=(int)a[1]; pa[0]=a[2]; break;                                               /* symlinkat */
    default: return -ENOSYS;
  }
  if(nr==437){ unsigned long long fl=0; struct iovec l={&fl,8},r={(void*)a[2],8};              /* openat2: flags are in struct open_how */
    if(process_vm_readv(pid,&l,1,&r,1,0)==8&&!(fl&(0x1|0x2|0x40|0x200|0x400|0x400000)))return CONTINUE; }
  int ok=1;
  for(int i=0;i<k;i++){ static char path[4200],shown[4300]; int r=rdpath(pid,pa[i],path,4097); if(r)return r;
    if(ioctl(lis,SECCOMP_IOCTL_NOTIF_ID_VALID,&q->id))return NOREPLY;
    if(!parent_in_scratch(pid,(int)d[i],path,shown,sizeof shown)){ ok=0; fprintf(lg,"W %s\n",shown); } }
  return ok?CONTINUE:-EROFS;
}

/* ---------------------------------------------------------------- Manuscript 25: S16, the order of a directory listing
   overlayfs lists the lowest layer's names first and each higher layer's own names after them, so a shadow's committed
   names came last and together, where reality (ext4) has them among the others in hash order. Every getdents call on a
   workspace directory, in every world, is answered here. The names are the view's own (read through a fresh open of the
   directory the action opened); their order is the one the workspace's own file system gives that set of names, read
   from a placeholder directory on that file system holding exactly those names. A helper keeps the placeholders: it is
   forked before this process enters the action's namespace and keeps the gate's credentials and the host's mounts. The
   descriptor's offset is the action's own (pidfd_getfd shares its open file), so telldir, seekdir and rewinddir work. */
#ifndef SYS_pidfd_open
#define SYS_pidfd_open 434
#endif
#ifndef SYS_pidfd_getfd
#define SYS_pidfd_getfd 438
#endif
#define EXT4_INDEX_FL 0x00001000
struct ld64{ uint64_t d_ino; int64_t d_off; unsigned short d_reclen; unsigned char d_type; char d_name[]; };
struct dent{ unsigned long long ino; unsigned char type; char*name; };
static char order_ws[4200]; static int order_sock=-1; static long order_calls, order_native;
static int wr_all(int fd,const void*b,size_t n){ const char*p=b; while(n){ ssize_t k=write(fd,p,n); if(k<0){ if(errno==EINTR)continue; return -1; } p+=k; n-=k; } return 0; }
static int rd_all(int fd,void*b,size_t n){ char*p=b; while(n){ ssize_t k=read(fd,p,n); if(k<0){ if(errno==EINTR)continue; return -1; } if(!k)return -1; p+=k; n-=k; } return 0; }
static int send_msg(int s,const char*b,uint32_t n){ return (wr_all(s,&n,4)||wr_all(s,b,n))?-1:0; }
static char*recv_msg(int s,uint32_t*n){ if(rd_all(s,n,4))return NULL; if(*n>(64u<<20))return NULL; char*b=malloc(*n+1); if(!b)return NULL; if(rd_all(s,b,*n)){free(b);return NULL;} b[*n]=0; return b; }
static void dents_free(struct dent*v,int n){ for(int i=0;i<n;i++)free(v[i].name); free(v); }
/* every entry of a directory, in the order its file system returns them, through a fresh open file description */
static int list_dir(int dfd,struct dent**out,int*cnt){
  int fd=openat(dfd,".",O_RDONLY|O_DIRECTORY|O_CLOEXEC); if(fd<0)return -errno;
  size_t cap=64; int n=0; struct dent*v=malloc(cap*sizeof*v); char*buf=malloc(1<<16); long k;
  while((k=syscall(SYS_getdents64,fd,buf,1<<16))>0){
    for(long off=0;off<k;){ struct ld64*d=(struct ld64*)(buf+off);
      if((size_t)n==cap){ cap*=2; v=realloc(v,cap*sizeof*v); }
      v[n].ino=d->d_ino; v[n].type=d->d_type; v[n].name=strdup(d->d_name); n++; off+=d->d_reclen; } }
  int e=k<0?-errno:0; free(buf); close(fd);
  if(e){ dents_free(v,n); return e; }
  *out=v; *cnt=n; return 0;
}
static int cmpstr(const void*a,const void*b){ return strcmp(*(char*const*)a,*(char*const*)b); }
static int cmpdent(const void*a,const void*b){ return strcmp(((const struct dent*)a)->name,((const struct dent*)b)->name); }
static int dir_flags(int fd){ int f=0; return ioctl(fd,FS_IOC_GETFLAGS,&f)?-1:f; }
static unsigned long long fnv1a(const char*s){ unsigned long long h=1469598103934665603ULL; for(;*s;s++){ h^=(unsigned char)*s; h*=1099511628211ULL; } return h; }
static int dot(const char*s){ return !strcmp(s,".")||!strcmp(s,".."); }
static void clear_dir(int d){ struct dent*v; int n; if(list_dir(d,&v,&n))return; for(int i=0;i<n;i++) if(!dot(v[i].name)) unlinkat(d,v[i].name,0); dents_free(v,n); }
/* the helper: one request is "rel\0name\0name\0..."; the reply is every name of the placeholder directory, . and ..
   included, in the order the file system lists them (empty if it could not be made) */
static void order_helper(int s,int root,int wsfd){
  for(;;){
    uint32_t len; char*b=recv_msg(s,&len); if(!b)_exit(0);
    const char*rel=b; char*end=b+len; char*p=b+strlen(rel)+1; int nw=0,cw=64; char**want=malloc(cw*sizeof(char*));
    while(p<end){ if(nw==cw){ cw*=2; want=realloc(want,cw*sizeof(char*)); } if(!dot(p)) want[nw++]=p; p+=strlen(p)+1; }
    qsort(want,nw,sizeof(char*),cmpstr);
    char dn[40]; snprintf(dn,sizeof dn,"d-%016llx",fnv1a(rel)); char*reply=NULL; size_t rl=0;
    flock(root,LOCK_EX);
    mkdirat(root,dn,0700); int d=openat(root,dn,O_RDONLY|O_DIRECTORY|O_CLOEXEC), want_idx=0;
    if(d>=0){
      int rf=*rel?openat(wsfd,rel,O_RDONLY|O_DIRECTORY|O_CLOEXEC|O_NOFOLLOW):openat(wsfd,".",O_RDONLY|O_DIRECTORY|O_CLOEXEC);
      if(rf>=0){ int f=dir_flags(rf); want_idx=f>0&&(f&EXT4_INDEX_FL); close(rf); }
      int have=dir_flags(d);
      if(have>0&&(have&EXT4_INDEX_FL)&&!want_idx){        /* ext4 never drops an index: start a fresh directory */
        clear_dir(d); close(d); char old[80]; snprintf(old,sizeof old,"%s.old.%d",dn,(int)getpid());
        renameat(root,dn,root,old); unlinkat(root,old,AT_REMOVEDIR); mkdirat(root,dn,0700); d=openat(root,dn,O_RDONLY|O_DIRECTORY|O_CLOEXEC);
      }
    }
    if(d>=0){
      struct dent*cur; int nc;
      if(!list_dir(d,&cur,&nc)){
        char**have=malloc((nc+1)*sizeof(char*)); int nh=0; for(int i=0;i<nc;i++) if(!dot(cur[i].name)) have[nh++]=cur[i].name;
        qsort(have,nh,sizeof(char*),cmpstr);
        int i=0,j=0;
        while(i<nw||j<nh){
          int c=i>=nw?1:j>=nh?-1:strcmp(want[i],have[j]);
          if(c<0){ int f=openat(d,want[i],O_WRONLY|O_CREAT|O_EXCL|O_CLOEXEC|O_NOFOLLOW,0600); if(f>=0)close(f); i++; }
          else if(c>0){ unlinkat(d,have[j],0); j++; }
          else { i++; j++; }
        }
        free(have); dents_free(cur,nc);
        if(want_idx&&!((unsigned)dir_flags(d)&EXT4_INDEX_FL)){   /* reality's directory is indexed: so is this one */
          char fn[300]; int k;
          for(k=0;k<1024&&dir_flags(d)>=0&&!(dir_flags(d)&EXT4_INDEX_FL);k++){ snprintf(fn,sizeof fn,".jg-fill-%04d-%0200d",k,0); int f=openat(d,fn,O_WRONLY|O_CREAT|O_EXCL|O_CLOEXEC,0600); if(f>=0)close(f); }
          for(int x=0;x<k;x++){ snprintf(fn,sizeof fn,".jg-fill-%04d-%0200d",x,0); unlinkat(d,fn,0); }
        }
        struct dent*ord; int no;
        if(!list_dir(d,&ord,&no)){
          for(int x=0;x<no;x++) rl+=strlen(ord[x].name)+1;
          reply=malloc(rl+1); char*w=reply; for(int x=0;x<no;x++){ size_t l=strlen(ord[x].name)+1; memcpy(w,ord[x].name,l); w+=l; }
          dents_free(ord,no);
        }
      }
      close(d);
    }
    flock(root,LOCK_UN);
    if(send_msg(s,reply?reply:"",reply?(uint32_t)rl:0))_exit(0);
    free(reply); free(want); free(b);
  }
}
/* start the helper for this action if the gate asked for listing order (a sidecar file beside the log: ws, then root) */
static void order_start(const char*log){
  char p[4300],b[8600]; snprintf(p,sizeof p,"%s.order",log); int f=open(p,O_RDONLY|O_CLOEXEC); if(f<0)return;
  ssize_t n=read(f,b,sizeof b-1); close(f); if(n<=0)return; b[n]=0;
  char*ws=b,*nl=strchr(b,'\n'); if(!nl)return; *nl=0; char*root=nl+1; nl=strchr(root,'\n'); if(nl)*nl=0;
  int rfd=open(root,O_RDONLY|O_DIRECTORY|O_CLOEXEC), wfd=open(ws,O_RDONLY|O_DIRECTORY|O_CLOEXEC); if(rfd<0||wfd<0)return;
  int sv[2]; if(socketpair(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC,0,sv))return;
  pid_t c=fork(); if(c<0)return;
  if(c==0){ close(sv[0]); order_helper(sv[1],rfd,wfd); _exit(0); }
  close(sv[1]); close(rfd); close(wfd); order_sock=sv[0]; snprintf(order_ws,sizeof order_ws,"%s",ws);
}
static struct { pid_t pid; int fd; dev_t dev; ino_t ino; int n; struct dent*v; } dc={0,-1,0,0,0,NULL};
static long handle_getdents(struct seccomp_notif*q,int lis){
  int nr=q->data.nr; if(order_sock<0){ order_native++; return CONTINUE; }
  pid_t pid=q->pid; int fd=(int)q->data.args[0]; unsigned long ubuf=q->data.args[1]; unsigned long count=(unsigned)q->data.args[2];
  char p[64],t[4200]; snprintf(p,sizeof p,"%d/fd/%d",pid,fd); ssize_t L=readlinkat(procfd,p,t,sizeof t-1);
  if(L<=0){ order_native++; return CONTINUE; }                       /* no such descriptor: the kernel's own answer */
  t[L]=0; size_t wl=strlen(order_ws);
  if(strncmp(t,order_ws,wl)||(t[wl]&&t[wl]!='/')){ order_native++; return CONTINUE; }
  int pfd=syscall(SYS_pidfd_open,pid,0); if(pfd<0){ order_native++; return CONTINUE; }
  if(ioctl(lis,SECCOMP_IOCTL_NOTIF_ID_VALID,&q->id)){ close(pfd); return NOREPLY; }
  int dfd=syscall(SYS_pidfd_getfd,pfd,fd,0); close(pfd); if(dfd<0){ order_native++; return CONTINUE; }
  int fl=fcntl(dfd,F_GETFL); struct stat sb;
  if(fl<0||(fl&O_PATH)||fstat(dfd,&sb)){ close(dfd); return -EBADF; }
  if(!S_ISDIR(sb.st_mode)){ close(dfd); return -ENOTDIR; }
  off_t pos=lseek(dfd,0,SEEK_CUR); if(pos<0)pos=0;
  if(pos==0||!(dc.pid==pid&&dc.fd==fd&&dc.dev==sb.st_dev&&dc.ino==sb.st_ino&&dc.v)){
    struct dent*v; int n; int e=list_dir(dfd,&v,&n); if(e){ close(dfd); return e; }
    const char*rel=t[wl]?t+wl+1:""; size_t need=strlen(rel)+1;
    for(int i=0;i<n;i++) if(!dot(v[i].name)) need+=strlen(v[i].name)+1;
    char*m=malloc(need),*w=m; strcpy(w,rel); w+=strlen(rel)+1;
    for(int i=0;i<n;i++) if(!dot(v[i].name)){ size_t l=strlen(v[i].name)+1; memcpy(w,v[i].name,l); w+=l; }
    uint32_t rl=0; char*r=NULL; if(!send_msg(order_sock,m,(uint32_t)need)) r=recv_msg(order_sock,&rl); free(m);
    if(r&&rl){
      qsort(v,n,sizeof*v,cmpdent); struct dent*o=malloc((n?n:1)*sizeof*o); char*used=calloc(n?n:1,1); int k=0;
      for(char*x=r;x<r+rl;x+=strlen(x)+1){ struct dent key={0,0,x}; struct dent*f=bsearch(&key,v,n,sizeof*v,cmpdent); if(f&&!used[f-v]){ used[f-v]=1; o[k++]=*f; } }
      for(int i=0;i<n;i++) if(!used[i]) o[k++]=v[i];
      free(v); free(used); v=o; order_calls++;
    } else order_native++;
    free(r);
    if(dc.v)dents_free(dc.v,dc.n); dc.pid=pid; dc.fd=fd; dc.dev=sb.st_dev; dc.ino=sb.st_ino; dc.n=n; dc.v=v;
  }
  long idx=pos>dc.n?dc.n:pos, i=idx; size_t cap=count>(1u<<20)?(1u<<20):count, used=0; char*out=malloc(cap?cap:1);
  for(;i<dc.n;i++){
    size_t nl=strlen(dc.v[i].name);
    if(nr==217){ size_t rec=(19+nl+1+7)&~7UL; if(used+rec>cap)break; struct ld64*d=(struct ld64*)(out+used); memset(d,0,rec);
      d->d_ino=dc.v[i].ino; d->d_off=i+1; d->d_reclen=rec; d->d_type=dc.v[i].type; memcpy(d->d_name,dc.v[i].name,nl+1); used+=rec; }
    else { size_t rec=(18+nl+2+7)&~7UL; if(used+rec>cap)break; char*d=out+used; memset(d,0,rec);
      unsigned long ino=dc.v[i].ino, off=i+1; unsigned short rc_=rec; memcpy(d,&ino,8); memcpy(d+8,&off,8); memcpy(d+16,&rc_,2); memcpy(d+18,dc.v[i].name,nl+1); d[rec-1]=dc.v[i].type; used+=rec; }
  }
  long r;
  if(i==idx&&idx<dc.n) r=-EINVAL;                                     /* the buffer cannot hold one entry */
  else if(used&&({ struct iovec l={out,used},rv={(void*)ubuf,used}; process_vm_writev(pid,&l,1,&rv,1,0)!=(ssize_t)used; })) r=-EFAULT;
  else { if(i!=idx) lseek(dfd,i,SEEK_SET); r=used; }
  free(out); close(dfd); return r;
}
/* Manuscript 25 (S18's residue): files a shadow keeps from a run that aborted in its world are the mirror's own inodes,
   linked into its layer; the link moved their change time, which reality (where the run aborted) never moved. For the
   paths listed in <log>.ident, while the file still has the recorded birth time, the change time reported is the one
   recorded before the link. */
static int nident; static char**ident_path; static long long*ident_b,*ident_c;
static void ident_load(const char*log){
  char p[4300]; snprintf(p,sizeof p,"%s.ident",log); FILE*f=fopen(p,"r"); if(!f)return; char line[8400];
  while(fgets(line,sizeof line,f)){ char*t1=strchr(line,'\t'); if(!t1)continue; *t1=0; long long bs,bn,cs,cn;
    if(sscanf(t1+1,"%lld\t%lld\t%lld\t%lld",&bs,&bn,&cs,&cn)!=4)continue;
    ident_path=realloc(ident_path,(nident+1)*sizeof(char*)); ident_b=realloc(ident_b,(nident+1)*sizeof(long long)); ident_c=realloc(ident_c,(nident+1)*sizeof(long long));
    ident_path[nident]=strdup(line); ident_b[nident]=bs*1000000000LL+bn; ident_c[nident]=cs*1000000000LL+cn; nident++; }
  fclose(f);
}
/* the recorded change time (ns) for the object behind fd, or -1 */
static long long ident_ctime(int fd){
  if(!nident)return -1; char p[64],t[4200]; snprintf(p,sizeof p,"%d/fd/%d",me,fd); ssize_t n=readlinkat(procfd,p,t,sizeof t-1); if(n<=0)return -1; t[n]=0;
  for(int i=0;i<nident;i++) if(!strcmp(ident_path[i],t)){ struct statx x; if(statx(fd,"",AT_EMPTY_PATH,STATX_BTIME,&x))return -1;
    if(!(x.stx_mask&STATX_BTIME)||x.stx_btime.tv_sec*1000000000LL+x.stx_btime.tv_nsec!=ident_b[i])return -1; return ident_c[i]; }
  return -1;
}
/* ---------------------------------------------------------------- Manuscript 25: the unprivileged tracer
   Without root there is no eBPF, and Manuscript 21's rootless backend traced opens and connects with strace, which stops
   the action at every traced call and works from a pre-recorded path. With the 'emul' filters every open is trapped and
   performed here: in the action's mount namespace, with its credentials and umask, and under the jail's rule for writes
   (none beneath /proc or /sys), so the supervisor can do nothing the action could not. The descriptor is handed over with
   SECCOMP_IOCTL_NOTIF_ADDFD (SEND: it is the call's result), and the path recorded is read back from the descriptor
   itself: the file recorded is the file opened, with no time-of-check race. A FIFO, socket or device is left to the
   kernel (its content is not a file's). Connects and addressed sends are recorded as intent ("I ...") and continue.
   Reflex tier: an open with a write flag goes to handle_write (refused outside the scratch mounts). */
static int emul_open, tier_full;
static int umask_of(pid_t pid){ char p[64],b[4096]; snprintf(p,sizeof p,"%d/status",pid); int fd=openat(procfd,p,O_RDONLY); if(fd<0)return 022;
  int n=read(fd,b,sizeof b-1); close(fd); b[n>0?n:0]=0; char*s=strstr(b,"\nUmask:\t"); return s?(int)strtol(s+8,NULL,8):022; }
static int under_pseudo(const char*t){ return !strcmp(t,"/proc")||!strncmp(t,"/proc/",6)||!strcmp(t,"/sys")||!strncmp(t,"/sys/",5); }
/* The open is done in two steps, both in the action's namespace and with its credentials: the name is resolved with
   O_PATH (no side effect), then the object it names is opened through its /proc descriptor link with the requested
   flags, so the file opened is the object resolved. A file that does not exist yet (O_CREAT) is created directly, with the
   action's umask. The jail's Landlock rules forbid writes beneath /proc and /sys; the supervisor applies that rule itself
   (a Landlock domain of its own would stop it reading the action's memory). */
static long handle_open(struct seccomp_notif*q,int lis){
  pid_t pid=q->pid; unsigned long*a=(unsigned long*)q->data.args; int nr=q->data.nr; int dfd=AT_FDCWD; unsigned long pa; long long flags; unsigned mode=0;
  struct open_how how; memset(&how,0,sizeof how);
  switch(nr){
    case 2: pa=a[0]; flags=(int)a[1]; mode=(unsigned)a[2]; break;
    case 85: pa=a[0]; flags=O_CREAT|O_WRONLY|O_TRUNC; mode=(unsigned)a[1]; break;
    case 257: dfd=(int)a[0]; pa=a[1]; flags=(int)a[2]; mode=(unsigned)a[3]; break;
    case 437: { dfd=(int)a[0]; pa=a[1]; if(a[3]<sizeof how) return -EINVAL; struct iovec l={&how,sizeof how},r={(void*)a[2],sizeof how};
      if(process_vm_readv(pid,&l,1,&r,1,0)!=(ssize_t)sizeof how) return -EFAULT; flags=how.flags; mode=(unsigned)how.mode; break; }
    default: return -ENOSYS;
  }
  int acc=flags&O_ACCMODE, wr=(acc!=O_RDONLY)||(flags&(O_CREAT|O_TRUNC|O_APPEND|020000000));   /* 020000000: O_TMPFILE's own bit */
  if(wr&&!tier_full) return handle_write(q,lis);
  static char path[4200]; int r=rdpath(pid,pa,path,4097); if(r)return r;
  if(ioctl(lis,SECCOMP_IOCTL_NOTIF_ID_VALID,&q->id))return NOREPLY;
  if(!strncmp(path,"/proc/self",10)&&(path[10]==0||path[10]=='/')){ long tg,tid; nsids(pid,&tg,&tid); char t[4200]; snprintf(t,sizeof t,"/proc/%ld%s",tg,path+10); strcpy(path,t); }
  else if(!strncmp(path,"/proc/thread-self",17)&&(path[17]==0||path[17]=='/')){ long tg,tid; nsids(pid,&tg,&tid); char t[4200]; snprintf(t,sizeof t,"/proc/%ld/task/%ld%s",tg,tid,path+17); strcpy(path,t); }
  char p[64]; if(dfd==AT_FDCWD)snprintf(p,sizeof p,"%d/cwd",pid); else snprintf(p,sizeof p,"%d/fd/%d",pid,dfd);
  int base=openat(procfd,p,O_PATH|O_CLOEXEC); if(base<0) return dfd==AT_FDCWD?-errno:-EBADF;
  if(flags&020000000){ close(base); return CONTINUE; }                 /* O_TMPFILE: an unnamed file, nothing to read */
  int op;
  { long long rf=O_PATH|O_CLOEXEC|(flags&(O_NOFOLLOW|O_DIRECTORY));
    if(nr==437){ struct open_how h=how; h.flags=rf; h.mode=0; op=syscall(SYS_openat2,base,path,&h,sizeof h); } else op=openat(base,path,(int)rf); }
  int fd=-1, e=0;
  if(op<0){
    e=errno;
    if(e==ENOENT&&(flags&O_CREAT)){                                   /* a new file: created directly */
      int um=umask(umask_of(pid));
      if(nr==437){ struct open_how h=how; h.flags=flags|O_CLOEXEC; fd=syscall(SYS_openat2,base,path,&h,sizeof h); } else fd=openat(base,path,(int)(flags|O_CLOEXEC),mode);
      e=errno; umask(um);
    }
    if(fd<0){
      if(e==ENOENT||e==ENOTDIR){ char d[4200]; strcpy(d,path); size_t L=strlen(d); while(L>1&&d[L-1]=='/')d[--L]=0;
        char*sl=strrchr(d,'/'); if(sl){ if(sl==d)sl[1]=0; else *sl=0; } else strcpy(d,".");
        int pfd=openat(base,d,O_PATH|O_CLOEXEC); if(pfd>=0){ logfd(pfd); close(pfd); } }
      close(base); return -e;
    }
    close(base);
  } else {
    close(base);
    char pp[64],t[4200]; snprintf(pp,sizeof pp,"%d/fd/%d",me,op); ssize_t n=readlinkat(procfd,pp,t,sizeof t-1); t[n>0?n:0]=0;
    struct stat sb; if(fstat(op,&sb)){ e=errno; close(op); return -e; }
    if(flags&O_PATH){ fd=op; op=-1; }
    else if(S_ISLNK(sb.st_mode)){ close(op); return -ELOOP; }         /* O_NOFOLLOW on a link */
    else if((flags&O_CREAT)&&(flags&O_EXCL)){ close(op); return -EEXIST; }
    else if(wr&&under_pseudo(t)){ close(op); return -EACCES; }        /* the jail's Landlock rule */
    else {
      long long rf=(flags&~(O_CREAT|O_EXCL|O_NOFOLLOW))|O_CLOEXEC; int fifo=S_ISFIFO(sb.st_mode); if(fifo)rf|=O_NONBLOCK;
      fd=openat(procfd,pp,(int)rf); e=errno; close(op);
      if(fd<0) return -e;
      if(fifo&&!(flags&O_NONBLOCK)) fcntl(fd,F_SETFL,fcntl(fd,F_GETFL)&~O_NONBLOCK);
    }
  }
  { char pp[64],t[4200]; snprintf(pp,sizeof pp,"%d/fd/%d",me,fd); ssize_t n=readlinkat(procfd,pp,t,sizeof t-1);
    if(n>0){ t[n]=0; fprintf(lg,"%c %s\n",(flags&O_PATH)?'M':wr?(acc==O_RDWR?'B':'W'):'R',t); } }
  struct seccomp_notif_addfd ad; memset(&ad,0,sizeof ad); ad.id=q->id; ad.flags=SECCOMP_ADDFD_FLAG_SEND; ad.srcfd=fd; ad.newfd_flags=(flags&O_CLOEXEC)?O_CLOEXEC:0;
  long rr=ioctl(lis,SECCOMP_IOCTL_NOTIF_ADDFD,&ad); int e2=errno; close(fd);
  if(rr<0) return e2==ENOENT?NOREPLY:-e2;
  return NOREPLY;                                                        /* SEND: the descriptor's number is the call's result */
}
static void log_addr(pid_t pid,unsigned long addr,unsigned long len){
  if(!addr||len<2)return; unsigned char sa[128]; if(len>sizeof sa)len=sizeof sa; struct iovec l={sa,len},r={(void*)addr,len};
  if(process_vm_readv(pid,&l,1,&r,1,0)!=(ssize_t)len)return; unsigned short fam; memcpy(&fam,sa,2); char ip[64];
  if(fam==AF_INET&&len>=sizeof(struct sockaddr_in)){ struct sockaddr_in s; memcpy(&s,sa,sizeof s); inet_ntop(AF_INET,&s.sin_addr,ip,sizeof ip); fprintf(lg,"I AF_INET %s %u\n",ip,ntohs(s.sin_port)); }
  else if(fam==AF_INET6&&len>=sizeof(struct sockaddr_in6)){ struct sockaddr_in6 s; memcpy(&s,sa,sizeof s); inet_ntop(AF_INET6,&s.sin6_addr,ip,sizeof ip); fprintf(lg,"I AF_INET6 %s %u\n",ip,ntohs(s.sin6_port)); }
}
static long handle_net(struct seccomp_notif*q){
  pid_t pid=q->pid; unsigned long*a=(unsigned long*)q->data.args;
  switch(q->data.nr){
    case 42: log_addr(pid,a[1],a[2]); break;                                         /* connect */
    case 44: log_addr(pid,a[4],a[5]); break;                                         /* sendto */
    case 46: { struct { unsigned long name; unsigned int namelen; } m; struct iovec l={&m,sizeof m},r={(void*)a[1],sizeof m};   /* sendmsg */
      if(process_vm_readv(pid,&l,1,&r,1,0)==(ssize_t)sizeof m) log_addr(pid,m.name,m.namelen); break; }
    case 307: fprintf(lg,"I sendmmsg\n"); break;
  }
  return CONTINUE;
}
static long handle(struct seccomp_notif*q,int lis){
  pid_t pid=q->pid; unsigned long*a=(unsigned long*)q->data.args; int nr=q->data.nr; int dfd=AT_FDCWD,fl=0; unsigned long pa,out=0;
  if(nr==217||nr==78) return handle_getdents(q,lis);                                   /* getdents64, getdents (Manuscript 25) */
  if(emul_open&&(nr==2||nr==85||nr==257||nr==437)) return handle_open(q,lis);
  if(emul_open&&(nr==42||nr==44||nr==46||nr==307)) return handle_net(q);
  switch(nr){
    case 4: case 6: pa=a[0]; out=a[1]; fl=nr==6?AT_SYMLINK_NOFOLLOW:0; break;           /* stat, lstat */
    case 262: dfd=(int)a[0]; pa=a[1]; out=a[2]; fl=(int)a[3]; break;                     /* newfstatat */
    case 5: dfd=(int)a[0]; pa=0; out=a[1]; fl=AT_EMPTY_PATH; break;                      /* fstat (Manuscript 25) */
    case 332: dfd=(int)a[0]; pa=a[1]; fl=(int)a[2]; out=a[4]; break;                     /* statx */
    case 21: pa=a[0]; break;                                                              /* access */
    case 269: dfd=(int)a[0]; pa=a[1]; break;                                             /* faccessat */
    case 439: dfd=(int)a[0]; pa=a[1]; fl=(int)a[3]; break;                               /* faccessat2 */
    case 89: pa=a[0]; out=a[1]; fl=AT_SYMLINK_NOFOLLOW; break;                           /* readlink */
    case 267: dfd=(int)a[0]; pa=a[1]; out=a[2]; fl=AT_SYMLINK_NOFOLLOW; break;           /* readlinkat */
    default: return handle_write(q,lis);
  }
  static char path[4200]; path[0]=0;
  if(pa){ int r=rdpath(pid,pa,path,4097); if(r)return r; }
  if(ioctl(lis,SECCOMP_IOCTL_NOTIF_ID_VALID,&q->id))return NOREPLY;          /* the task is gone: no reply */
  if(!strncmp(path,"/proc/self",10)&&(path[10]==0||path[10]=='/')){ long tg,tid; nsids(pid,&tg,&tid); char t[4200]; snprintf(t,sizeof t,"/proc/%ld%s",tg,path+10); strcpy(path,t); }
  else if(!strncmp(path,"/proc/thread-self",17)&&(path[17]==0||path[17]=='/')){ long tg,tid; nsids(pid,&tg,&tid); char t[4200]; snprintf(t,sizeof t,"/proc/%ld/task/%ld%s",tg,tid,path+17); strcpy(path,t); }
  int empty=(fl&AT_EMPTY_PATH)||((nr==262||nr==332)&&!pa);
  int fd=resolve(pid,dfd,path,fl&AT_SYMLINK_NOFOLLOW,empty);
  if(nr==5&&fd<0) return CONTINUE;                                    /* a descriptor /proc cannot reopen: the kernel's own fstat */
  if(fd<0){
    if(fd==-ENOENT||fd==-ENOTDIR){ char d[4200]; strcpy(d,path); size_t L=strlen(d); while(L>1&&d[L-1]=='/')d[--L]=0;
      char*sl=strrchr(d,'/'); if(sl){ if(sl==d)sl[1]=0; else *sl=0; } else strcpy(d,".");
      int pfd=resolve(pid,dfd,d,0,0); if(pfd>=0){logfd(pfd); close(pfd);} }
    return fd;
  }
  logfd(fd); long r=0;
  if(nr==4||nr==6||nr==262||nr==5){ struct stat sb; r=fstatat(fd,"",&sb,AT_EMPTY_PATH)?-errno:0;
    if(!r){ sb.st_uid=mapid(umap,nmap_u,sb.st_uid); sb.st_gid=mapid(gmap,nmap_g,sb.st_gid);
      long long ct=ident_ctime(fd); if(ct>=0){ sb.st_ctim.tv_sec=ct/1000000000LL; sb.st_ctim.tv_nsec=ct%1000000000LL; }
      struct iovec l={&sb,sizeof sb},rv={(void*)out,sizeof sb}; if(process_vm_writev(pid,&l,1,&rv,1,0)!=sizeof sb)r=-EFAULT; } }
  else if(nr==332){ struct statx sx; r=statx(fd,"",AT_EMPTY_PATH|(fl&0x6000),(unsigned)a[3],&sx)?-errno:0;
    if(!r){ sx.stx_uid=mapid(umap,nmap_u,sx.stx_uid); sx.stx_gid=mapid(gmap,nmap_g,sx.stx_gid);
      long long ct=ident_ctime(fd); if(ct>=0&&(sx.stx_mask&STATX_CTIME)){ sx.stx_ctime.tv_sec=ct/1000000000LL; sx.stx_ctime.tv_nsec=ct%1000000000LL; }
      struct iovec l={&sx,sizeof sx},rv={(void*)out,sizeof sx}; if(process_vm_writev(pid,&l,1,&rv,1,0)!=sizeof sx)r=-EFAULT; } }
  else if(nr==21||nr==269||nr==439){ int mode=nr==21?(int)a[1]:(int)a[2]; r=syscall(SYS_faccessat2,fd,"",mode,AT_EMPTY_PATH|(fl&AT_EACCESS))?-errno:0; }
  else { size_t sz=nr==89?a[2]:a[3]; if(sz>65536)sz=65536; char*b=malloc(sz?sz:1); ssize_t n=readlinkat(fd,"",b,sz);
    if(n<0)r=-errno; else { struct iovec l={b,n},rv={(void*)out,n}; r=(n&&process_vm_writev(pid,&l,1,&rv,1,0)!=n)?-EFAULT:n; } free(b); }
  close(fd); return r;
}
int main(int c,char**v){
  if(c==5&&!strcmp(v[1],"--order-helper")){                 /* Manuscript 25: the placeholder helper alone (rootless supervisor) */
    int rfd=open(v[3],O_RDONLY|O_DIRECTORY|O_CLOEXEC), wfd=open(v[4],O_RDONLY|O_DIRECTORY|O_CLOEXEC); if(rfd<0||wfd<0)return 5;
    order_helper(atoi(v[2]),rfd,wfd); return 0; }
  int lis=-1;
  if(c>=4&&!strcmp(v[1],"--listen")){       /* Manuscript 25: jgsup --listen SOCK LOG [PROCDIR] (the rootless backend; no zygote) */
    int s=socket(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC,0); struct sockaddr_un ua={.sun_family=AF_UNIX}; strncpy(ua.sun_path,v[2],sizeof ua.sun_path-1);
    unlink(v[2]); if(s<0||bind(s,(void*)&ua,sizeof ua)||listen(s,1))return 6;
    lg=fopen(v[3],"w"); if(!lg)return 3; setvbuf(lg,NULL,_IOFBF,1<<16);
    const char*ow=getenv("J_ORDER_WS"),*orr=getenv("J_ORDER_ROOT");
    if(ow&&orr&&*ow&&*orr){ char sc[8600]; snprintf(sc,sizeof sc,"%s.order",v[3]); FILE*f=fopen(sc,"w"); if(f){ fprintf(f,"%s\n%s\n",ow,orr); fclose(f); order_start(v[3]); unlink(sc); } }
    const char*idf=getenv("J_IDENT_FILE"); if(idf&&*idf){ char b[8600]; snprintf(b,sizeof b,"%s",idf); size_t L=strlen(b); if(L>6&&!strcmp(b+L-6,".ident")){ b[L-6]=0; ident_load(b); } }
    emul_open=getenv("J_EMUL_OPEN")&&!strcmp(getenv("J_EMUL_OPEN"),"1"); tier_full=!(getenv("J_TIER")&&!strcmp(getenv("J_TIER"),"reflex"));
    int cfd=accept4(s,NULL,NULL,SOCK_CLOEXEC); close(s); unlink(v[2]); if(cfd<0)return 7;
    char one; struct iovec io={&one,1}; char cb[CMSG_SPACE(sizeof(int))]; struct msghdr m={.msg_iov=&io,.msg_iovlen=1,.msg_control=cb,.msg_controllen=sizeof cb};
    if(recvmsg(cfd,&m,0)!=1)return 8; struct cmsghdr*cm=CMSG_FIRSTHDR(&m); if(!cm||cm->cmsg_type!=SCM_RIGHTS)return 9; memcpy(&lis,CMSG_DATA(cm),sizeof(int)); close(cfd);
    procfd=open(c>=5?v[4]:"/proc",O_PATH|O_DIRECTORY|O_CLOEXEC);
  } else {
    if(c<3)return 2; lis=atoi(v[1]); lg=fopen(v[2],"w"); if(!lg)return 3; setvbuf(lg,NULL,_IOFBF,1<<16);
    order_start(v[2]); ident_load(v[2]);
    procfd=open("/proc",O_PATH|O_DIRECTORY|O_CLOEXEC);
  }
  me=getpid(); long n=0;
  struct seccomp_notif_sizes sz; if(syscall(SYS_seccomp,SECCOMP_GET_NOTIF_SIZES,0,&sz))return 4;
  struct seccomp_notif*q=calloc(1,sz.seccomp_notif>sizeof*q?sz.seccomp_notif:sizeof*q); struct seccomp_notif_resp*rs=calloc(1,sz.seccomp_notif_resp>sizeof*rs?sz.seccomp_notif_resp:sizeof*rs);
  for(;;){
    struct pollfd p={lis,POLLIN,0}; if(poll(&p,1,-1)<0){ if(errno==EINTR)continue; break; }
    if((p.revents&(POLLHUP|POLLERR))&&!(p.revents&POLLIN))break;
    memset(q,0,sz.seccomp_notif); if(ioctl(lis,SECCOMP_IOCTL_NOTIF_RECV,q)){ if(errno==EINTR||errno==ENOENT)continue; break; }
    long r;
    if(!entered&&enter(q->pid)){ fprintf(lg,"E enter failed: %s\n",strerror(errno)); r=-EIO; }
    else r=handle(q,lis);
    if(r==NOREPLY)continue; n++;
    memset(rs,0,sz.seccomp_notif_resp); rs->id=q->id;
    if(r==CONTINUE){rs->flags=SECCOMP_USER_NOTIF_FLAG_CONTINUE; rs->val=0; rs->error=0;}
    else if(r<0){rs->error=r; rs->val=0;} else {rs->val=r; rs->error=0;}
    ioctl(lis,SECCOMP_IOCTL_NOTIF_SEND,rs);
  }
  if(order_sock>=0||order_native) fprintf(lg,"O %ld %ld\n",order_calls,order_native);
  fprintf(lg,"N %ld\n",n); fclose(lg); return 0;
}
