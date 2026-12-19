/* jgrun: the reflex tier's launcher (Manuscript 17). One process does what the full tier does with a shell script and a
   dozen programs, and drops what a read-only action does not need (the overlay, the upper-layer walk, staging):
     jgrun CGPROCS ZYGSOCK METALOG WS TIMEOUT_MS QUOTA_MB FILTER -- CMD
   1. connect to the resident metadata supervisor and ask for a handler (SUP:METALOG);
   2. new mount, PID, IPC, UTS and network namespaces (the same set as the full tier);
   3. as PID 1 of the new namespace: the root file system bound read-only and alone (no other mounts, as the full
      tier's overlay of / shows), or, for a fork of a deferred-reality episode (JGRUN_LOWER), a read-only overlay of the
      fork's layer over it, a fresh /proc, a /dev with null, zero and urandom, a private /tmp of QUOTA_MB, then
      pivot_root into it;
   4. the action: stdin from /dev/null, stdout and stderr to /tmp/.out.txt, joins the traced cgroup (CGPROCS), a new
      cgroup namespace, no_new_privs, every capability dropped (bounding, ambient, effective, permitted, inheritable),
      Landlock (writes only beneath /tmp and /dev), the reflex filter (closure.py build: jail.filter.ro) with its
      listener handed to the supervisor, then bash -c CMD in WS;
   5. PID 1 kills the namespace at TIMEOUT_MS (exit 124), and prints at most 64 KiB of the action's output.
   Exit status: the action's, 124 on timeout, 113 if any setup step failed (fail closed: the action never ran). */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#include <signal.h>
#include <time.h>
#include <sched.h>
#include <sys/wait.h>
#include <sys/mount.h>
#include <sys/random.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <linux/landlock.h>
#include <linux/capability.h>
#define ROOT "/mnt/jgr"
static int die(const char*m){fprintf(stderr,"jgrun: %s: %s\n",m,strerror(errno));return 113;}
static int landlock_ro(void){
  int abi=syscall(__NR_landlock_create_ruleset,NULL,0,LANDLOCK_CREATE_RULESET_VERSION); if(abi<1)return -1;
  unsigned long long w=LANDLOCK_ACCESS_FS_WRITE_FILE|LANDLOCK_ACCESS_FS_REMOVE_DIR|LANDLOCK_ACCESS_FS_REMOVE_FILE|LANDLOCK_ACCESS_FS_MAKE_CHAR|
    LANDLOCK_ACCESS_FS_MAKE_DIR|LANDLOCK_ACCESS_FS_MAKE_REG|LANDLOCK_ACCESS_FS_MAKE_SOCK|LANDLOCK_ACCESS_FS_MAKE_FIFO|LANDLOCK_ACCESS_FS_MAKE_BLOCK|
    LANDLOCK_ACCESS_FS_MAKE_SYM;
  if(abi>=2)w|=LANDLOCK_ACCESS_FS_REFER; if(abi>=3)w|=LANDLOCK_ACCESS_FS_TRUNCATE;
  struct landlock_ruleset_attr ra={.handled_access_fs=w}; int rs=syscall(__NR_landlock_create_ruleset,&ra,sizeof ra,0); if(rs<0)return -1;
  const char*dirs[]={"/tmp","/dev"};
  for(int i=0;i<2;i++){ int fd=open(dirs[i],O_PATH|O_CLOEXEC); if(fd<0)return -1;
    struct landlock_path_beneath_attr pb={.allowed_access=w,.parent_fd=fd};
    if(syscall(__NR_landlock_add_rule,rs,LANDLOCK_RULE_PATH_BENEATH,&pb,0))return -1; close(fd); }
  if(syscall(__NR_landlock_restrict_self,rs,0))return -1; close(rs); return 0;
}
static int drop_caps(void){
  for(int c=0;c<=63;c++) if(prctl(PR_CAPBSET_DROP,c,0,0,0)&&errno!=EINVAL)return -1;
  prctl(PR_CAP_AMBIENT,PR_CAP_AMBIENT_CLEAR_ALL,0,0,0);
  struct __user_cap_header_struct h={_LINUX_CAPABILITY_VERSION_3,0}; struct __user_cap_data_struct d[2]; memset(d,0,sizeof d);
  return syscall(SYS_capset,&h,d);
}
static double now(void){ struct timespec t; clock_gettime(CLOCK_MONOTONIC,&t); return t.tv_sec+1e-9*t.tv_nsec; }
int main(int c,char**v){
  if(c<10||strcmp(v[8],"--")){fprintf(stderr,"usage: jgrun CGPROCS ZYGSOCK METALOG WS TIMEOUT_MS QUOTA_MB FILTER -- CMD\n");return 2;}
  const char*cgp=v[1],*zyg=v[2],*metalog=v[3],*ws=v[4],*filt=v[7],*cmd=v[9]; long tmo=atol(v[5]),quota=atol(v[6]);
  static struct sock_filter f[4096]; int ff=open(filt,O_RDONLY|O_CLOEXEC); if(ff<0)return die("filter");
  ssize_t fn=read(ff,f,sizeof f); close(ff); if(fn<=0||fn%8)return die("filter read");
  int cg=-1; if(strcmp(cgp,"-")){ cg=open(cgp,O_WRONLY|O_CLOEXEC); if(cg<0)return die("cgroup"); }
  int s=socket(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC,0); struct sockaddr_un a={.sun_family=AF_UNIX}; strncpy(a.sun_path,zyg,sizeof a.sun_path-1);
  if(s<0||connect(s,(void*)&a,sizeof a))return die("supervisor");
  if(dprintf(s,"SUP:%s\n",metalog)<0)return die("supervisor request");
  mkdir(ROOT,0755);
  if(unshare(CLONE_NEWNS|CLONE_NEWPID|CLONE_NEWIPC|CLONE_NEWUTS|CLONE_NEWNET))return die("unshare");
  pid_t init=fork(); if(init<0)return die("fork");
  if(init){ close(s); int st; while(waitpid(init,&st,0)<0&&errno==EINTR); return WIFEXITED(st)?WEXITSTATUS(st):113; }
  /* PID 1 of the action's namespace */
  prctl(PR_SET_PDEATHSIG,SIGKILL); umask(0);
  if(mount(NULL,"/",NULL,MS_REC|MS_PRIVATE,NULL))return die("private");
  const char*dp=getenv("JGRUN_DEVPAD");            /* Manuscript 19: a random number (0..R-1) of throwaway mounts first, */
  if(dp&&*dp){ int R=atoi(dp); unsigned r=0;        /* so the view's device numbers carry a random offset; they live on  */
    if(R>0){ if(getrandom(&r,sizeof r,0)!=(ssize_t)sizeof r)return die("getrandom"); r%=(unsigned)R; }   /* the old root, */
    for(unsigned i=0;i<r;i++) if(mount("tmpfs","/tmp","tmpfs",0,"size=4k"))return die("devpad"); }  /* detached below */
  const char*lower=getenv("JGRUN_LOWER");          /* Manuscript 18: a fork's layer over the root file system */
  if(lower&&*lower&&getenv("JGRUN_NOSLOTS")){ char o[4400]; snprintf(o,sizeof o,"lowerdir=%s:/",lower);   /* Manuscript 19 (self-test) */
    if(mount("overlay",ROOT,"overlay",MS_RDONLY,o))return die("fork overlay"); }
  else if(lower&&*lower){
    /* Manuscript 20 (found by a live adversary reading /proc/self/mountinfo): bind every lower layer to a generic
       numbered slot and build the overlay from the slots, so the lowerdir= super-options are byte-identical in every
       view. The slot tmpfs lives on the old root and is detached at pivot_root, so only the overlay's generic
       lowerdir string survives. Without this the lowerdir named the fork's own layer and told a fork from reality. */
    mkdir("/mnt/jgl",0755);
    if(mount("tmpfs","/mnt/jgl","tmpfs",0,"mode=755,size=64k"))return die("slot holder");
    char list[8192]; snprintf(list,sizeof list,"%s:/",lower);
    char slots[8192]=""; int si=0; char*save=NULL;
    for(char*tok=strtok_r(list,":",&save); tok; tok=strtok_r(NULL,":",&save)){
      char sp[64]; snprintf(sp,sizeof sp,"/mnt/jgl/s%d",si);
      if(mkdir(sp,0755))return die("slot dir");
      if(mount(tok,sp,NULL,MS_BIND,NULL))return die("slot bind");
      if(si)strcat(slots,":"); strcat(slots,sp); si++;
    }
    char o[9000]; snprintf(o,sizeof o,"lowerdir=%s",slots);
    if(mount("overlay",ROOT,"overlay",MS_RDONLY,o))return die("fork overlay"); }
  else{
    if(mount("/",ROOT,NULL,MS_BIND,NULL))return die("bind /");
    if(mount(NULL,ROOT,NULL,MS_REMOUNT|MS_BIND|MS_RDONLY,NULL))return die("read-only /"); }
  if(mount("proc",ROOT"/proc","proc",MS_NOSUID|MS_NODEV|MS_NOEXEC,NULL))return die("proc");
  if(mount("tmpfs",ROOT"/dev","tmpfs",MS_NOSUID|MS_NOEXEC,"mode=755,size=64k"))return die("dev");
  if(mknod(ROOT"/dev/null",S_IFCHR|0666,makedev(1,3))||mknod(ROOT"/dev/zero",S_IFCHR|0666,makedev(1,5))||mknod(ROOT"/dev/urandom",S_IFCHR|0666,makedev(1,9)))return die("mknod");
  char opt[64]; snprintf(opt,sizeof opt,"mode=1777,size=%ldm",quota>0?quota:16);
  if(mount("tmpfs",ROOT"/tmp","tmpfs",MS_NOSUID|MS_NODEV,opt))return die("tmp");
  if(chdir(ROOT)||syscall(SYS_pivot_root,".",".")||umount2(".",MNT_DETACH)||chdir("/"))return die("pivot_root");
  umask(022);
  sigset_t ss; sigemptyset(&ss); sigaddset(&ss,SIGCHLD); sigprocmask(SIG_BLOCK,&ss,NULL);
  int out=open("/tmp/.out.txt",O_WRONLY|O_CREAT|O_TRUNC|O_CLOEXEC,0644); if(out<0)return die("output");
  pid_t act=fork(); if(act<0)return die("fork action");
  if(!act){
    sigprocmask(SIG_UNBLOCK,&ss,NULL); setsid();
    int nul=open("/dev/null",O_RDONLY); if(nul<0||dup2(nul,0)<0||dup2(out,1)<0||dup2(out,2)<0)_exit(die("stdio"));
    if(nul>2)close(nul);
    if(cg>=0&&write(cg,"0",1)!=1)_exit(die("join cgroup"));
    if(unshare(CLONE_NEWCGROUP))_exit(die("cgroup namespace"));
    if(chdir(ws))_exit(die("workspace"));
    if(prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0))_exit(die("no_new_privs"));
    if(landlock_ro())_exit(die("landlock"));
    if(drop_caps())_exit(die("capabilities"));
    struct sock_fprog prog={.len=fn/8,.filter=f};
    int lis=syscall(__NR_seccomp,SECCOMP_SET_MODE_FILTER,SECCOMP_FILTER_FLAG_NEW_LISTENER,&prog); if(lis<0)_exit(die("seccomp"));
    char cb[CMSG_SPACE(sizeof(int))]; char one='L'; struct iovec io={&one,1};
    struct msghdr m={.msg_iov=&io,.msg_iovlen=1,.msg_control=cb,.msg_controllen=sizeof cb};
    struct cmsghdr*cm=CMSG_FIRSTHDR(&m); cm->cmsg_level=SOL_SOCKET; cm->cmsg_type=SCM_RIGHTS; cm->cmsg_len=CMSG_LEN(sizeof(int)); memcpy(CMSG_DATA(cm),&lis,sizeof(int));
    if(sendmsg(s,&m,0)!=1)_exit(die("send listener"));
    close(lis); close(s);
    char home[4200],jc[8192],jt[64]; snprintf(home,sizeof home,"HOME=%s/home",ws); snprintf(jc,sizeof jc,"J_CMD=%s",cmd); snprintf(jt,sizeof jt,"J_TIMEOUT=%.3f",tmo/1000.0);
    char*envp[]={"PATH=/usr/local/bin:/usr/bin:/bin",home,"PYTHONDONTWRITEBYTECODE=1",jc,jt,NULL};
    char*argv[]={"bash","-c",(char*)cmd,NULL};
    execve("/bin/bash",argv,envp); _exit(die("exec"));
  }
  close(s); close(out);
  double end=now()+tmo/1000.0; int rc=-1;
  for(;;){
    int st; pid_t p;
    while((p=waitpid(-1,&st,WNOHANG))>0) if(p==act) rc=WIFEXITED(st)?WEXITSTATUS(st):128+WTERMSIG(st);
    if(rc>=0)break;
    double left=end-now(); if(left<=0){ kill(-1,SIGKILL); rc=124; break; }
    struct timespec ts={(time_t)left,(long)((left-(time_t)left)*1e9)}; sigtimedwait(&ss,NULL,&ts);
  }
  kill(-1,SIGKILL); while(waitpid(-1,NULL,0)>0||errno==EINTR);
  int fd=open("/tmp/.out.txt",O_RDONLY); if(fd>=0){ static char b[65536]; ssize_t n=read(fd,b,sizeof b); if(n>0&&write(1,b,n)<0){} close(fd); }
  return rc;
}
