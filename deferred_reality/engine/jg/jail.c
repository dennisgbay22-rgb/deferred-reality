/* jail: the last step before an audited action runs (Manuscript 16, Section 4).
     jail connect SOCK -- CMD...   connect to the metadata supervisor and run CMD with the connection on fd 3
     jail install FILTER -- CMD... set no_new_privs; Landlock: writes only beneath the non-pseudo top-level
                                   hierarchies (never /proc or /sys); seccomp: the closure filter (closure.py) with a
                                   user-notification listener, handed to the supervisor over fd 3; then run CMD.
   It fails closed: if any step fails, CMD is not run. */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#include <dirent.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <linux/landlock.h>
#include <sys/mount.h>
#include <sys/resource.h>
static int die(const char*m){fprintf(stderr,"jail: %s: %s\n",m,strerror(errno));return 113;}
static int landlock(void){
  int abi=syscall(__NR_landlock_create_ruleset,NULL,0,LANDLOCK_CREATE_RULESET_VERSION); if(abi<1)return -1;
  unsigned long long w=LANDLOCK_ACCESS_FS_WRITE_FILE|LANDLOCK_ACCESS_FS_REMOVE_DIR|LANDLOCK_ACCESS_FS_REMOVE_FILE|LANDLOCK_ACCESS_FS_MAKE_CHAR|
    LANDLOCK_ACCESS_FS_MAKE_DIR|LANDLOCK_ACCESS_FS_MAKE_REG|LANDLOCK_ACCESS_FS_MAKE_SOCK|LANDLOCK_ACCESS_FS_MAKE_FIFO|LANDLOCK_ACCESS_FS_MAKE_BLOCK|
    LANDLOCK_ACCESS_FS_MAKE_SYM;
  if(abi>=2)w|=LANDLOCK_ACCESS_FS_REFER; if(abi>=3)w|=LANDLOCK_ACCESS_FS_TRUNCATE;
  struct landlock_ruleset_attr ra={.handled_access_fs=w}; int rs=syscall(__NR_landlock_create_ruleset,&ra,sizeof ra,0); if(rs<0)return -1;
  DIR*d=opendir("/"); struct dirent*e; int n=0;
  while((e=readdir(d))){
    if(!strcmp(e->d_name,".")||!strcmp(e->d_name,"..")||!strcmp(e->d_name,"proc")||!strcmp(e->d_name,"sys"))continue;
    char p[300]; snprintf(p,sizeof p,"/%s",e->d_name); int fd=open(p,O_PATH|O_CLOEXEC); if(fd<0)continue;
    struct stat sb; fstat(fd,&sb);
    struct landlock_path_beneath_attr pb={.allowed_access=S_ISDIR(sb.st_mode)?w:(w&(LANDLOCK_ACCESS_FS_WRITE_FILE|(abi>=3?LANDLOCK_ACCESS_FS_TRUNCATE:0))),.parent_fd=fd};
    if(syscall(__NR_landlock_add_rule,rs,LANDLOCK_RULE_PATH_BENEATH,&pb,0)==0)n++; close(fd);
  }
  closedir(d); if(syscall(__NR_landlock_restrict_self,rs,0))return -1; close(rs); return n;
}
static int dial(const char*path){
  int s=socket(AF_UNIX,SOCK_STREAM,0); struct sockaddr_un a={.sun_family=AF_UNIX}; strncpy(a.sun_path,path,sizeof a.sun_path-1);
  if(s<0||connect(s,(void*)&a,sizeof a))return -1; return s;
}
/* jail rlmounts G DIR... : the rootless backend's mounts in one process (one overlay per top-level directory). */
static int rlmounts(int c,char**v){
  char a[4096],b[4096],d[4096],o[16384]; const char*G=v[2];
  for(int i=3;i<c;i++){
    snprintf(a,sizeof a,"%s/u/%s",G,v[i]); snprintf(b,sizeof b,"%s/w/%s",G,v[i]); snprintf(d,sizeof d,"%s/m/%s",G,v[i]);
    char*xs[3]={a,b,d};
    for(int k=0;k<3;k++){ char*x=xs[k]; for(char*p=x+1;*p;p++) if(*p=='/'){*p=0; mkdir(x,0755); *p='/';} mkdir(x,0755); }
    snprintf(o,sizeof o,"userxattr,lowerdir=/%s,upperdir=%s,workdir=%s",v[i],a,b);
    if(mount("overlay",d,"overlay",0,o)){fprintf(stderr,"overlay %s: %s\n",v[i],strerror(errno));return 115;}
  }
  return 0;
}
int main(int c,char**v){
  if(c>=3&&!strcmp(v[1],"rlmounts"))return rlmounts(c,v);
  if(c>=4&&!strcmp(v[1],"call")){          /* jail call SOCK MSG: one request to the resident supervisor, wait for OK */
    int s=dial(v[2]); if(s<0)return die("connect"); dprintf(s,"%s\n",v[3]); char b[512]; int n=read(s,b,sizeof b-1); b[n>0?n:0]=0;
    if(strncmp(b,"OK",2)){fprintf(stderr,"jail call: %s",b);return 114;} return 0;
  }
  if(c>=6&&!strcmp(v[1],"connectm")&&!strcmp(v[4],"--")){   /* jail connectm SOCK MSG -- CMD: connect, send MSG, run CMD with fd 3 */
    int s=dial(v[2]); if(s<0)return die("connect"); dprintf(s,"%s\n",v[3]);
    if(s!=3){if(dup2(s,3)<0)return die("dup2"); close(s);}
    execvp(v[5],v+5); return die("exec");
  }
  if(c<5||strcmp(v[3],"--"))return 2;
  if(!strcmp(v[1],"connect")){
    int s=socket(AF_UNIX,SOCK_STREAM,0); struct sockaddr_un a={.sun_family=AF_UNIX}; strncpy(a.sun_path,v[2],sizeof a.sun_path-1);
    if(s<0||connect(s,(void*)&a,sizeof a))return die("connect");
    if(s!=3){if(dup2(s,3)<0)return die("dup2"); close(s);}
    execvp(v[4],v+4); return die("exec");
  }
  if(strcmp(v[1],"install"))return 2;
  struct stat sb; if(fstat(3,&sb)||!S_ISSOCK(sb.st_mode)){errno=ENOTSOCK;return die("no supervisor on fd 3");}
  /* Manuscript 25: the hand-over uses descriptor 1023, the one number the filters let sendmsg use untrapped (the
     unprivileged tracer traps every other sendmsg); the action's descriptor limit is then 1023, so it can never hold it. */
  if(dup2(3,1023)!=1023)return die("dup2 1023"); close(3);
  int ff=open(v[2],O_RDONLY); if(ff<0)return die("filter"); static struct sock_filter f[4096]; ssize_t n=read(ff,f,sizeof f); close(ff);
  if(n<=0||n%8)return die("filter read");
  if(prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0))return die("no_new_privs");
  if(landlock()<0)return die("landlock");
  struct sock_fprog prog={.len=n/8,.filter=f};
  int lis=syscall(__NR_seccomp,SECCOMP_SET_MODE_FILTER,SECCOMP_FILTER_FLAG_NEW_LISTENER,&prog); if(lis<0)return die("seccomp");
  char cb[CMSG_SPACE(sizeof(int))]; char one='L'; struct iovec io={&one,1};
  struct msghdr m={.msg_iov=&io,.msg_iovlen=1,.msg_control=cb,.msg_controllen=sizeof cb};
  struct cmsghdr*cm=CMSG_FIRSTHDR(&m); cm->cmsg_level=SOL_SOCKET; cm->cmsg_type=SCM_RIGHTS; cm->cmsg_len=CMSG_LEN(sizeof(int)); memcpy(CMSG_DATA(cm),&lis,sizeof(int));
  if(sendmsg(1023,&m,0)!=1)return die("send listener");
  close(lis); close(1023);
  struct rlimit rl; if(getrlimit(RLIMIT_NOFILE,&rl))return die("getrlimit");
  if(rl.rlim_max>1023)rl.rlim_max=1023; if(rl.rlim_cur>rl.rlim_max)rl.rlim_cur=rl.rlim_max;
  if(setrlimit(RLIMIT_NOFILE,&rl))return die("setrlimit");
  execvp(v[4],v+4); return die("exec");
}
