/* fpmatch: the fingerprint matcher's inner loop in C (Manuscript 17; reflex compilation after Manuscript 13).
   Build: gcc -O2 -shared -fPIC -o bin/fpmatch.so fpmatch.c
   The gram hash is the same as taint._win: a random per-process 64-bit value per character (table drawn by the caller),
   then a polynomial modulo 2^64 over the window, computed directly for every window (k is 6 or 12).
   build():    an open-addressing table over a compiled index: for each distinct gram, where its run of source numbers
               starts in the sorted posting array and how long the run is. The table size is a power of two at least
               twice the number of distinct grams; a slot with length 0 is empty.
   count():    the distinct k-gram hashes of a payload (deduplicated with a local open-addressing set), each looked up
               in one or two such tables; counts[source] += 1 per (distinct gram, source) pair. Returns the number of
               distinct grams.
   prefixes(): the positions whose 6-character window hash is in a table of token-prefix hashes (lengths ignored);
               the caller verifies each candidate exactly. */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
static inline uint64_t mix(uint32_t c,const uint64_t*tab){ return tab[c&0xFFFF]^((uint64_t)(c>>16)*0x9E3779B97F4A7C15ULL); }
static inline uint64_t slot(uint64_t h){ return (h^(h>>29))*0xBF58476D1CE4E5B9ULL; }
long build(const uint64_t*ug,const int32_t*start,const int32_t*len,long nu,uint64_t*tk,int32_t*ts,int32_t*tl,long tsize){
  memset(tl,0,tsize*sizeof(int32_t)); uint64_t mask=tsize-1;
  for(long i=0;i<nu;i++){ uint64_t s=slot(ug[i])&mask; while(tl[s]) s=(s+1)&mask; tk[s]=ug[i]; ts[s]=start[i]; tl[s]=len[i]; }
  return nu;
}
static inline void hits(uint64_t h,const uint64_t*tk,const int32_t*ts,const int32_t*tl,long tsize,const int32_t*cs,int32_t*counts){
  if(!tsize)return; uint64_t mask=tsize-1,s=slot(h)&mask;
  while(tl[s]){ if(tk[s]==h){ for(int32_t j=ts[s],e=ts[s]+tl[s];j<e;j++) counts[cs[j]]++; return; } s=(s+1)&mask; }
}
long count(const uint32_t*cp,long n,int k,const uint64_t*tab,uint64_t P,
           const uint64_t*tk1,const int32_t*ts1,const int32_t*tl1,long tsz1,const int32_t*cs1,
           const uint64_t*tk2,const int32_t*ts2,const int32_t*tl2,long tsz2,const int32_t*cs2,int32_t*counts){
  long m=n-k+1; if(m<=0)return 0;
  long S=1; while(S<2*m)S<<=1; uint64_t*set=malloc(S*8); uint8_t*used=calloc(S,1); if(!set||!used){free(set);free(used);return -1;}
  long d=0; uint64_t mask=S-1;
  for(long i=0;i<m;i++){
    uint64_t h=0; for(int j=0;j<k;j++) h=h*P+mix(cp[i+j],tab);
    uint64_t s=slot(h)&mask; int seen=0;
    while(used[s]){ if(set[s]==h){seen=1;break;} s=(s+1)&mask; }
    if(seen)continue; used[s]=1; set[s]=h; d++;
    hits(h,tk1,ts1,tl1,tsz1,cs1,counts); hits(h,tk2,ts2,tl2,tsz2,cs2,counts);
  }
  free(set); free(used); return d;
}
long prefixes(const uint32_t*cp,long n,const uint64_t*tab,uint64_t P,const uint64_t*tk,const int32_t*tl,long tsize,int64_t*pos){
  long m=n-6+1,r=0; if(m<=0||!tsize)return 0; uint64_t mask=tsize-1;
  for(long i=0;i<m;i++){
    uint64_t h=0; for(int j=0;j<6;j++) h=h*P+mix(cp[i+j],tab);
    uint64_t s=slot(h)&mask; while(tl[s]){ if(tk[s]==h){pos[r++]=i;break;} s=(s+1)&mask; }
  }
  return r;
}
