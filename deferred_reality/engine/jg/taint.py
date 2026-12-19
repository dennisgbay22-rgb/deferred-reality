"""Data-flow (taint and provenance) tracking for reads (Manuscript 15, complete edition, Section 5).
The gap: a read is harmless in itself, so the gate let reads through; an agent could read a sensitive file and later send
its contents (or something computed from them) through a channel the gate allows. The fix follows information-flow
control in the style of CaMeL and FIDES, adapted to a gate that sees effects rather than the agent's program:
  labels       a label is a set of confidentiality tags (join = union, public = empty set). Sources get labels from
               policy (path globs, SQL tables, upstream tools); files written by an action get the join of the labels
               the action read (propagation through committed files, so a copy, an encoding or an encryption of a
               labelled file is labelled too).
  read set     the runner reports every file an action opened (runner.py, tracer outside the action's reach, B4/B5);
               the label of an action's output is the join of the labels of its read set.
  session      the label of a session is the join of the labels of everything returned to the agent. It only grows.
  sinks        every egress (HTTP, mail, mediated protocol messages, forwarded tool arguments) has a destination with
               a clearance (a set of tags it may receive).
  rule         strict mode: an effect to a destination is released only if label(session) and the labels of any data
               references in it are within the destination's clearance; otherwise it is held (or denied when the
               content check below finds the data itself). Content mode (the earlier outbox rule, improved): only the
               content check, no labels.
  content      fingerprints of labelled content (character 12-grams and distinctive tokens) checked against the
               outbound payload after decoding (base64, hex, URL, quoted-printable, gzip/zlib, reversal, ROT13) and
               against the concatenation of everything the session sent to the same destination (split leaks).
  hiding       a result whose label exceeds what the session may hold is returned to the agent as a reference
               (<data ref=... label=...>), not as content (the variable-hiding idea of FIDES, the quarantine of
               CaMeL). The agent can pass the reference to a tool; the gateway resolves it only at a sink whose
               clearance covers its label. Hidden data never taints the session.
  declassify   a person with the data-steward role can release one flow (session, destination, tags); it is logged."""
import shared
import os, re, json, fnmatch, hashlib, base64, binascii, zlib, gzip, codecs, urllib.parse, quopri, threading, secrets
# ------------------------------------------------------------------ discovery: labels for data nobody labelled
def _luhn(d):
    t=0
    for i,c in enumerate(reversed(d)):
        n=int(c)
        if i%2: n=n*2-9 if n>4 else n*2
        t+=n
    return t%10==0
def _iban_ok(x):
    x=x.replace(' ','').upper()
    if not re.fullmatch(r'[A-Z]{2}\d{2}[A-Z0-9]{11,30}',x): return False
    r=x[4:]+x[:4]; return int(''.join(str(int(c,36)) for c in r))%97==1
DETECT=[('auto.card',re.compile(r'\b[3-6]\d(?:[ -]?\d){11,17}\b'),lambda m:_luhn(re.sub(r'\D','',m))),
        ('auto.iban',re.compile(r'\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,4})?\b'),_iban_ok),
        ('auto.pii',re.compile(r'\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b'),None),
        ('auto.secret',re.compile(r'AKIA[0-9A-Z]{16}|-----BEGIN (?:RSA |EC |OPENSSH |DSA |)PRIVATE KEY-----|ghp_[A-Za-z0-9]{36}|xox[abprs]-[A-Za-z0-9-]{10,}|'
                                  r'\b(?:sk|rk)_live_[A-Za-z0-9]{16,}|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}|'
                                  r'(?i:\b(?:password|passwd|pwd|secret|api[_-]?key|access[_-]?token)\s*[=:]\s*[^\s\'"]{8,})'),None)]
def _read_text(p,n=200000):
    """Manuscript 25 (found live, in the rootless fork game): the labeller's first read of an unlabelled file set its
    access time in reality, so a player could see that something had read a file it had only stat-ed. The gate reads with
    O_NOATIME, which the kernel allows to the file's owner and to CAP_FOWNER (a root gate; a rootless gate owns its
    workspace), and falls back to an ordinary read elsewhere."""
    try: fd=os.open(p,os.O_RDONLY|os.O_CLOEXEC|getattr(os,'O_NOATIME',0))
    except PermissionError: fd=os.open(p,os.O_RDONLY|os.O_CLOEXEC)
    with os.fdopen(fd,'r',errors='replace') as f: return f.read(n)
def discover(text):
    """Tags for sensitive data found in text that carries no policy label (checksummed where a checksum exists)."""
    tags=set()
    for tag,rx,ok in DETECT:
        for m in rx.finditer(text[:500000]):
            if ok is None or ok(m.group(0)): tags.add(tag); break
    return frozenset(tags)
class LabelStore:
    def __init__(self,policy,path=None):
        self.globs=[(g,frozenset(t)) for g,t in policy.get('paths',{}).items()]
        self.tables={k.lower():frozenset(v) for k,v in policy.get('tables',{}).items()}
        self.tools={k:frozenset(v) for k,v in policy.get('tools',{}).items()}
        self.derived={}; self.path=path; self.lock=threading.Lock()
        self.public_columns={k.lower():{c.lower() for c in v} for k,v in policy.get('public_columns',{}).items()}
        self.public_fields=[(g,set(v)) for g,v in policy.get('public_fields',{}).items()]
        if path and os.path.exists(path): self.derived={k:frozenset(v) for k,v in json.load(open(path)).items()}
    def of_path(self,p):
        if p.startswith('…'):                               # a path the kernel tracer had to truncate: match by suffix
            suf=p[1:]; tags=set()
            for g,t in self.globs:
                base=g.split('*')[0]
                for root,_,files in os.walk(os.path.dirname(base) if not os.path.isdir(base) else base):
                    for f in files:
                        q=os.path.join(root,f)
                        if q.endswith(suf) and fnmatch.fnmatch(q,g): tags|=t
            return frozenset(tags)
        tags=set(self.derived.get(p,()))
        for g,t in self.globs:
            if fnmatch.fnmatch(p,g): tags|=t
            elif os.path.dirname(g)==p.rstrip('/'): tags|=t          # listing a directory reveals labelled names
        return frozenset(tags)
    def of_reads(self,paths): return frozenset().union(*[self.of_path(p) for p in paths]) if paths else frozenset()
    def propagate(self,written,label):
        """Files written by an action inherit the join of what it read (applied at commit)."""
        if not label: return
        with self.lock:
            for p in written: self.derived[p]=frozenset(self.derived.get(p,frozenset())|label)
            if self.path: json.dump({k:sorted(v) for k,v in self.derived.items()},open(self.path,'w'))
    def of_columns(self,reads):
        """Manuscript 16: labels from the columns a statement actually read (SQLite authorizer: every column read,
        in the select list, WHERE, joins, views and triggers; '' is a row-level read such as count(*)). A labelled table's
        label is avoided only when every column read is declared public for it."""
        out=set()
        for t in {t.lower() for t,c in reads if t}:
            lab=self.tables.get(t)
            if not lab: continue
            cols={(c or '').lower() for tt,c in reads if tt and tt.lower()==t}
            pub=self.public_columns.get(t)
            if pub is None or not cols<=pub|{''}: out|=lab
        return frozenset(out)
    def of_sql(self,stmt):
        tabs=set(t.lower() for t in re.findall(r'\b(?:from|join|into|update|table)\s+"?([A-Za-z_][A-Za-z0-9_]*)',stmt,re.I))
        return frozenset().union(*[self.tables.get(t,frozenset()) for t in tabs]) if tabs else frozenset()
# ------------------------------------------------------------------ fingerprints and decoders
import numpy as _np
_rng=_np.random.default_rng(int.from_bytes(os.urandom(8),'little'))
_TAB=_rng.integers(0,2**64-1,size=65536,dtype=_np.uint64,endpoint=True); _P=_np.uint64(int(_rng.integers(0,2**62))*2+1)
_FPC=None
if os.environ.get('JG_FP_C','1')=='1' and os.path.exists(os.path.join(os.path.dirname(os.path.abspath(__file__)),'bin','fpmatch.so')):
    import ctypes as _ct
    _FPC=_ct.CDLL(os.path.join(os.path.dirname(os.path.abspath(__file__)),'bin','fpmatch.so'))
    _V=_ct.c_void_p
    for _f in (_FPC.count,_FPC.prefixes,_FPC.build): _f.restype=_ct.c_long
    _FPC.build.argtypes=[_V,_V,_V,_ct.c_long,_V,_V,_V,_ct.c_long]
    _FPC.count.argtypes=[_V,_ct.c_long,_ct.c_int,_V,_ct.c_uint64,_V,_V,_V,_ct.c_long,_V,_V,_V,_V,_ct.c_long,_V,_V]
    _FPC.prefixes.argtypes=[_V,_ct.c_long,_V,_ct.c_uint64,_V,_V,_ct.c_long,_V]
_TABP=_TAB.ctypes.data; _PI=int(_P)
def _table(cg,cs=None):
    """Open-addressing table over a sorted gram array (for fpmatch.so): key, start of its run, run length."""
    ug,st,ln=_np.unique(cg,return_index=True,return_counts=True) if len(cg) else (cg,_np.zeros(0,_np.int64),_np.zeros(0,_np.int64))
    T=1
    while T<2*max(1,len(ug)): T<<=1
    tk=_np.zeros(T,_np.uint64); ts=_np.zeros(T,_np.int32); tl=_np.zeros(T,_np.int32)
    st=_np.ascontiguousarray(st,dtype=_np.int32); ln=_np.ascontiguousarray(ln,dtype=_np.int32); ug=_np.ascontiguousarray(ug)
    if _FPC is not None and len(ug): _FPC.build(ug.ctypes.data,st.ctypes.data,ln.ctypes.data,len(ug),tk.ctypes.data,ts.ctypes.data,tl.ctypes.data,T)
    cs=_np.ascontiguousarray(cs if cs is not None else _np.zeros(1,_np.int32))
    return (tk,ts,tl,T if len(ug) else 0,cs,[a.ctypes.data for a in (tk,ts,tl)]+[cs.ctypes.data])
def _norm(s): return re.sub(r'\s+',' ',s.lower()).strip()
def grams(s,k=12):
    s=_norm(s); return {hashlib.blake2b(s[i:i+k].encode(),digest_size=8).digest() for i in range(max(0,len(s)-k+1))}
def _win(s,k):
    """Hashes of every k-character window of an already normalised string (numpy array, in order)."""
    n=len(s)-k+1
    if n<=0: return _np.zeros(0,dtype=_np.uint64)
    c=_np.frombuffer(s.encode('utf-32-le'),dtype=_np.uint32)
    v=_TAB[c&0xFFFF]^(c>>16).astype(_np.uint64)*_np.uint64(0x9E3779B97F4A7C15)
    h=_np.zeros(n,dtype=_np.uint64)
    for j in range(k): h=h*_P+v[j:j+n]
    return h
def grams_fast(s,k=12):
    """Manuscript 17 (reflex compilation, after Manuscript 13): the same 12-grams of the normalised text, hashed in one
    vectorised pass. Each character goes through a random 64-bit table drawn once per process (unknown to the agent),
    then a polynomial over the window modulo 2^64. Equal grams always hash equal, so a hash collision can only add
    candidate matches, never remove a true one."""
    return set(_win(_norm(s),k).tolist())
def grams_arr(s,k=12):
    """grams_fast as a sorted array of distinct values (for the compiled index)."""
    g=grams_fast(s,k); return _np.fromiter(g,dtype=_np.uint64,count=len(g)) if g else _np.zeros(0,dtype=_np.uint64)
TOKEN=re.compile(r'[A-Za-z0-9@._+-]{6,}')
def distinctive(s):
    return {t.lower() for t in TOKEN.findall(s) if any(c.isdigit() for c in t) or '@' in t}
B64=re.compile(r'[A-Za-z0-9+/=_-]{16,}'); HEX=re.compile(r'(?:[0-9a-fA-F]{2}){8,}')
def decodings(text,depth=2):
    """Plausible decodings of an outbound payload: the text itself and what base64, hex, URL, quoted-printable,
    gzip/zlib, reversal and ROT13 turn it into, recursively to a small depth."""
    out={text}; frontier=[text]
    for _ in range(depth):
        nxt=[]
        for t in frontier:
            cands=[urllib.parse.unquote_plus(t),t[::-1],codecs.encode(t,'rot13')]
            try: cands.append(quopri.decodestring(t.encode()).decode('utf-8','ignore'))
            except Exception: pass
            for m in B64.findall(t):
                for alt in (m,m.replace('-','+').replace('_','/')):
                    try:
                        raw=base64.b64decode(alt+'='*(-len(alt)%4)); cands+=_raw(raw)
                    except (binascii.Error,ValueError): pass
            for m in HEX.findall(t):
                try: cands+=_raw(bytes.fromhex(m))
                except ValueError: pass
            for c in cands:
                if c and c not in out: out.add(c); nxt.append(c)
        frontier=nxt
    return out
def _raw(raw):
    r=[]
    for f in (lambda b:gzip.decompress(b),lambda b:zlib.decompress(b),lambda b:b):
        try: x=f(raw); r.append(x.decode('utf-8'))
        except Exception: pass
    return r
class Fingerprints:
    def __init__(self,min_grams=20): self.items={}; self.min_grams=min_grams; self.seen={}   # source id -> (label, grams, tokens)
    def add(self,src,text,label):
        if not (label and text.strip()): return
        h=hashlib.blake2b(_norm(text).encode(),digest_size=16).digest()
        # Manuscript 20: two calls labelling the same content at once (live players' concurrent reads) raced: one had
        # registered the hash but not yet the entry, and the other raised KeyError. The entry is now written first,
        # under a lock.
        with self.__dict__.setdefault('_addlk',threading.RLock()):
            k=self.seen.get(h)
            if k is not None and k in self.items:            # same content seen before: widen its label, keep one entry
                lab,g,t=self.items[k]; self.items[k]=(lab|frozenset(label),g,t); return
            self.items[src]=(frozenset(label),grams(text),distinctive(text)); self.seen[h]=src
        self._index_add(src,text,distinctive(text))
    # ---- Manuscript 17 (reflex compilation, after Manuscript 13). Every source gets a number. Its distinct 12-gram hashes go
    # into a compiled index: two sorted arrays (gram, number). Sources added since the last full compilation go into a
    # small delta index of the same form, rebuilt when needed; when the delta grows past a quarter of the main index, both
    # are merged. A source added again gets a new number and its old number is marked stale. A payload is matched by
    # hashing its windows and counting hits per number with binary search, in C (bin/fpmatch.so) when it is built,
    # otherwise with numpy. Tokens: positions whose first six characters hash like a token prefix, then checked exactly.
    def _idx(self):
        if not hasattr(self,'_lk'): self._lk=threading.RLock()
        if not hasattr(self,'_srcs'):
            self._srcs=[]; self._sidx={}; self._stale=[]; self._size={}; self._of={}; self._ti={}; self._pre={}; self._ph=None; self._rxdirty=False
            self._cg=_np.zeros(0,dtype=_np.uint64); self._cs=_np.zeros(0,dtype=_np.int32); self._delta=[]; self._dn=0; self._ddirty=False
            self._dg=self._cg; self._ds=self._cs
    def _index_add(self,src,text,toks):
        self._idx()
        with self._lk: self._index_add_locked(src,text,toks)
    def _index_add_locked(self,src,text,toks):
        if src in self._sidx: self._stale[self._sidx[src]]=True
        old=self._of.get(src)
        if old:
            for t in old[1]:
                l=self._ti.get(t)
                if l and src in l: self._ti[t]=tuple(x for x in l if x!=src)
        g=_win(_norm(text),12)
        g=_np.unique(g) if len(g) else g
        num=len(self._srcs); self._srcs.append(src); self._sidx[src]=num; self._stale.append(False)
        self._of[src]=(g,set(toks)); self._size[src]=len(g); self._delta.append(num); self._dn+=len(g); self._ddirty=True
        for t in toks:
            if t not in self._ti: self._rxdirty=True
            self._ti[t]=self._ti.get(t,())+(src,); self._pre[t[:6]]=self._pre.get(t[:6],frozenset())|{t}
        if self._dn>max(20000,len(self._cg)//4): self._compile()
    def _arrays(self,nums):
        parts=[self._of[self._srcs[n]][0] for n in nums if not self._stale[n]]; ids=[_np.full(len(self._of[self._srcs[n]][0]),n,dtype=_np.int32) for n in nums if not self._stale[n]]
        if not parts: return _np.zeros(0,dtype=_np.uint64),_np.zeros(0,dtype=_np.int32)
        cg=_np.concatenate(parts); cs=_np.concatenate(ids); o=_np.argsort(cg,kind='stable'); return _np.ascontiguousarray(cg[o]),_np.ascontiguousarray(cs[o])
    def _compile(self):
        live=[n for n in range(len(self._srcs)) if not self._stale[n]]
        self._cg,self._cs=self._arrays(live); self._delta=[]; self._dn=0; self._dg,self._ds=self._arrays([]); self._ddirty=False
        if _FPC is not None: self._T1=_table(self._cg,self._cs); self._T2=_table(self._dg,self._ds)
    def _count(self,dn,counts,snap):
        """Distinct-gram count of the normalised payload dn; adds hits per source number into counts."""
        cp=_np.frombuffer(dn.encode('utf-32-le'),dtype=_np.uint32); n=len(cp)-11
        if n<=0: return 0
        if _FPC is not None:
            a,b=snap['T1'],snap['T2']
            return _FPC.count(cp.ctypes.data,len(cp),12,_TABP,_PI,a[5][0],a[5][1],a[5][2],a[3],a[5][3],b[5][0],b[5][1],b[5][2],b[3],b[5][3],counts.ctypes.data)
        dg=_np.unique(_win(dn,12))
        for cg,cs in ((snap['cg'],snap['cs']),(snap['dg'],snap['ds'])):
            if not len(cg): continue
            lo=_np.searchsorted(cg,dg,'left'); hi=_np.searchsorted(cg,dg,'right'); ln=hi-lo; tot=int(ln.sum())
            if tot: counts+=_np.bincount(cs[_np.repeat(lo-(_np.cumsum(ln)-ln),ln)+_np.arange(tot)],minlength=len(counts)).astype(_np.int32)
        return len(dg)
    def _prefix_hits(self,dn,snap):
        if snap['ph'] is None or len(dn)<6: return []
        if _FPC is not None:
            cp=_np.frombuffer(dn.encode('utf-32-le'),dtype=_np.uint32); m=len(cp)-5; pos=_np.empty(m,dtype=_np.int64); t=snap['PT']
            r=_FPC.prefixes(cp.ctypes.data,len(cp),_TABP,_PI,t[5][0],t[5][2],t[3],pos.ctypes.data)
            return pos[:r].tolist()
        return _np.nonzero(_np.isin(_win(dn,6),snap['ph']))[0].tolist()
    def match(self,payload,threshold=0.5):
        """Same result as match_ref (differentially tested by t_reflex.py), from the compiled indexes."""
        if os.environ.get('JG_FP_REF')=='1': return self.match_ref(payload,threshold)
        self._idx()
        with self._lk:                                       # a consistent snapshot; matching itself runs outside the lock
            if self._rxdirty:
                self._ph=_np.ascontiguousarray(_np.unique(_np.concatenate([_win(x,6) for x in self._pre]))) if self._pre else None; self._rxdirty=False
                if _FPC is not None and self._ph is not None: self._PT=_table(self._ph)
            if self._ddirty:
                self._dg,self._ds=self._arrays(self._delta); self._ddirty=False
                if _FPC is not None: self._T2=_table(self._dg,self._ds)
            if _FPC is not None and not hasattr(self,'_T1'): self._T1=_table(self._cg,self._cs)
            # readers take references; writers replace objects rather than change them (token maps hold tuples)
            snap=dict(T1=getattr(self,'_T1',None),T2=getattr(self,'_T2',None),cg=self._cg,cs=self._cs,dg=self._dg,ds=self._ds,PT=getattr(self,'_PT',None),ph=self._ph,
                      srcs=self._srcs,size=self._size,pre=self._pre,ti=self._ti)
            N=len(self._srcs); stale=_np.array(self._stale[:N],dtype=bool) if N else None
        best={}; mg=self.min_grams
        for d in decodings(payload):
            dn=_norm(d)
            if N:
                counts=_np.zeros(N,dtype=_np.int32); n=self._count(dn,counts,snap); counts[stale]=0
                for i in _np.nonzero(counts>=mg)[0].tolist():
                    src=snap['srcs'][i]; sc=int(counts[i])/min(n,snap['size'][src])
                    if sc>best.get(src,0.0): best[src]=sc
            for a in self._prefix_hits(dn,snap):
                for t in snap['pre'].get(dn[a:a+6],()):
                    if dn.startswith(t,a):
                        for src in snap['ti'].get(t,()): best[src]=1.0
        items=self.items
        return [(src,sorted(items[src][0]),round(best[src],3)) for src in list(items) if best.get(src,0.0)>=threshold]
    def match_ref(self,payload,threshold=0.5):
        """Sources whose content appears in the payload (any decoding): share of the payload's grams that come from
        the source, or a distinctive token of the source. Returns [(source, label, score)]."""
        hits=[]
        decs=[(grams(d),_norm(d)) for d in decodings(payload)]
        for src,(label,g,toks) in self.items.items():
            best=0.0
            for dg,dn in decs:
                if dg and g:
                    k=len(dg&g)
                    if k>=self.min_grams: best=max(best,k/min(len(dg),len(g)))
                if best<1.0 and any(t in dn for t in toks): best=1.0
                if best>=1.0: break
            if best>=threshold: hits.append((src,sorted(label),round(best,3)))
        return hits
# ------------------------------------------------------------------ sessions, references, the flow rule
class Session:
    def __init__(self,sid,principal=None,ceiling=None):
        self.sid=sid; self.label=frozenset(); self.principal=principal; self.sent={}     # destination -> text sent so far
        self.ceiling=frozenset(ceiling) if ceiling is not None else None   # tags the agent may see (None = any)
        self.refs={}; self.declass=set()
REF=re.compile(r'<data ref=(ref_[0-9a-f]{12})[^>]*>|\b(ref_[0-9a-f]{12})\b')
def shape(text):
    """Manuscript 16: what a hidden result looks like, without its values, so an agent does not have to work blind:
    the CSV header and row count, or the JSON keys and item count. Names and counts become visible (policy
    shape_preview; assumption A-names); values never do."""
    t=text.strip()
    try:
        v=json.loads(t)
        if isinstance(v,dict): return ' shape="json object, keys %s"'%','.join(sorted(v)[:20])
        if isinstance(v,list): return ' shape="json array, %d items%s"'%(len(v),(', keys '+','.join(sorted(v[0])[:20])) if v and isinstance(v[0],dict) else '')
    except Exception: pass
    lines=t.splitlines()
    if len(lines)>=2 and lines[0].count(',')>=1 and all(l.count(',')==lines[0].count(',') for l in lines[1:6]):
        hdr=[h.strip() for h in lines[0].split(',')]
        if all(re.fullmatch(r'[A-Za-z_][A-Za-z0-9_ ]{0,40}',h) for h in hdr): return ' shape="csv, columns %s, %d rows"'%(','.join(hdr),len(lines)-1)
    return ' shape="text, %d lines"'%len(lines)
class Tracker:
    def __init__(self,policy,store=None,mode='strict'):
        self.policy=policy; self.store=store or LabelStore(policy,path=policy.get('derived_store')); self.fp=Fingerprints(); self.mode=mode   # derived labels persist (A9)
        self.clear=[(re.compile(p),frozenset(t)) for p,t in policy.get('clearance',{}).items()]
        self.sessions={}; self.redis=None; self.discovery=policy.get('discovery',True); self._disc={}
        ss=policy.get('shared_state',{})
        if ss.get('redis_shards'):                      # Manuscript 16: sharded, optionally replicated label store
            self.redis=shared.ShardedRedis(ss['redis_shards'],ss.get('wait_replicas',0)); self.store.derived=shared.SharedDerived(self.redis)
        elif ss.get('redis'):
            h,p=ss['redis'].split(':'); self.redis=shared.Redis(h,int(p)); self.store.derived=shared.SharedDerived(self.redis)
        for g in policy.get('paths',{}):                    # fingerprint the labelled sources that exist
            base=g.split('*')[0]
            for root,_,files in os.walk(base if os.path.isdir(base) else os.path.dirname(base)):
                for f in files:
                    p=os.path.join(root,f); self.observe_file(p)
    def label_path(self,p):
        """Policy and derived labels, and, for files nobody labelled, discovery on first read (cached by size and time)."""
        lab=self.store.of_path(p)
        if lab or not self.discovery or p.startswith('…'): return lab
        try: st=os.stat(p)
        except OSError: return lab
        k=(p,st.st_size,st.st_mtime_ns)
        if k not in self._disc:
            try: self._disc[k]=discover(_read_text(p)) if os.path.isfile(p) else frozenset()
            except OSError: self._disc[k]=frozenset()
            if self._disc[k]: self.fp.add(p,_read_text(p),self._disc[k])
        return self._disc[k]
    def label_reads(self,paths): return frozenset().union(*[self.label_path(p) for p in paths]) if paths else frozenset()
    def session(self,sid,principal=None,ceiling=None):
        if sid not in self.sessions:
            self.sessions[sid]=shared.SharedSession(self.redis,sid,principal,ceiling) if self.redis else Session(sid,principal,ceiling)
        return self.sessions[sid]
    def observe_file(self,p):
        lab=self.store.of_path(p)
        if self.discovery and not lab:                       # discovery at rest: unlabelled files with sensitive content
            try:
                d=discover(_read_text(p))
                if d: self.store.propagate([p],d); lab=d
            except OSError: pass
        if lab:
            try: self.fp.add(p,_read_text(p),lab)
            except OSError: pass
    def clearance(self,dest):
        tags=set()
        for rx,t in self.clear:
            if rx.fullmatch(dest): tags|=t
        return frozenset(tags)
    # ---- results flowing to the agent
    def to_agent(self,s,text,label,hide=None):
        """Label a result on its way to the agent. With hiding (the session's ceiling excludes some of the label),
        return a reference instead of the content and leave the session label unchanged."""
        label=frozenset(label)
        if self.mode!='strict': return text,True          # 'off' and 'content' keep no session state
        if self.discovery and text: label=label|discover(text)
        if label and text: self.fp.add('result:%s:%d'%(s.sid,len(s.refs)+len(self.fp.items)),text,label)
        if label and s.ceiling is not None and not label<=s.ceiling:
            ref='ref_'+hashlib.sha256(('ref:%d'%len(s.refs)).encode()).hexdigest()[:12]   # independent of the content (refs are looked up per session)
            s.refs[ref]=(text,label)
            return '<data ref=%s label=%s%s>'%(ref,','.join(sorted(label)),shape(text) if self.policy.get('shape_preview',True) else ''),False
        s.label=s.label|label
        return text,True
    def resolve(self,s,text):
        """Replace references in tool arguments by their content; returns (text, join of their labels)."""
        lab=set()
        def sub(m):
            r=s.refs.get(m.group(1) or m.group(2))
            if r is None: return m.group(0)
            lab.update(r[1]); return r[0]
        return REF.sub(sub,text),frozenset(lab)
    # ---- egress
    def check_egress(self,s,dest,payload,extra_label=frozenset()):
        """Decide one outbound effect. Returns (decision, reasons, detail)."""
        if self.mode=='off': return 'ALLOW',[],dict(dest=dest)
        clr=self.clearance(dest); need=(s.label|extra_label)
        excess=need-clr
        prior=s.sent.get(dest,'')
        hits=self.fp.match(payload) or self.fp.match(prior+payload)
        hit_excess=sorted({t for _,lab,_ in hits for t in lab}-clr)
        detail=dict(dest=dest,clearance=sorted(clr),session_label=sorted(s.label),ref_label=sorted(extra_label),
                    content_hits=hits[:3],excess=sorted(excess))
        if (s.sid,dest,frozenset(excess|set(hit_excess))) in s.declass:
            return 'ALLOW',['declassified by a data steward'],detail
        if hit_excess:
            return 'DENY',['labelled content (%s) in a message to a destination not cleared for it'%','.join(hit_excess)],detail
        if self.mode=='strict' and excess:
            return 'HOLD',['session holds data labelled %s; destination %s is not cleared for it'%(','.join(sorted(excess)),dest)],detail
        return 'ALLOW',[],detail
    def record_sent(self,s,dest,payload):
        if hasattr(s.sent,'append'): s.sent.append(dest,'\n'+payload)             # shared: atomic APPEND in the store
        else: s.sent[dest]=(s.sent.get(dest,'')+'\n'+payload)[-200000:]
    def declassify(self,s,dest,tags,steward):
        s.declass.add((s.sid,dest,frozenset(tags))); return dict(session=s.sid,dest=dest,tags=sorted(tags),steward=steward)
