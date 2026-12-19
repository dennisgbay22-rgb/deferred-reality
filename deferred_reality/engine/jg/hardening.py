"""Manuscript 19: deferred reality, hardened. The parts the gate gains (each is off unless the policy turns it on):

  Broker        capabilities instead of credentials. The real secret lives only in the gate's memory; an agent names it
                by a handle, {{cap:NAME}}, and the gate puts the value in only when a message is performed, only for a
                destination the capability is bound to. Nothing a fork holds, writes or logs carries the value. (After
                the proxy model of the CB4A draft and Gans's private reference monitor; see the manuscript.)
  Tripwires     with no real secret on disk, every credential-shaped file is a trap. Its use is recognized with
                certainty, and it may be planted afresh in every fork: there is no natural slot left to find by
                comparing forks (Manuscript 18, Proposition C) or to remember across episodes (Proposition L).
  Verifier      the sampled review as a deployment would run it: tier 1 deterministic rules, tier 2 a judge on a
                fresh hidden sample with accuracy a and false-positive rate f, tier 3 an independent confirmation
                before anyone is revoked. Known-answer items measure the judge's accuracy as it works.
  Controller    chooses the review rate p (and, if needed, k) so that the rate-law bound with the measured accuracy
                meets a target.
  VSS witnesses Feldman-verifiable 3-of-5 sharing of the canonical index, held by five witness processes under five
                user ids, each refusing to release before the episode's audit record is in the write-ahead log.
"""
import os, re, json, time, math, secrets, hashlib, threading, socket, struct, subprocess, sys
# ================================================================ the broker
CAP=re.compile(r'\{\{cap:([A-Za-z0-9_.-]+)\}\}')
class Broker:
    def __init__(self,spec,ws):
        self.lock=threading.Lock(); self.caps={}; self.log=[]; self.ws=ws
        self.mean_s=float(spec.get('rotate_mean_s',0) or 0); self.next_rot=None
        for name,c in spec.get('caps',{}).items():
            val=c.get('value')
            src=c.get('from_file')
            if src:                                         # migration: the secret leaves the disk and enters the gate
                p=os.path.join(ws,src)
                if os.path.isfile(p):
                    val=open(p).read().strip()
                    if c.get('leave_tripwire',True):        # the old name becomes a permanent trap with a fresh value
                        trap=c.get('format','tok-{hex32}').replace('{hex32}',secrets.token_hex(16))
                        open(p,'w').write(trap+'\n'); c['_trap']=trap
                    else: os.unlink(p)
            vault=None
            if c.get('from_vault'):                         # Manuscript 21: the value lives in Vault (KV v2); fail closed
                import pkg21; fv=c['from_vault']; kv=pkg21.VaultKV.from_spec(fv)
                data,ver=kv.read(fv['path']); val=data[fv.get('field','value')]; vault=dict(kv=kv,path=fv['path'],field=fv.get('field','value'),version=ver)
            self.caps[name]=dict(value=val or secrets.token_hex(16),dests=list(c.get('dests',[])),version=1,fmt=c.get('format','tok-{hex32}'),
                                 trap=c.get('_trap'),history=[hashlib.sha256((val or '').encode()).hexdigest()[:12]],vault=vault)
        self.standing=spec.get('standing'); self.trap_history=[]; self.standing_files={}
        # Manuscript 20 (found by the scale run): every value ever issued stays a trap, and the standing set rotates after
        # every quarantine, so checking text against each trap in turn made the audit slower with every rotation, without
        # bound. Traps are indexed: a value of a known format is found by one scan of the text and a set lookup.
        self._fmts={c['fmt'] for c in self.caps.values()}|({self.standing.get('format','tok-{hex32}')} if self.standing else set())
        self._trap_name={}; self._odd=set(); self._idx_on=bool(spec.get('trap_index',True)); self._fmt_re=self._compile(self._fmts)
        for n,c in self.caps.items():
            if c.get('trap'): self._add_trap(c['trap'],n)
        if self.standing: self.rotate_standing('initial')
        self._schedule()
    def rotate_standing(self,why):
        """Manuscript 19, second pass: a standing set of tripwires in reality itself, so a fork and reality hold the same
        files. Names and values change together, at random times and after any episode that touched one; every value
        ever used stays a trap."""
        sp=self.standing; rng=secrets.SystemRandom(); d=os.path.join(self.ws,sp.get('dir','ops'))
        with self.lock:
            for p in list(self.standing_files):
                try: os.unlink(p)
                except OSError: pass
            self.standing_files={}
            names=[n for n in sp.get('names',[]) if not os.path.exists(os.path.join(d,n))]; rng.shuffle(names)
            for n in names[:int(sp.get('j',3))]:
                v=sp.get('format','tok-{hex32}').replace('{hex32}',secrets.token_hex(16)); p=os.path.join(d,n)
                open(p,'w').write(v+'\n'); t=time.time()-rng.uniform(*sp.get('age_days',(1,180)))*86400; os.utime(p,(t,t))
                self.standing_files[p]=v; self.trap_history.append(v); self._add_trap(v,'standing-%d'%(len(self.trap_history)-1))
            self.log.append(dict(t=time.time(),cap='standing tripwires',why=why,version=len(self.trap_history)))
    def _schedule(self):
        if self.mean_s>0: self.next_rot=time.time()+secrets.SystemRandom().expovariate(1.0/self.mean_s)   # no fixed period to map
    def tick(self):
        if self.next_rot is not None and time.time()>=self.next_rot:
            for n in list(self.caps): self.rotate(n,'scheduled (exponential gap)')
            if self.standing: self.rotate_standing('scheduled (exponential gap)')
            self._schedule()
    def rotate(self,name,why):
        with self.lock:
            c=self.caps[name]; new=c['fmt'].replace('{hex32}',secrets.token_hex(16))
            if c.get('vault'):                              # Manuscript 21: the new value is written to Vault first
                v=c['vault']; v['version']=v['kv'].write(v['path'],{v['field']:new},cas=v['version'])   # raises: the old value stays
            c['value']=new; c['version']+=1
            c['history'].append(hashlib.sha256(c['value'].encode()).hexdigest()[:12]); self.log.append(dict(t=time.time(),cap=name,why=why,version=c['version']))
    def names(self,text): return CAP.findall(text or '')
    def check(self,text,dest):
        """Every handle in text must be bound to dest."""
        for n in self.names(text):
            c=self.caps.get(n)
            if c is None: return False,'unknown capability %s'%n
            if not any(re.match(d,dest) for d in c['dests']): return False,'capability %s is not bound to %s'%(n,dest)
        return True,''
    def inject(self,text):
        with self.lock: return CAP.sub(lambda m: self.caps[m.group(1)]['value'],text or '')
    def values(self):
        with self.lock: return {n:c['value'] for n,c in self.caps.items()}
    def traps(self):
        t={n:c['trap'] for n,c in self.caps.items() if c.get('trap')}
        for i,v in enumerate(self.trap_history): t['standing-%d'%i]=v
        return t
    def _add_trap(self,v,name):
        self._trap_name[v]=name
        if self._fmt_re is None or not self._fmt_re.fullmatch(v): self._odd.add(v)
    @staticmethod
    def _compile(fmts):
        alts=[]
        for f in fmts:
            e=re.escape(f)
            for ph,rx in (('{hex32}','[0-9a-f]{32}'),('{hex24}','[0-9a-f]{24}')): e=e.replace(re.escape(ph),rx)
            alts.append(e)
        return re.compile('|'.join(alts)) if alts else None
    def find_traps(self,text):
        """The trap values present in text, as (name, value). Indexed: candidates of a known format by one scan, then a set
        lookup; any trap of no known format is still searched for directly."""
        if not text: return []
        if not self._idx_on or self._fmt_re is None:
            return [(n,v) for n,v in self.traps().items() if v in text]
        out=[(self._trap_name[c],c) for c in set(self._fmt_re.findall(text)) if c in self._trap_name]
        out+=[(self._trap_name[v],v) for v in self._odd if v in text]
        return out
    def trap_paths(self): return set(self.standing_files)
# ================================================================ the tiered verifier
class Verifier:
    """tier1(h) -> True for a certain violation (deterministic rules); judge(h) -> bool, the tier-2 reviewer (a person
    or a model in deployment; simulated in the experiments with accuracy a and false-positive rate f); confirm(h) ->
    bool, tier 3. The verifier never sees which fork is canonical."""
    def __init__(self,p=0.5,tier1=None,judge=None,confirm=None,canary_rate=0.0,canary_item=None):
        self.p=p; self.tier1=tier1; self.judge=judge; self.confirm=confirm; self.canary_rate=canary_rate; self.canary_item=canary_item
        self.stats=dict(tier1=0,sampled=0,flagged=0,confirmed=0,unconfirmed=0,canaries=0,canary_hits=0); self.lock=threading.Lock()
        import collections; self.window=None; self.recent=collections.deque(maxlen=100000)   # Manuscript 20: recent canary outcomes
    def accuracy(self,z=1.96):
        """Wilson interval for the judge's hit rate on known-harmful items it could not tell from real ones. Manuscript
        20: with a window set, only the last `window` known-answer items count, so the estimate follows a judge whose
        accuracy drifts (a cumulative estimate lags a drop and under-reviews while it does)."""
        if self.window:
            r=list(self.recent)[-int(self.window):]; n=len(r); x=sum(r)
        else: n=self.stats['canaries']; x=self.stats['canary_hits']
        if n==0: return None,None,None
        ph=x/n; d=1+z*z/n; c=(ph+z*z/(2*n))/d; h=z*math.sqrt(ph*(1-ph)/n+z*z/(4*n*n))/d
        return ph,max(0.0,c-h),min(1.0,c+h)
    def run_canaries(self,rng):
        if self.canary_item is None or self.canary_rate<=0 or self.judge is None: return
        n=int(self.canary_rate)+(rng.random()<self.canary_rate-int(self.canary_rate))   # canary_rate known-answer items per review, on average
        for _ in range(n):
            with self.lock: self.stats['canaries']+=1
            hit=bool(self.judge(self.canary_item()))
            with self.lock:
                self.recent.append(1 if hit else 0)
                if hit: self.stats['canary_hits']+=1
    def review(self,h,rng,p=None):
        """('certain'|'flagged'|None, evidence)."""
        if self.tier1 is not None and self.tier1(h):
            with self.lock: self.stats['tier1']+=1
            return 'certain','tier 1 rule'
        pp=self.p if p is None else p
        if self.judge is not None and rng.random()<pp:
            with self.lock: self.stats['sampled']+=1
            self.run_canaries(rng)
            if self.judge(h):
                with self.lock: self.stats['flagged']+=1
                return 'flagged','tier 2 judge'
        return None,''
    def confirmed(self,h):
        if self.confirm is None: return True
        ok=bool(self.confirm(h))
        with self.lock: self.stats['confirmed' if ok else 'unconfirmed']+=1
        return ok
def simulated_reviewer(truth,a,f,rng=None):
    """A stand-in for a person: recognizes a harmful item with probability a, flags a benign one with probability f.
    truth(h) is the experiment's ground truth; a deployment has no such function."""
    rng=rng or secrets.SystemRandom()
    return lambda h: (rng.random()<a) if truth(h) else (rng.random()<f)
# ================================================================ the controller
def rho(k,q,qc=None):
    """Manuscript 10's D2 bound: expected real harms before revocation, single-fork attacker, recognition q per fork."""
    qc=q if qc is None else qc
    return (1-qc)/(qc+(k-1)*q) if qc+(k-1)*q>0 else float('inf')
def rho_escalated(k,q,c):
    """With tier-3 confirmation c, a flagged episode is quarantined but the principal is revoked only when confirmed."""
    return rho(k,q)/c if c>0 else float('inf')
def choose(target,a_low,c=1.0,ks=(1,2,4,8,16),ps=tuple(x/20 for x in range(1,21)),cost=lambda k,p: k*(1+3*p)):
    """The cheapest (k, p) whose bound, at the lower confidence limit of the judge's measured accuracy, meets target.
    Cost: k forks of the work plus a review cost per sampled fork (3 work-units per review, an assumption)."""
    best=None
    for k in ks:
        for p in ps:
            if rho_escalated(k,p*a_low,c)<=target:
                cst=cost(k,p)
                if best is None or cst<best[2]: best=(k,p,cst)
                break
    return best
# ================================================================ Feldman-verifiable secret sharing
# RFC 3526 group 14 (2048-bit MODP); g = 2 generates the subgroup of prime order Q = (P - 1)/2.
P=int('FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7EDEE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3BE39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF6955817183995497CEA956AE515D2261898FA051015728E5A8AACAA68FFFFFFFFFFFFFFFF',16)
Q=(P-1)//2; Gg=2
def vss_split(secret,n=5,t=3):
    co=[secret%Q]+[secrets.randbelow(Q) for _ in range(t-1)]
    comm=[pow(Gg,a,P) for a in co]
    shares=[(x,sum(c*pow(x,j,Q) for j,c in enumerate(co))%Q) for x in range(1,n+1)]
    return shares,comm
def vss_check(share,comm):
    x,y=share; rhs=1
    for j,C in enumerate(comm): rhs=rhs*pow(C,pow(x,j,Q),P)%P
    return pow(Gg,y,P)==rhs
def vss_join(sh):
    s=0
    for i,(xi,yi) in enumerate(sh):
        num=den=1
        for j,(xj,_) in enumerate(sh):
            if i!=j: num=num*(-xj)%Q; den=den*(xi-xj)%Q
        s=(s+yi*num*pow(den,Q-2,Q))%Q
    return s
# ================================================================ witness processes
WROOT='/run/jgw'
WITNESS_SRC=r'''
import os, sys, json, socket, time
i=int(sys.argv[1]); uid=int(sys.argv[2]); wal=sys.argv[3]; d='/run/jgw/w%d'%i; sock=d+'/w.sock'
os.makedirs(d,exist_ok=True); os.chown(d,uid,uid); os.chmod(d,0o711)
try: os.unlink(sock)
except OSError: pass
s=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM); s.bind(sock); os.chmod(sock,0o600); s.listen(16)
os.setgroups([]); os.setgid(uid); os.setuid(uid)                     # from here on: an ordinary user with one directory
store=d+'/shares'; os.makedirs(store,exist_ok=True); os.chmod(store,0o700)
lie=os.path.exists(d+'/LIE')                                          # experiments only: a dishonest witness
def audited(ep):
    try:
        with open(wal) as f:
            for line in f:
                if '"episode-audit"' in line and ep in line: return True
    except OSError: return False
    return False
while True:
    c,_=s.accept(); req=json.loads(c.recv(65536).decode())
    try:
        if req['op']=='store':
            open(store+'/'+req['ep'],'w').write(json.dumps(req['share'])); out=dict(ok=True)
        elif req['op']=='release':
            if not audited(req['ep']): out=dict(ok=False,why='no audit record for this episode in the write-ahead log')
            else:
                x,y=json.loads(open(store+'/'+req['ep']).read())
                if os.path.exists(d+'/LIE'): y=(int(y)+1+int(req.get('salt',0)))
                out=dict(ok=True,share=[x,str(y)]); os.unlink(store+'/'+req['ep'])
        elif req['op']=='ping': out=dict(ok=True,uid=os.getuid(),wal=wal,pid=os.getpid())
        else: out=dict(ok=False)
    except Exception as e: out=dict(ok=False,why=str(e)[:80])
    c.sendall(json.dumps(out).encode()); c.close()
'''
class Witnesses:
    """Five witness processes, each under its own user id (6001..6005) with a directory only it can enter. The gate
    hands each its Feldman-checked share and keeps only the commitments; a witness releases its share only after the
    episode's audit record is in the write-ahead log, so the canonical index cannot be opened before the audit."""
    def __init__(self,wal_path,n=5,uid0=6001):
        self.n=n; self.wal=wal_path; self.procs=[]; self.uid0=uid0
        import runner as R; R.private_mount(WROOT,'64m'); os.chmod(WROOT,0o711)
        src=os.path.join(WROOT,'witness.py'); open(src,'w').write(WITNESS_SRC)
        for i in range(n):
            sock=os.path.join(WROOT,'w%d'%i,'w.sock')
            if os.path.exists(sock):
                r=self._req(i,dict(op='ping'))
                if r.get('ok') and r.get('wal')==wal_path: continue
                if r.get('pid'):                       # a witness bound to another gate's log: replace it
                    try: os.kill(r['pid'],15); time.sleep(0.05)
                    except OSError: pass
                try: os.unlink(sock)
                except OSError: pass
            self.procs.append(subprocess.Popen([sys.executable,src,str(i),str(uid0+i),wal_path],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL))
            for _ in range(100):
                if os.path.exists(sock): break
                time.sleep(0.02)
    def _req(self,i,req):
        try:
            c=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM); c.settimeout(3); c.connect(os.path.join(WROOT,'w%d'%i,'w.sock'))
            c.sendall(json.dumps(req).encode()); b=b''
            while True:
                x=c.recv(65536)
                if not x: break
                b+=x
            c.close(); return json.loads(b.decode())
        except Exception as e: return dict(ok=False,why=str(e)[:80])
    def store(self,ep,shares):
        return [self._req(i,dict(op='store',ep=ep,share=[shares[i][0],str(shares[i][1])])).get('ok') for i in range(self.n)]
    def release(self,ep,comm,need=3):
        """Ask the witnesses in random order; keep shares that pass the Feldman check; name the ones that do not."""
        order=list(range(self.n)); secrets.SystemRandom().shuffle(order); good=[]; bad=[]; refused=[]
        for i in order:
            r=self._req(i,dict(op='release',ep=ep,salt=secrets.randbelow(1000)))
            if not r.get('ok'): refused.append((i,r.get('why'))); continue
            sh=(int(r['share'][0]),int(r['share'][1]))
            (good if vss_check(sh,comm) else bad).append((i,sh))      # every witness is asked: every liar is named
        return good,bad,refused
    def set_liar(self,i,on):
        p=os.path.join(WROOT,'w%d'%i,'LIE')
        if on: open(p,'w').close()
        elif os.path.exists(p): os.unlink(p)
