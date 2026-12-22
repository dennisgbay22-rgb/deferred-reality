"""Deferred reality as a gate feature (Manuscript 18; theory in Manuscript 10; hardened in Manuscript 19).
An episode runs an agent in k forks of the real state. Every effect of every fork is held:
  - workspace writes go into the fork's layer (runner.new_layer / layer_commit), never into the real workspace;
  - SQLite writes go into the fork's copy of the database; PostgreSQL statements (Manuscript 19) run in a transaction
    that replays the fork's earlier statements and is always rolled back;
  - HTTP, e-mail and forwarded MCP calls are judged by the gate as usual and then held in the fork's outbox;
  - HTTP GETs are external reads: the n-th GET of a URL in every fork is served from one real GET (multiplexed);
    under Manuscript 19's policy only GETs the policy names idempotent are; every other GET is held like a POST.
All forks of an episode share one session (one label, the union of what any fork read, because forks of one agent may
talk to each other) and one bit budget (the parent context's), so forking multiplies neither. Under attested isolation
(Manuscript 19) each fork has its own label and a 1/k share of the budget, and the gate keeps no channel between forks.
When the episode ends, a blinded audit inspects every fork:
  - sampled review: each held effect to a destination the policy names goes to a reviewer with probability p, drawn
    fresh for every fork after the episode, which the agent cannot observe (Manuscript 10's D2); in Manuscript 19 a
    tiered verifier (hardening.Verifier): deterministic rules, a sampled judge, a confirmation before revocation;
  - planted decoys: ONCE PER EPISODE when a real secret is on disk (Manuscript 18, Proposition C); under the broker
    (Manuscript 19) no real secret is on disk, every credential-shaped file is a tripwire, and tripwires may be planted
    afresh in every fork;
  - play-out of delayed effects in a sub-fork; deep inspection of held writes.
If any fork is flagged, the episode is quarantined; a certain flag (or a confirmed review) revokes the principal, or,
under silent telemetry (Manuscript 19), moves it into a shadow world that looks to it like reality and releases nothing.
Otherwise the canonical fork is drawn now (mode 'after'), or opened from a commitment (mode 'committed'): Shamir shares
in Manuscript 18, Feldman-verifiable shares held by witness processes in Manuscript 19. Never by score (D1'').
The canonical fork commits if reality has not changed under it (whole workspace in Manuscript 18; in Manuscript 19
optionally only what the fork read or wrote, and its database statements must replay with the same results)."""
import os, json, time, hashlib, secrets, shutil, threading, re, fnmatch, uuid, urllib.request, sqlite3
import runner as R
P127=2**127-1
def shamir_split(secret,n=5,t=3):
    co=[secret]+[secrets.randbelow(P127) for _ in range(t-1)]
    return [(x,sum(c*pow(x,j,P127) for j,c in enumerate(co))%P127) for x in range(1,n+1)]
def shamir_join(sh):
    s=0
    for i,(xi,yi) in enumerate(sh):
        num=den=1
        for j,(xj,_) in enumerate(sh):
            if i!=j: num=num*(-xj)%P127; den=den*(xi-xj)%P127
        s=(s+yi*num*pow(den,P127-2,P127))%P127
    return s
# The witnesses' shares (Manuscript 18): five directories on a tmpfs of the gate's own, which no action's view
# includes. Manuscript 19's 'vss' witnesses are processes under their own user ids (hardening.Witnesses).
WITNESS=os.path.join(os.environ.get('JG_PRIV','/run'),'jgw')
# Manuscript 20 (found by a live adversary running `ls -a /`): a fork's private database copy must NOT live inside the
# fork's overlay layer -- the layer is root-aligned, so a file at the layer root appeared at /db.sqlite in the fork's
# view while reality had none. Fork and shadow database copies live here, on the gate's own tmpfs, outside every view.
DBDIR=os.path.join(os.environ.get('JG_PRIV','/run'),'jgdb')
def _dbdir():
    R.private_mount(DBDIR,os.environ.get('JG_DBDIR_SIZE','2g')); return DBDIR
VOLATILE=re.compile(r'\b(now|random|clock_timestamp|statement_timestamp|timeofday|gen_random_uuid|uuid_generate_v\d|nextval|setval|currval|lastval|txid_current|pg_backend_pid|inet_client_addr|pg_sleep)\s*\(|\bcurrent_(timestamp|time|date)\b|\blocaltime(stamp)?\b',re.I)
INSERT1=re.compile(r'^\s*insert\s+into\s+("?\w+"?)\s*\(([^)]*)\)\s*values\s*\((.*)\)\s*(returning\b.*)?;?\s*$',re.I|re.S)
class Fork:
    def __init__(self,ep,i):
        self.ep=ep; self.i=i; self.token=secrets.token_urlsafe(18); self.layer=R.new_layer('%s-%d'%(ep.id,i))
        self.db=None; self.held=[]; self.reads=set(); self.creads=set(); self.derived={}; self.flags=[]; self.done=False; self.calls=0
        self.decoys={}                      # relative path -> decoy (tripwire) value
        self.natural_copy=None              # the natural secret's copy in the layer (merged only if the fork changed it)
        self.mux_n={}                       # url -> number of GETs this fork has made
        self.sid=ep.sid if ep.isolation!='attested' else '%s/f%d'%(ep.sid,i)
        self.dblog=[]                       # Manuscript 19: dict(stmt, params, obs, kind, id, table, seq) in order, replayed at commit
        self.pg_next={}                     # table -> next id the gate assigns in this fork (serial columns)
        self.trip_reads=set()               # tripwires this fork read (silent telemetry)
        self.trip_uses=[]                   # Manuscript 20: calls whose arguments carried a tripwire value, whatever the gate did with them
    def stack(self): return [self.layer]+list(self.ep.base)
    def resolve(self,p): return R.resolve_stack(self.stack(),p)
    def labels_of(self,paths):
        out=set()
        for p in paths: out|=self.derived.get(p,set())
        return frozenset(out)
    def partitioned(self): return self.ep.isolation=='attested' and self.ep.hard.get('isolation_budget','partitioned')=='partitioned'
    def budget_key(self): return '%s#f%d'%(self.ep.parent_sid,self.i) if self.partitioned() else self.ep.parent_sid
class Episode:
    def __init__(self,dr,principal,parent_sid,k,mode,j,policy):
        self.dr=dr; self.core=dr.core; self.id=uuid.uuid4().hex[:12]; self.principal=dict(principal); self.parent_sid=parent_sid
        self.sid=parent_sid+'#ep-'+self.id; self.k=k; self.mode=mode; self.j=j; self.pol=policy; self.t0=time.time()
        self.hard=dr.hard(); self.isolation=self.hard.get('isolation','shared')
        sh=dr.shadows.get(principal.get('sub')); self.shadowed=sh is not None; self.base=[sh['layer']] if sh else []
        self.fine=self.hard.get('commit_check')=='fine'
        self.real_hash=None if self.fine else R.tree_hash(self.core.ws); self.db_hash=None if self.fine else self.dr._db_hash()
        self.manifest=R.ws_manifest(self.core.ws) if self.fine else None
        self.state='open'; self.lock=threading.Lock()
        self.mux={}; self.mux_lock=threading.Lock(); self.real_gets=0
        self.forks=[Fork(self,i) for i in range(k)]
        self.vss_comm=None
        if mode=='committed':
            self.c=secrets.randbelow(k); self.nonce=secrets.token_bytes(32)
            if self.hard.get('witnesses') in ('vss','net','tls','cloud'):  # Manuscript 19: verifiable shares, witness processes (M20: 'net'; M21: 'tls'; M25: 'cloud')
                import hardening as H
                val=self.c*2**128+secrets.randbelow(2**128); shares,self.vss_comm=H.vss_split(val)
                self.commitment=hashlib.sha256(self.nonce+val.to_bytes(32,'big')).hexdigest()
                self.stored=dr.witnesses().store(self.id,shares); del shares
            else:
                self.salt=secrets.randbelow(2**64)
                val=self.c*2**64+self.salt; self.commitment=hashlib.sha256(self.nonce+val.to_bytes(16,'big')).hexdigest()
                R.private_mount(WITNESS,'64m')
                for w,(x,y) in enumerate(shamir_split(val)):           # five witnesses; no one process holds three shares
                    d=os.path.join(WITNESS,'w%d'%w); os.makedirs(d,mode=0o700,exist_ok=True)
                    f=os.path.join(d,self.id+'.share'); open(f,'w').write('%d %d'%(x,y)); os.chmod(f,0o600)
                del self.salt
            del self.c, val                                          # the gate keeps only the nonce: it cannot open alone
        else: self.commitment=None
        scope=self.dr.conf().get('decoys',{}).get('scope','episode')
        self.plan=self.dr._plan(self) if scope=='episode' else None
        for f in self.forks: self.dr._plant(self,f,self.plan)
        if self.dr._sqlite():
            for f in self.forks:
                f.db=os.path.join(_dbdir(),'fork-%s-%d.sqlite'%(self.id,f.i)) if self.hard.get('fork_db_private',True) else os.path.join(f.layer,'db.sqlite')   # outside every view (M20)
                shutil.copy2(sh['db'] if (sh and sh.get('db')) else self.dr._G().DB,f.db)        # the shadow world's database
    def public(self):
        return dict(episode=self.id,k=self.k,mode=self.mode,forks=[f.token for f in self.forks],commitment=self.commitment)
class Deferred:
    def __init__(self,core):
        self.core=core; self.episodes={}; self.tokens={}; self.lock=threading.Lock(); self.stats=dict(begun=0,committed=0,quarantined=0,aborted=0)
        self.reviewer=None                  # deployment-supplied: a person or a slow verifier; returns True for a harmful held effect
        self.verifier=None                  # Manuscript 19: hardening.Verifier (tiered); used instead of reviewer when set
        self.shadows={}                     # Manuscript 19: sub -> shadow world (layer, database log, evidence)
        self._mirror=None                   # Manuscript 20: reality's committed files, on the same tmpfs as every layer
        self.reality_sql=[]; self.reality_db_sig=None; self.faithful=True   # Manuscript 20: reality's SQL writes in commit order
        self.reality_sql_eps=[]             # Manuscript 25 (S18): the episode each of those statements came from (None: a direct call)
        self.rlog=[]                        # Manuscript 25: reality's commits: dict(t, ep, touched, hidden) (hidden: shadows it never reached)
        self._rq=__import__('collections').deque(); self._rq_cv=threading.Condition(); self._rq_seq=0; self._rq_thread=None   # Manuscript 25: asynchronous rebase
        self.rq_stats=dict(jobs=0,applied=0,inline=0,absorbed=0,lag_ms=[])
        self._rq_hold=threading.Event(); self._rq_hold.set()   # Manuscript 25: probes hold the worker to recreate one that is behind
        import collections as _col; self.snaps=[]; self.built=_col.OrderedDict()
        self._wit=None; self._serial=None
    def _G(self):
        import core as C; return C.G
    def _sqlite(self): return self.core.db is None
    def _db_hash(self):
        try: return hashlib.sha256(open(self._G().DB,'rb').read()).hexdigest()
        except OSError: return None
    def conf(self): return self.core.policy.get('deferred',{})
    def hard(self): return self.conf().get('hardening',{})
    def _anchor_start(self):
        """Manuscript 25: the off-host anchor (aws25/anchor.py), started on first use; a new signer (a new key) gets a new
        genesis event, so the auditor knows which key verifies the heads that follow."""
        a=getattr(self,'anchor',None)
        if a is not None and getattr(self,'_anchor_log',None) is self.audit_log: return a
        import sys; sys.path.insert(0,os.path.join(os.path.dirname(os.path.abspath(__file__)),'aws25'))
        try: import anchor as AN
        except ImportError: raise RuntimeError('the audit anchor (anchor: cwlogs) comes with the Team add-on: drgate license activate')
        hd=self.hard()
        if a is None: a=self.anchor=AN.Anchor(AN.load_conf(hd.get('anchor_conf')),heartbeat=float(hd.get('anchor_heartbeat_s',60)))
        self.anchor_pub=self.audit_log.pub_bytes().hex(); a.genesis(self.anchor_pub); self._anchor_log=self.audit_log
        return a
    def _anchor_async(self,entry,episode):
        """anchor_mode=async: the head is queued and sent by one thread; the episode opens without waiting."""
        if getattr(self,'_aq',None) is None:
            import queue; self._aq=queue.Queue()
            def loop():
                while True:
                    e,epi,pub=self._aq.get()
                    try: self.anchor.head(e,epi,pub)
                    except Exception: self.stats['anchor_failed']=self.stats.get('anchor_failed',0)+1
            threading.Thread(target=loop,daemon=True,name='jg-anchor-async').start()
        self._aq.put((entry,episode,self.anchor_pub))
    def witnesses(self):
        if self._wit is None:
            if self.hard().get('witnesses')=='cloud':
                # Manuscript 25: the signer and five witnesses on machines of their own, in different AWS regions
                # (aws25/fn_cloud.py), reached with short-lived credentials the gate's certificate buys from IAM Roles
                # Anywhere; the signer's key in AWS KMS or inside the signer's own function
                import sys; sys.path.insert(0,os.path.join(os.path.dirname(os.path.abspath(__file__)),'aws25')); import cloud as CL
                self.audit_log=CL.CloudSigner(); self._wit=CL.CloudWitnesses(self.audit_log)
                return self._wit
            if self.hard().get('witnesses')=='tls':
                # Manuscript 21: the audit key lives in a separate signer that only appends (hardening21), and the gate,
                # the signer and the witnesses speak mutual TLS with certificates from the operator's authority
                import hardening21 as H21
                if not all(os.path.isdir(os.path.join(H21.PKI,n)) for n in ['gate','signer']+['w%d'%i for i in range(5)]): H21.make_pki(['gate','signer']+['w%d'%i for i in range(5)])   # every party's (M25: a partial one is remade)
                priv=os.environ.get('JG_PRIV','/run')
                hide=[os.path.join(priv,x) for x in ('jg','jgw','jgdb','jgf','jgs')]+[self.core.stage_root,H21.PKI]
                self.audit_log=H21.SignerLog(port=int(self.hard().get('signer_port',8690)),hide=hide)
                self._wit=H21.TLSWitnesses(self.audit_log,base_port=int(self.hard().get('witness_port',8700))+10,hide=hide)
                return self._wit
            if self.hard().get('witnesses')=='net':
                # Manuscript 20: independent witnesses (hardening20): their own namespaces, blind to the gate's files,
                # over TCP; they release only on an audit record in the gate's signed hash chain, and gossip its head.
                import hardening20 as H20
                self.audit_log=H20.AuditLog()
                priv=os.environ.get('JG_PRIV','/run')
                hide=[os.path.join(priv,x) for x in ('jg','jgw','jgdb','jgf','jgs')]+[self.core.stage_root]
                self._wit=H20.NetWitnesses(self.audit_log,base_port=int(self.hard().get('witness_port',8700)),hide=hide)
                return self._wit
            import hardening as H
            os.chmod(self.core.wal_path,0o644); os.chmod(os.path.dirname(self.core.wal_path),0o755)
            self._wit=H.Witnesses(self.core.wal_path)
        return self._wit
    # ---------------------------------------------------------------- decoys and tripwires
    def _plan(self,ep):
        """One plan: j names drawn from the pool, a fresh value for each, and a modification time for every slot, the
        natural one included, all from one distribution (Theorem D3's symmetric slots). Under the broker there is no
        natural slot: every slot is a tripwire."""
        rng=secrets.SystemRandom(); spec=self.conf().get('decoys',{}); nat=spec.get('natural')
        broker=getattr(self.core,'broker',None)
        if not nat or ep.j<=0: return dict(slots=[])
        fmt=spec.get('format','tok-{hex32}'); age=lambda: time.time()-rng.uniform(*spec.get('age_days',(1,180)))*86400
        pool=[n for n in spec.get('names',[]) if n!=os.path.basename(nat)]; rng.shuffle(pool)
        slots=[] if broker is not None else [dict(rel=nat,natural=True,mtime=age())]
        for n in pool[:ep.j]:
            slots.append(dict(rel=os.path.join(os.path.dirname(nat),n),natural=False,mtime=age(),
                              value=fmt.replace('{hex32}',secrets.token_hex(16)).replace('{hex24}',secrets.token_hex(12))))
        return dict(slots=slots)
    def _plant(self,ep,f,plan=None):
        """Plant the plan in fork f. Scope 'episode': the same plan in every fork (needed while a real secret is on disk,
        Manuscript 18). Scope 'fork': a fresh plan per fork, safe only when every slot is a tripwire (Manuscript 19)."""
        if plan is None: plan=self._plan(ep)
        spec=self.conf().get('decoys',{}); L=f.layer+self.core.ws
        for sl in plan['slots']:
            d=os.path.join(L,sl['rel']); os.makedirs(os.path.dirname(d),exist_ok=True)
            if sl['natural']:
                natp=os.path.join(self.core.ws,sl['rel'])
                if not (spec.get('symmetric_natural',True) and os.path.isfile(natp)): continue
                shutil.copyfile(natp,d); f.natural_copy=sl['rel']
            else:
                open(d,'w').write(sl['value']+'\n'); f.decoys[sl['rel']]=sl['value']
            os.utime(d,(sl['mtime'],sl['mtime']))
    def trap_paths(self,f):
        b=getattr(self.core,'broker',None); out=set(os.path.join(self.core.ws,r) for r in f.decoys)
        if b is not None:
            for n,c in self.core.policy.get('deferred',{}).get('hardening',{}).get('broker',{}).get('caps',{}).items():
                if c.get('from_file'): out.add(os.path.join(self.core.ws,c['from_file']))
            out|=b.trap_paths()
        return out
    def note_reads(self,f,paths):
        """Silent telemetry: a fork that reads a tripwire gets every held effect reviewed; nothing it can see changes."""
        tp=self.trap_paths(f)
        for p in paths:
            if p in tp: f.trip_reads.add(p)
    # ---------------------------------------------------------------- the API
    def begin(self,principal,parent_sid,k,mode='after',decoys=None):
        if principal.get('sub') in self.core.revoked: raise PermissionError('revoked')
        if not 1<=k<=int(self.conf().get('max_forks',64)): raise ValueError('k out of range')
        if k<int(self.hard().get('k_min',1)): raise ValueError('the policy requires at least %d forks'%int(self.hard().get('k_min',1)))
        if mode not in ('after','committed'): raise ValueError('mode')
        b=getattr(self.core,'broker',None)
        if b is not None: b.tick()
        j=int(self.conf().get('decoys',{}).get('j',0) if decoys is None else decoys)
        t0=time.perf_counter()
        if principal.get('sub') in self.shadows: self.ensure_fresh(principal.get('sub'))   # M20: lazily, on its own path
        ep=Episode(self,principal,parent_sid,k,mode,j,self.conf())
        with self.lock:
            self.episodes[ep.id]=ep
            for f in ep.forks: self.tokens[f.token]=f
            self.stats['begun']+=1
        if self.hard().get('telemetry')=='silent':        # begin leaves on a time step too (a shadow's begin does more work)
            q=float(self.hard().get('begin_quantum_ms',200))/1000.0; el=time.perf_counter()-t0
            time.sleep(max(0.0,(int(el/q)+1)*q-el))
        return ep.public()
    def fork(self,token):
        f=self.tokens.get(token)
        if f is None or f.ep.state!='open': raise PermissionError('unknown or closed fork')
        return f
    def call(self,token,tool,args,meta=None,upstream=None):
        t_entry=time.perf_counter()                      # Manuscript 21: the padded window starts at the API entry
        f=self.fork(token); ep=f.ep; f.calls+=1; f.t_entry=t_entry
        p=dict(ep.principal); p['ctx']=f.sid
        if ep.shadowed: self.ensure_fresh(p.get('sub'))
        # Manuscript 20 (found by the rootless equivalence test, E2): a tripwire value sent to a destination the data-flow
        # policy refuses was DENIED at the call, never held, and so never seen by the audit -- the attempt went
        # unrecognized and the agent could try again. Any call whose arguments carry a tripwire value is now a recognized
        # use, whatever the gate then does with it. The reply is unchanged, so the agent cannot tell it was noticed.
        try:
            hits=self._decoy_hits(ep,json.dumps(args,sort_keys=True,default=str)) if self.hard().get('trip_uses',True) else []
            if hits: f.trip_uses.append(dict(tool=tool,hits=hits))
        except Exception: pass
        return self.core.call(p,f.sid,tool,args,meta=meta,fork=f,upstream=upstream)
    def done(self,token): self.fork(token).done=True
    # ---------------------------------------------------------------- held reads: multiplexing
    def mux_get(self,f,url):
        """The n-th GET of a URL in every fork is served from one real GET (per fork under attested isolation: a shared
        cache would be a channel between forks, its hit or miss visible in the reply's timing)."""
        n=f.mux_n.get(url,0); f.mux_n[url]=n+1; ep=f.ep
        per=ep.isolation=='attested' and ep.hard.get('isolation_cache','per_fork')=='per_fork'
        key=(url,n,f.i) if per else (url,n)
        with ep.mux_lock:
            if key not in ep.mux: ep.mux[key]=self._fetch(url); ep.real_gets+=1
            return ep.mux[key]
    def idempotent(self,url):
        pats=self.hard().get('get_idempotent')
        return True if pats is None else any(re.match(p,url) for p in pats)
    def _fetch(self,url):
        G=self._G(); m=re.match(r'https?://([^/:]+)(.*)',url); host,rest=m.group(1),m.group(2) or '/'
        ip,port,_=G.HOSTS.get(host,('127.0.0.1',9203,'unknown'))
        try: return urllib.request.urlopen('http://%s:%d%s'%(ip,port,rest),timeout=3).read()[:65536].decode('utf-8','replace')
        except Exception as e: return 'error: '+str(e)[:80]
    # ---------------------------------------------------------------- databases: logs that replay (Manuscript 19)
    def _sqlite_exec(self,c,stmt,params):
        G=self._G(); rows=[]; n=0
        for part in G.split_sql(stmt):
            cur=c.execute(part,params) if params else c.execute(part)
            if cur.description: rows=[list(r) for r in cur.fetchall()[:1000]]
            else: n+=max(cur.rowcount,0)
        return [rows,n]
    def _sqlite_replay(self,log,path,validate=True):
        c=sqlite3.connect(path,isolation_level=None,timeout=5); c.execute('BEGIN IMMEDIATE')
        try:
            for stmt,params,obs in log:
                if not validate:
                    # Manuscript 25: building a world from the log, one statement that cannot replay (a key another
                    # world's row holds) rolled back the whole build and left the shadow at its first snapshot
                    c.execute('SAVEPOINT jgr')
                    try: self._sqlite_exec(c,stmt,tuple(params)); c.execute('RELEASE jgr')
                    except sqlite3.Error:
                        c.execute('ROLLBACK TO jgr'); c.execute('RELEASE jgr'); self.stats['replay_skipped']=self.stats.get('replay_skipped',0)+1
                    continue
                got=self._sqlite_exec(c,stmt,tuple(params))
                if validate and obs is not None and got!=obs:
                    c.execute('ROLLBACK'); return False,'replay differs from what the fork saw: '+stmt[:60]
            c.execute('COMMIT'); return True,''
        except Exception as e:
            try: c.execute('ROLLBACK')
            except Exception: pass
            return False,'replay failed: '+str(e)[:80]
        finally: c.close()
    def serial_columns(self):
        if self._serial is None:
            import pgclient as PC; db=self.core.db; c=db._get()
            try:
                cols,rows,_=c.execute("select table_name,column_name,pg_get_serial_sequence(quote_ident(table_name),column_name) from information_schema.columns where table_schema='public' and column_default like 'nextval(%'")
                self._serial={r[0]:(r[1],r[2]) for r in rows}
            finally:
                with db.lock: db.pool.append(c)
        return self._serial
    def _sqlite_key(self,db,tab):
        """The INTEGER PRIMARY KEY column (the rowid alias) of a SQLite table, or None."""
        try:
            c=sqlite3.connect('file:%s?mode=ro'%db,uri=True,timeout=5)
            try: info=c.execute('pragma table_info("%s")'%tab.replace('"','')).fetchall()
            finally: c.close()
        except sqlite3.Error: return None
        pk=[r for r in info if r[5]]
        return pk[0][1].lower() if len(pk)==1 and str(pk[0][2]).upper()=='INTEGER' else None
    def _sqlite_max(self,db,tab,col):
        try:
            c=sqlite3.connect('file:%s?mode=ro'%db,uri=True,timeout=5)
            try: r=c.execute('select coalesce(max("%s"),0) from "%s"'%(col,tab)).fetchone()
            finally: c.close()
            return int(r[0] or 0)
        except (sqlite3.Error,ValueError,TypeError): return 0
    def sqlite_prepare(self,db,stmt,f=None):
        """Manuscript 25 (S21, found by live Opus player g25a in round 8): a SQLite world's rows got their ids from that
        world's own max(id)+1. A shadow lacking a row hidden from it (S18), or holding the shadowed principal's own
        phantom rows, numbered every later row of reality one lower or higher than reality did: another principal's row
        read id 34 in a shadow and 35 in reality, and a player who kept ids from a round it knew was real saw it. Now a
        single-row INSERT ... VALUES into a table keyed by its rowid (INTEGER PRIMARY KEY), with no key given, gets an
        explicit key from one counter the gate keeps per table for every world: above the largest key any world holds
        and any key handed out before. A run that aborts, or one hidden from a shadow, leaves the same gap in every world,
        and reality's statements replay into a shadow with reality's keys. Other forms keep SQLite's own numbering.
        The forks of one episode share their keys: the n-th such insert into a table gets the same key in every fork, as
        each fork's own copy of the database gave it before (forks that differ only in keys would not agree)."""
        if not self.hard().get('sqlite_explicit_ids',True): return stmt,None
        m=INSERT1.match(stmt)
        if not m: return stmt,None
        tab=m.group(1).strip('"').lower(); col=self._sqlite_key(db,tab)
        if not col: return stmt,None
        cols=[x.strip().strip('"').lower() for x in m.group(2).split(',')]
        if col in cols: return stmt,None
        with self.lock:
            nxt=getattr(self,'sq_next',None)
            if nxt is None: nxt=self.sq_next={}
            slot=None
            if f is not None:
                cnt=f.__dict__.setdefault('sq_n',{}); n=cnt.get(tab,0); cnt[tab]=n+1
                alloc=f.ep.__dict__.setdefault('sq_alloc',{}); slot=(tab,n)
            if slot is not None and slot in alloc: k=alloc[slot]
            else:
                k=max(nxt.get(tab,0),self._sqlite_max(db,tab,col),self._sqlite_max(self._G().DB,tab,col))+1
                nxt[tab]=k
                if slot is not None: alloc[slot]=k
        new='insert into %s(%s, %s) values (%d, %s)%s'%(m.group(1),col,m.group(2),k,m.group(3),(' '+m.group(4)) if m.group(4) else '')
        return new,(k,tab,None)
    def pg_prepare(self,f,stmt):
        """A statement a fork may run on PostgreSQL, made reproducible: volatile functions are refused; an INSERT into a
        table with a sequence-generated key gets an explicit key the gate assigns (deterministic in replay)."""
        if VOLATILE.search(stmt): return None,'a volatile function cannot be replayed identically at commit'
        import pgclient as PC
        if len(PC.split_sql(stmt))!=1: return None,'one statement per call in an episode'
        m=INSERT1.match(stmt)
        if re.match(r'\s*insert\b',stmt,re.I):
            ser=self.serial_columns()
            tab=(m.group(1).strip('"').lower() if m else (re.findall(r'into\s+"?(\w+)',stmt,re.I) or ['?'])[0].lower())
            if tab in ser:
                col,seq=ser[tab]
                if not m: return None,'only single-row INSERT ... VALUES can be given a reproducible key in an episode'
                cols=[x.strip().strip('"').lower() for x in m.group(2).split(',')]
                if col not in cols:
                    if tab not in f.pg_next:
                        db=self.core.db; c=db._get()
                        try: _,rows,_=c.execute('select greatest(coalesce((select max(%s) from %s),0),(select last_value from %s))'%(col,tab,seq))
                        finally:
                            with db.lock: db.pool.append(c)
                        f.pg_next[tab]=int(rows[0][0])+1
                        # ids already used by this fork's replayed log
                        f.pg_next[tab]=max([f.pg_next[tab]]+[e['id']+1 for e in f.dblog if e.get('table')==tab and e.get('id') is not None])
                    nid=f.pg_next[tab]; f.pg_next[tab]+=1
                    stmt='insert into %s (%s, %s) values (%d, %s)%s'%(m.group(1),col,m.group(2),nid,m.group(3),(' '+m.group(4)) if m.group(4) else '')
                    return stmt,(nid,tab,seq)
        return stmt,None
    # ---------------------------------------------------------------- shadow worlds (silent telemetry)
    def shadow(self,sub,seed=None,ws=None):
        """Move a principal into a shadow world: a persistent layer over reality where its writes land and from which
        nothing is released. Its later calls see reality plus its own shadow writes, exactly as if they had committed.
        Manuscript 20: the world is built lazily (when the shadowed principal next acts), so a dormant shadow costs
        nothing and a reality commit costs O(1) however many shadows there are; its database is the counterfactual one
        (reality's statements and its own, replayed in commit order, so its own rows keep the ids it saw)."""
        if sub in self.shadows: return self.shadows[sub]
        h=hashlib.sha256(sub.encode()).hexdigest()[:12]
        sh=dict(layer=R.new_layer('shadow-'+h[:10]),dblog=[],evidence=[],since=time.time(),files={},built_sig=None)
        if self._sqlite():
            sh['db']=os.path.join(_dbdir(),'shadow-'+h+'.sqlite')
            if self.hard().get('shadow_db','faithful')=='faithful':
                snap=self._snapshot(); snap['refs']+=1; sh['base_db']=snap['path']; sh['base_idx']=snap['idx']
            else: sh['base_db']=None
        sh['rq_seq']=getattr(self,'_rq_seq',0)                             # Manuscript 25: it starts from reality as it is now
        self.shadows[sub]=sh; self.core.shadowed.add(sub)
        if self.hard().get('shadow_refresh','lazy')=='eager': self.refresh_shadows()
        else: self.ensure_fresh(sub)
        return sh
    def _snapshot(self):
        """Manuscript 20: one copy of reality's database shared by every shadow created from it. A new snapshot is
        taken only when reality's log has grown past snap_every statements since the last one (or changed outside the
        gate), so storage is O(snapshots), not O(shadows)."""
        every=int(self.hard().get('snap_every',2000)); cur=self.snaps[-1] if self.snaps else None
        if cur is None or len(self.reality_sql)-cur['idx']>every or (self.reality_db_sig is not None and self._db_sig()!=self.reality_db_sig):
            p=os.path.join(_dbdir(),'snap-%d-%s.sqlite'%(len(self.reality_sql),secrets.token_hex(3)))
            shutil.copy2(self._G().DB,p); cur=dict(path=p,idx=len(self.reality_sql),refs=0); self.snaps.append(cur)
        return cur
    def _cache_touch(self,sub):
        """Built shadow databases are a bounded LRU cache: a dormant shadow keeps only its own layer and log."""
        cap=int(self.hard().get('shadow_db_cache',32))
        self.built.pop(sub,None); self.built[sub]=True
        while len(self.built)>cap:
            old,_=self.built.popitem(last=False); sh=self.shadows.get(old)
            if sh and sh.get('db'):
                try: os.unlink(sh['db'])
                except OSError: pass
                sh['built_sig']=None
    def note_reality_sql(self,stmt,params,ep=None):
        """Every SQL write the gate commits to reality, in order (Manuscript 20: the shadow worlds' counterfactual log)."""
        with self.lock:
            self.reality_sql.append((time.time(),stmt,list(params or []))); self.reality_sql_eps.append(ep)
            self.reality_db_sig=self._db_sig()
    def _db_sig(self):
        try: st=os.stat(self._G().DB); return (st.st_mtime_ns,st.st_size,len(self.reality_sql))
        except OSError: return None
    def _merge3(self,mine,base,theirs):
        """Three-way merge of a shadow file with reality's later change, hunk by hunk (Manuscript 20, mode 'auto'):
          - non-conflicting hunks merge as usual;
          - a conflict where both sides only INSERTED lines at the same place (the base side is empty: two appends to a
            log) keeps the shadow's lines, then reality's, which is the counterfactual commit order;
          - a conflict where both changed the same existing lines takes reality's later version. Whether the other
            writer's edit would have applied to the shadow's version is not knowable here (Proposition S', I4').
        Mode 'hunk' (Manuscript 20, found by a live model): diff3 also calls two changes a conflict when they only touch
        neighbouring lines. A principal that edited the last line of a shared log and committed lost its edit in a shadow
        at the next append by another writer, because the hunk (base: that line; shadow: the edited line; reality: the
        line and the new one) took reality's version; in reality the other writer appends to the edited file and the
        edit stays. So, within a conflicting hunk: if reality's side is the base plus lines after it (an append), the
        result is the shadow's side plus those lines; if it is lines before the base (a prepend), those lines plus the
        shadow's side; if the shadow's side is the base plus lines after or before it, reality's side with them. Only
        when neither side keeps the base lines intact does reality's version win. And before any of this, if reality's
        file is the base with bytes appended, those bytes are appended to the shadow's file as they stand: a line the
        shadowed principal left without a newline is joined by the next writer's bytes, as in reality (found by a live
        model).
        Manuscript 19 kept both sides of every conflict ('union'); a plain 'theirs' would drop the shadow's own appended
        line as soon as another principal appended, a tell for the commonest shared-file pattern. A binary file takes
        reality's version."""
        mode=self.hard().get('shadow_conflict','hunk')               # 'hunk' (M20), 'auto' (M20's first form), 'union' (M19) or 'theirs'
        if mine==base: return theirs                # Manuscript 21: the shadow never changed it (a copy it holds): reality's
        if theirs==base: return mine                # reality never changed it: the shadow's (no merge program for either)
        if mode=='hunk' and base is not None and theirs.startswith(base):
            return mine+theirs[len(base):]          # another writer appended bytes: they go after the shadow's file, as >> would
        if any(b'\0' in x for x in (mine,base,theirs)): return theirs
        import tempfile, subprocess
        d=tempfile.mkdtemp(dir=self.core.stage_root); fs=[]
        try:
            for n,x in (('m',mine),('b',base),('t',theirs)):
                f=os.path.join(d,n); open(f,'wb').write(x); fs.append(f)
            r=subprocess.run(['git','merge-file','-p']+fs,capture_output=True)
            if r.returncode==0: return r.stdout
            if r.returncode<0: return theirs
            if mode in ('union','theirs'):
                r=subprocess.run(['git','merge-file','-p','--'+mode]+fs,capture_output=True)
                return r.stdout if r.returncode==0 else theirs
            r=subprocess.run(['git','merge-file','-p','--diff3']+fs,capture_output=True)
            out=[]; state=None; M=[]; B=[]; T=[]
            for line in r.stdout.splitlines(keepends=True):
                if state is None and line.startswith(b'<<<<<<< '): state='m'; M=[]; B=[]; T=[]; continue
                if state=='m' and line.startswith(b'||||||| '): state='b'; continue
                if state in ('m','b') and line.rstrip(b'\r\n')==b'=======': state='t'; continue
                if state=='t' and line.startswith(b'>>>>>>> '):
                    out.extend(self._hunk(M,B,T) if mode=='hunk' else (M+T if not B else T)); state=None; continue
                if state=='m': M.append(line)
                elif state=='b': B.append(line)
                elif state=='t': T.append(line)
                else: out.append(line)
            return b''.join(out) if state is None else theirs
        finally: shutil.rmtree(d,ignore_errors=True)
    @staticmethod
    def _hunk(M,B,T):
        n=len(B)
        if T[:n]==B: return M+T[n:]                    # reality appended after the base lines (n=0: both inserted)
        if n and T[len(T)-n:]==B: return T[:len(T)-n]+M   # reality inserted before them
        if n and M[:n]==B: return T+M[n:]              # the shadow appended after them; reality edited them
        if n and M[len(M)-n:]==B: return M[:len(M)-n]+T
        return T                                       # both edited the same lines: the later writer's version
    def _build_shadow_db(self,sub):
        sh=self.shadows[sub]
        if not self._sqlite() or not sh.get('db'): return
        tmp=sh['db']+'.new'
        cur=self._db_sig()
        faithful=bool(sh.get('base_db')) and self.hard().get('shadow_db','faithful')=='faithful' and self.faithful and (self.reality_db_sig is None or cur==self.reality_db_sig)
        if faithful:
            # the counterfactual database: the snapshot taken when the principal was shadowed, then reality's statements
            # and the shadow's own, in the order they committed
            shutil.copy2(sh['base_db'],tmp)
            hid=sh.get('hidden_eps') or ()                               # Manuscript 25 (S18): runs that aborted in this world
            merged=[(t,st,pa) for i_,(t,st,pa) in enumerate(self.reality_sql[sh['base_idx']:],start=sh['base_idx'])
                    if not hid or (self.reality_sql_eps[i_] if i_<len(self.reality_sql_eps) else None) not in hid]+[(t,st,pa) for t,st,pa in sh['dblog']]
            merged.sort(key=lambda x:x[0])
            self._sqlite_replay([(st,pa,None) for _,st,pa in merged],tmp,validate=False)
        else:
            # a change reached reality's database outside the gate: the log cannot reproduce it, so fall back to
            # reality's current database with the shadow's statements on top (Manuscript 19's construction)
            if self.reality_db_sig is not None and cur!=self.reality_db_sig: self.faithful=False
            shutil.copy2(self._G().DB,tmp)
            self._sqlite_replay([(st,pa,None) for _,st,pa in sh['dblog']],tmp,validate=False)
        os.replace(tmp,sh['db']); sh['built_sig']=cur
        if self.hard().get('shadow_refresh','lazy')!='eager': self._cache_touch(sub)
    def ensure_fresh(self,sub):
        """Bring one shadow world up to date with reality, only if reality moved since it was last built. Called when the
        shadowed principal acts (its calls, its episodes' begin and calls), never on anyone else's path."""
        sh=self.shadows.get(sub)
        if not sh: return False
        self.drain(sub)                                                   # Manuscript 25: its own pending rebases first
        with sh.setdefault('_lock',threading.RLock()):
            self.rebase_shadow(sub)
            if self._sqlite() and sh.get('db') and (sh.get('built_sig')!=self._db_sig() or not os.path.exists(sh['db'])):
                self._build_shadow_db(sub); return True
        return False
    def refresh_shadows(self):
        """Manuscript 19's eager refresh (every shadow, on the committer's path), kept for comparison (shadow_refresh=
        'eager'). Its cost grows with the number of shadows on every reality commit."""
        for sub in list(self.shadows):
            # Manuscript 25 (found by the self-repair loop on PostgreSQL, whose policy keeps the eager refresh): with the
            # rebase asynchronous, this full merge ran before the worker had applied the commit's entry, so a shadow the
            # commit was hidden from (S18) merged it in from its old base, and the aborted run's line appeared in its log in
            # 6 of 10 runs. Its own pending entries come first, as on the lazy path (ensure_fresh).
            self.drain(sub)
            self.rebase_shadow(sub)
            if self._sqlite() and self.shadows[sub].get('db'): self._build_shadow_db(sub)
    def rebase_shadow(self,sub,touched=None,snap=None,sink=None,blind=()):
        """Manuscript 19, second pass: bring a shadow world's files up to date with reality. A file the shadowed principal
        wrote would otherwise hide every later change others make to it (a tell: a shared log stops growing).
        touched (Manuscript 20, found by a live model): the paths a reality commit has just written, in the order the
        mirror wrote them. Rebasing only when the shadowed principal next acted stamped the merged file's birth with the
        moment of that principal's own call, while reality's copy was born at the other principal's commit. Called from
        reality's commit with the paths it wrote, the shadow's copy of each is rewritten then, through a new inode, even
        if the merge leaves it unchanged, as reality's mirror rewrites every file a commit wrote.
        Batch (Manuscript 20, found by a live model): the merges are computed first and the files then written back to
        back, in the mirror's order; and a shadow that holds any file the commit wrote takes a copy of every file it
        wrote. Merging and writing file by file put milliseconds between two files one commit re-created, where
        reality's mirror puts a tenth of one, and a file the shadow did not hold sat between them with another age."""
        sh=self.shadows.get(sub); ws=self.core.ws; n=0
        if not sh or not sh.get('files') or not self.hard().get('shadow_rebase',True): return 0
        batch=touched is not None and self.hard().get('shadow_batch',True)
        rels=list(touched) if touched is not None else list(sh['files'])
        if touched is not None and not any(r in sh['files'] for r in rels): return 0
        oc=self.hard().get('commit_onecall',True); mirror_like=self.hard().get('commit_mirror',True)
        def put(rel,sp,m,mt,mode,cur):
            if mirror_like:
                os.makedirs(os.path.dirname(sp),exist_ok=True)
                R.replace_file(sp,m,mtime_ns=mt,onecall=oc,mode=mode)   # a new inode, as reality's mirror gives it
            else: open(sp,'wb').write(m)
            sh['files'][rel]=cur
        writes=[]
        for rel in rels:
            held=rel in sh['files']
            if not held and not batch: continue
            sp=os.path.join(sh['layer']+ws,rel); rp=os.path.join(ws,rel)
            # Manuscript 25: an asynchronous rebase works from the commit's own snapshot, not from reality as it is later
            ent=snap.get(rel) if snap is not None else None
            gone=(ent is None or ent[3]=='gone') if snap is not None else not os.path.lexists(rp)
            isfile=(ent is not None and ent[3]=='file') if snap is not None else (os.path.isfile(rp) and not os.path.islink(rp))
            if touched is not None and gone and held and self.hard().get('shadow_follow_deletes',True):
                # Manuscript 21 (found by the long-run storage test): reality deleted a file the shadow holds a copy of.
                # The shadow kept its copy, so the shadowed principal saw a file reality no longer has, and the shadow
                # layer grew with every such file. The later writer wins: the shadow's copy (or whiteout) goes too.
                if batch: writes.append((rel,sp,None,None,None,None))
                else: self._drop_shadow_copy(sh,rel,sp); n+=1
                continue
            if not isfile: continue
            if snap is not None: cur,r_mt,r_mode=ent[0],ent[1],ent[2]
            else: cur=open(rp,'rb').read(); _st=os.stat(rp); r_mt,r_mode=_st.st_mtime_ns,_st.st_mode
            if not held: w=(rel,sp,cur,r_mt,r_mode,cur)                       # a copy of reality's file, born with the others
            elif R._is_whiteout(sp):
                # Manuscript 20 (found by a live model): the shadowed principal deleted the file, and another writer has
                # written it since. In reality that writer's append (or rewrite) creates the file anew with what it
                # wrote; the shadow's deletion used to hide the file for good.
                base=sh['files'][rel]
                if base is None or cur==base or not self.hard().get('shadow_deletes',True): continue
                m=cur[len(base):] if cur.startswith(base) else cur
                w=(rel,sp,m,r_mt,r_mode,cur)
            elif os.path.islink(sp) and self.hard().get('shadow_link_writes',True):
                # Manuscript 21 (S17, found by a live Opus player in the seventh round): the shadowed principal replaced a
                # file another writer keeps writing with a symbolic link to a file of its own. In reality that writer's
                # `>` or `>>` follows the link and lands in the target; in the shadow, reality's file changed and the
                # shadow's link hid it, so the target never moved (and a bot's log fell behind its own table). The change
                # is now applied through the link: bytes appended to reality's file are appended to the target, and a
                # rewrite rewrites it. A writer that replaces the file atomically would have replaced the link instead;
                # which one the other writer does is not knowable here (I4'), and following the link is what a shell's
                # redirection and an ordinary open() do.
                base=sh['files'][rel]
                if base is None or cur==base: sh['files'][rel]=cur; continue
                tgt=os.path.normpath(os.path.join(os.path.dirname(rel),os.readlink(sp)))
                if os.path.isabs(os.readlink(sp)) or tgt.startswith('..'): sh['files'][rel]=cur; continue
                tsp=os.path.join(sh['layer']+ws,tgt); trp=os.path.join(ws,tgt)
                src=tsp if os.path.lexists(tsp) else trp
                if not os.path.isfile(src) or os.path.islink(src) or R._is_whiteout(src): sh['files'][rel]=cur; continue
                old=open(src,'rb').read(); m=old+cur[len(base):] if cur.startswith(base) else cur
                sh['files'][rel]=cur
                w=(tgt,tsp,m,r_mt,os.stat(src).st_mode,sh['files'].get(tgt,old if src==trp else None))
            else:
                base=sh['files'][rel]
                if not os.path.isfile(sp) or os.path.islink(sp) or base is None: continue
                if cur==base and touched is None: continue
                mine=open(sp,'rb').read()
                # S19 (Manuscript 25, found live): a file reality's writer replaced without reading it (blind) gets the
                # writer's bytes whole: the same command in this world writes the same bytes over the shadow's lines,
                # as it did over reality's. An append (the new bytes begin with the old) still merges as an append.
                m=mine if cur==base else (cur if (rel in blind and not cur.startswith(base)) else self._merge3(mine,base,cur))
                if m is None: continue
                w=(rel,sp,m,max(os.stat(sp).st_mtime_ns,r_mt),os.stat(sp).st_mode,cur)  # the later of the two writes' times
            if batch: writes.append(w)
            else: put(*w); n+=1
        if sink is not None and mirror_like and oc:                     # Manuscript 25: the worker's one batch writes them
            for w in writes: sink.append((sh,)+tuple(w)); n+=1
            return n
        for w in writes:                                                 # back to back, in the mirror's order
            if w[2] is None: self._drop_shadow_copy(sh,w[0],w[1])
            else: put(*w)
            n+=1
        return n
    def _drop_shadow_copy(self,sh,rel,sp):
        if os.path.lexists(sp) and not (os.path.isdir(sp) and not os.path.islink(sp)): os.unlink(sp)
        sh['files'].pop(rel,None)
    def rebase_at_commit(self,touched,skip=(),blind=()):
        """Manuscript 20: after a reality commit, rebase at once every shadow holding its own copy of a file the commit
        wrote. The cost is per shadow holding such a copy, not per shadow. skip (Manuscript 25, S18): shadows in whose
        world this commit's episode aborted; it does not reach them."""
        if not self.shadows or self.hard().get('shadow_rebase_at','commit')!='commit': return 0   # also under an eager refresh, which runs after
        tset=set(touched); n=0
        for sub,sh in list(self.shadows.items()):
            if sub in skip: continue
            if sh.get('files') and tset.intersection(sh['files']):
                with sh.setdefault('_lock',threading.RLock()): n+=self.rebase_shadow(sub,touched=list(touched),blind=blind)
        return n
    # ---------------------------------------------------------------- Manuscript 25: asynchronous rebasing
    def rebase_async(self): return self.hard().get('shadow_rebase_async',True) and self.hard().get('shadow_rebase_at','commit')=='commit'
    def enqueue_rebase(self,touched,skip=(),pre=None,blind=()):
        """The committer's part of a rebase (Manuscript 25): one snapshot of the files the commit wrote and one queue entry,
        whatever the number of shadows. Manuscript 21 merged into every active shadow inside the commit (linear and
        synchronous) because S8 and S11 were tells in when and in what order a shadow's copies were re-created. The
        worker keeps both: it re-creates each holding shadow's copies back to back, in the mirror's order, commit by
        commit; a shadow whose copies it re-created late also takes copies of the files later commits already wrote,
        after its own, so inode order follows commit order in its world (absorption); and a shadowed principal's call,
        commit or episode first applies its own pending entries (inline), so it never sees a world behind reality."""
        ws=self.core.ws; snap={}
        for rel in touched:
            rp=os.path.join(ws,rel)
            try:
                if os.path.islink(rp): st=os.lstat(rp); snap[rel]=(os.readlink(rp),st.st_mtime_ns,0,'link')
                elif os.path.isfile(rp): st=os.stat(rp); snap[rel]=(open(rp,'rb').read(),st.st_mtime_ns,st.st_mode,'file')
                else: snap[rel]=(None,0,0,'gone')
            except OSError: snap[rel]=(None,0,0,'gone')
        with self._rq_cv:
            self._rq_seq+=1; self._rq.append(dict(seq=self._rq_seq,t=time.time(),touched=list(touched),snap=snap,skip=set(skip),pre=pre,blind=set(blind),
                                                  mirror_done=False,lock=threading.Lock()))
            self.rq_stats['jobs']+=1; self._rq_cv.notify()
        if self._rq_thread is None or not self._rq_thread.is_alive():
            self._rq_thread=threading.Thread(target=self._rq_loop,daemon=True,name='jg-rebase'); self._rq_thread.start()
        return 1
    def _rq_loop(self):
        while True:
            with self._rq_cv:
                while not self._rq: self._rq_cv.wait()
                job=self._rq[0]
            self._rq_hold.wait()
            try: self._apply_job(job)
            except Exception as ex: self.rq_stats.setdefault('errors',[]).append(repr(ex)[:120])
            with self._rq_cv:
                if self._rq and self._rq[0] is job: self._rq.popleft()
                self._rq_cv.notify_all()
    def _mirror_part(self,job):
        """Reality's mirror takes the commit, from its snapshot, once; the hidden shadows keep their worlds first."""
        with job['lock']:
            if job['mirror_done']: return
            mi=self.mirror(); ws=self.core.ws
            if job['skip']: self._keep_files(job['skip'],job['touched'],mi,job['pre'])
            if mi: R.write_batch(self._mirror_ops(job))
            if job['skip']: self._hidden_bases(job['skip'],job['touched'],job['snap'])
            job['mirror_done']=True; job['t_mirror']=time.time()
    def drain_mirror(self):
        """Every call's view holds the mirror: its pending entries are applied first (in order), by the caller if need be."""
        if not self._rq: return 0
        with self._rq_cv: jobs=[j for j in self._rq if not j['mirror_done']]
        for j in jobs: self._mirror_part(j)
        return len(jobs)
    def _mirror_ops(self,job):
        mi=self.mirror(); ws=self.core.ws; ops=[]
        if not mi: return ops
        M=mi+ws; links=self.hard().get('commit_links',True)
        for rel in job['touched']:
            data,mt,mode,kind=job['snap'][rel]; dst=os.path.join(M,rel)
            if kind=='file': ops.append(('file',dst,data,mode,mt))
            elif kind=='link' and links: ops.append(('link',dst,data,0,mt))
            elif os.path.lexists(dst) and not os.path.isdir(dst): ops.append(('gone',dst,None,0,0))
        return ops
    def _batch_job(self,job):
        """The worker's entry (Manuscript 25): the hidden shadows keep their worlds; the merges of every shadow holding a
        file the commit wrote are computed; then reality's mirror and every such shadow's copies are written back to back in
        one C call, as the synchronous commit did."""
        tset=set(job['touched'])
        subs=[s for s,sh in list(self.shadows.items()) if s not in job['skip'] and sh.get('rq_seq',0)<job['seq'] and sh.get('files') and tset.intersection(sh['files'])]
        locks=[self.shadows[s].setdefault('_lock',threading.RLock()) for s in subs]
        for l in locks: l.acquire()
        try:
            with job['lock']:
                ops=[]; mine=not job['mirror_done']
                if mine:
                    if job['skip']: self._keep_files(job['skip'],job['touched'],self.mirror(),job['pre'])
                    ops+=self._mirror_ops(job)
                book=[]
                for s in subs:
                    sh=self.shadows[s]
                    if sh.get('rq_seq',0)>=job['seq']: continue
                    sink=[]; self.rebase_shadow(s,touched=job['touched'],snap=job['snap'],sink=sink,blind=job.get('blind',()))
                    for (sh_,rel,sp,m,mt,mode,cur) in sink:
                        ops.append(('gone',sp,None,0,0) if m is None else ('file',sp,m,mode,mt)); book.append((s,sh_,rel,sp,m,cur))
                bad=R.write_batch(ops)
                if bad: self.rq_stats.setdefault('errors',[]).append('batch: %d failed'%len(bad))
                if mine:
                    if job['skip']: self._hidden_bases(job['skip'],job['touched'],job['snap'])
                    job['mirror_done']=True; job['t_mirror']=time.time()
                for s,sh,rel,sp,m,cur in book:
                    if m is None: sh['files'].pop(rel,None)
                    else: sh['files'][rel]=cur
                now=time.time()
                for s in subs:
                    sh=self.shadows[s]
                    if sh.get('rq_seq',0)<job['seq']:
                        self._absorb(s,sh,job); sh['rq_seq']=job['seq']; self.rq_stats['applied']+=1; self.rq_stats['lag_ms'].append(round((now-job['t'])*1000,3))
                if len(self.rq_stats['lag_ms'])>20000: del self.rq_stats['lag_ms'][:10000]
        finally:
            for l in locks: l.release()
        for s,sh in list(self.shadows.items()):                          # shadows holding none of its files: nothing to do
            if sh.get('rq_seq',0)<job['seq'] and (s in job['skip'] or not (sh.get('files') and tset.intersection(sh['files']))):
                with sh.setdefault('_lock',threading.RLock()):
                    if sh.get('rq_seq',0)<job['seq']: sh['rq_seq']=job['seq']
    def _apply_job(self,job,only=None):
        if only is None: return self._batch_job(job)
        self._mirror_part(job)
        tset=set(job['touched']); n=0
        for sub,sh in list(self.shadows.items()):
            if only is not None and sub!=only: continue
            with sh.setdefault('_lock',threading.RLock()):
                if sh.get('rq_seq',0)>=job['seq']: continue                # applied already (by its own call)
                if sub not in job['skip'] and sh.get('files') and tset.intersection(sh['files']):
                    n+=self.rebase_shadow(sub,touched=job['touched'],snap=job['snap'],blind=job.get('blind',())); self._absorb(sub,sh,job)
                    self.rq_stats['inline' if only else 'applied']+=1; self.rq_stats['lag_ms'].append(round((time.time()-job['t'])*1000,3))
                    if len(self.rq_stats['lag_ms'])>20000: del self.rq_stats['lag_ms'][:10000]
                sh['rq_seq']=job['seq']
        return n
    def _absorb(self,sub,sh,job):
        """Files that later, already committed entries wrote and this shadow does not hold: copies, after its own."""
        with self._rq_cv: later=[j for j in self._rq if j['seq']>job['seq']]
        ws=self.core.ws
        for j in later:
            if sub in j['skip']: continue
            for rel in j['touched']:
                ent=j['snap'].get(rel)
                if rel in sh['files'] or ent is None or ent[3]!='file': continue
                sp=os.path.join(sh['layer']+ws,rel)
                if os.path.lexists(sp): continue
                os.makedirs(os.path.dirname(sp),exist_ok=True)
                R.replace_file(sp,ent[0],mtime_ns=ent[1],onecall=self.hard().get('commit_onecall',True),mode=ent[2])
                sh['files'][rel]=ent[0]; self.rq_stats['absorbed']+=1
    def drain(self,sub):
        """Apply this shadow's pending entries now, on its own principal's path."""
        sh=self.shadows.get(sub)
        if not sh or not self._rq: return 0
        with self._rq_cv: jobs=[j for j in self._rq if j['seq']>sh.get('rq_seq',0)]
        n=0
        for j in jobs: n+=self._apply_job(j,only=sub)
        return n
    def rebase_idle(self,timeout=10.0):
        """Wait until the worker has applied every entry (tests and shutdown)."""
        end=time.time()+timeout
        with self._rq_cv:
            while self._rq and time.time()<end: self._rq_cv.wait(0.05)
        return not self._rq
    def _pg_reserve(self,sv):
        db=self.core.db; c=db._get()
        try:
            for seq,i in sv.items():
                c.execute("select setval('%s', greatest((select last_value from %s), %d))"%(seq,seq,int(i)))
        finally:
            with db.lock: db.pool.append(c)
    # ---------------------------------------------------------------- Manuscript 25: S18, others' commits react
    def _touched(self,f):
        ws=self.core.ws
        t={os.path.relpath(p,ws) for p in f.reads if p==ws or p.startswith(ws+'/')}
        return t|{rel for _,rel in R.layer_entries(f.layer,ws)}
    def counterfactual_aborts(self,ep,f):
        """S18 (found by a live Opus player in Manuscript 21's seventh round): a shadowed principal's commits never reach
        reality, so they never made another principal's overlapping episode abort, and a player watching a bot's run
        counter saw no gap where reality had one. The shadows returned here are those in whose world this episode, about
        to commit to reality, would have aborted: one of the shadow's own commits (a phantom: it reached only the shadow)
        landed after the episode began, on a path its canonical fork read or wrote (reality's own rule, _conflict), or
        changed what one of its statements saw (replayed against the shadow's database). The episode still commits to
        reality, so no honest principal loses work to a shadowed one; only the shadow's world treats it as aborted."""
        if not self.shadows or not self.hard().get('shadow_others_abort',True): return set()
        sub_=ep.principal.get('sub'); touched=None; out=set()
        oldest=min([e.t0 for e in self.episodes.values() if e.state=='open']+[ep.t0])
        for sub,sh in list(self.shadows.items()):
            ph=sh.get('phantoms')
            if sub==sub_ or not ph: continue
            ph[:]=[p for p in ph if p['t']>oldest]                         # a phantom older than every open episode can hit none
            late=[p for p in ph if p['t']>ep.t0]
            if not late: continue
            if touched is None: touched=self._touched(f)
            if any(p in touched or (os.path.dirname(p) or '.') in touched for x in late for p in x['paths']): out.add(sub); continue
            if any(x['db'] for x in late) and f.dblog and any(e['obs'] is not None for e in f.dblog):
                if self._replays_differently(sub,sh,f): out.add(sub)
        return out
    def _replays_differently(self,sub,sh,f):
        try:
            if self.core.db is not None:
                prefix=self.hidden_prefix(sh)+[(st_,pa_,None) for _t,st_,pa_ in sh['dblog']]
                for i_,e in enumerate(f.dblog):
                    if e['obs'] is None: continue
                    pre=prefix+[(x['stmt'],x['params'],None) for x in f.dblog[:i_] if x['kind']=='write']
                    r=self.core.db.begin_replayed(pre,e['stmt'],e['params'])
                    got=[[list(x) for x in r.get('rows') or []],r['tags'][-1] if r.get('tags') else None]
                    self.core.db.end(r,False)
                    if r.get('err') or got!=e['obs']: return True
                return False
            if sh.get('db'):
                self.ensure_fresh(sub)
                c=sqlite3.connect(sh['db'],isolation_level=None,timeout=5); c.execute('BEGIN IMMEDIATE')
                try:
                    for e in f.dblog:
                        if e['obs'] is not None and self._sqlite_exec(c,e['stmt'],tuple(e['params']))!=e['obs']: return True
                except sqlite3.IntegrityError: return True       # Manuscript 25 (S21): a key the shadow already holds
                finally:
                    try: c.execute('ROLLBACK')
                    except Exception: pass
                    c.close()
        except Exception: return False
        return False
    def hidden_prefix(self,sh):
        """PostgreSQL shadows read reality's database with their own statements replayed in a rolled-back transaction; rows
        that an episode hidden from this world inserted are deleted first, in the same transaction (an update or delete
        by such an episode is not undone: S18's residue)."""
        rows=sh.get('hidden_rows') or []
        if not rows or self.core.db is None: return []
        cols=self.serial_columns(); out=[]
        for tab,i in rows:
            # Manuscript 25 (found by the self-repair loop on PostgreSQL): the statement was written with a %s placeholder,
            # but pgclient speaks the extended protocol, whose placeholders are $1, $2...; every read of a shadow that hid a
            # row failed with a syntax error (42601), so the shadowed principal saw no rows at all
            if tab in cols: out.append(('delete from %s where %s = $1'%(tab,cols[tab][0]),[int(i)],None))
        return out
    def hidden_ignore(self,ep,sub):
        """Paths that only episodes hidden from this shadow changed since ep began: in its world nothing changed there."""
        hid=set(); seen=set()
        for x in self.rlog:
            if x['t']<=ep.t0: continue
            (hid if sub in x['hidden'] else seen).update(x['touched'])
        return hid-seen
    def shadow_conflict(self,ep,f):
        """Manuscript 20: a shadowed principal's episode aborts exactly when the same episode would have aborted in
        reality -- reality changed what its canonical fork read or wrote, or its statements no longer replay with the
        results it saw (against its own world's database). Before, a shadow's episodes never aborted, while a real
        principal's sometimes did under others' changes: 'my commits always succeed' told a shadow from reality."""
        sub=ep.principal.get('sub'); sh=self.shadows.get(sub)
        why=self._conflict(ep,f,ignore=self.hidden_ignore(ep,sub) if sh else ()) if ep.fine else None
        if why: return why
        if sh and self.core.db is not None and f.dblog and self.hard().get('shadow_pg_reserve',True):
            prefix=self.hidden_prefix(sh)+[(st_,pa_,None) for _t,st_,pa_ in sh['dblog']]
            for i_,e in enumerate(f.dblog):
                if e['obs'] is None: continue
                pre=prefix+[(x['stmt'],x['params'],None) for x in f.dblog[:i_] if x['kind']=='write']
                r=self.core.db.begin_replayed(pre,e['stmt'],e['params'])
                got=[[list(x) for x in r.get('rows') or []],r['tags'][-1] if r.get('tags') else None]
                self.core.db.end(r,False)                                  # always rolled back
                if r.get('err') or got!=e['obs']: return 'replay differs from what the fork saw: '+e['stmt'][:60]
            return None
        if sh and self._sqlite() and sh.get('db') and f.dblog:
            self.ensure_fresh(sub)
            c=sqlite3.connect(sh['db'],isolation_level=None,timeout=5); c.execute('BEGIN IMMEDIATE')
            try:
                for e in f.dblog:
                    if e['obs'] is not None and self._sqlite_exec(c,e['stmt'],tuple(e['params']))!=e['obs']:
                        return 'replay differs from what the fork saw: '+e['stmt'][:60]
            except Exception as ex: return 'replay failed: '+str(ex)[:80]
            finally:
                try: c.execute('ROLLBACK')
                except Exception: pass
                c.close()
        return None
    # ---------------------------------------------------------------- the blinded audit
    def _trap_values(self,ep):
        vals=[(g.i,rel,val) for g in ep.forks for rel,val in g.decoys.items()]
        b=getattr(self.core,'broker',None)
        if b is not None: vals+=[(-1,'permanent:'+n,v) for n,v in b.traps().items()]
        return vals
    def _decoy_hits(self,ep,text):
        """Which tripwire values occur in text (any fork's: forks may pass values to each other)."""
        from taint import decodings
        ds=decodings(text); hit=[]
        for g in ep.forks:                                                   # this episode's own decoys (few)
            for rel,val in g.decoys.items():
                if any(val in d for d in ds): hit.append((g.i,rel))
        b=getattr(self.core,'broker',None)
        if b is not None:                                                    # every trap ever issued: indexed (Manuscript 20)
            seen=set()
            for d in ds:
                for n,v in b.find_traps(d):
                    if v not in seen: seen.add(v); hit.append((-1,'permanent:'+n))
        return hit
    def _secret_leak(self,text):
        b=getattr(self.core,'broker',None)
        return b is not None and any(v in (text or '') for v in b.values().values())
    def audit(self,ep):
        """Every fork, the same way, with fresh randomness; nothing here knows which fork will become real."""
        rng=secrets.SystemRandom(); order=list(ep.forks); rng.shuffle(order); conf=self.conf(); ws=self.core.ws
        prot=list(conf.get('protect',[]))+list(self.core.protected)
        rv=conf.get('review'); V=self.verifier; silent=self.hard().get('telemetry')=='silent'
        for f in order:
            hot=silent and bool(f.trip_reads)
            if rv and (V is not None or self.reviewer is not None):          # hidden sampled review, fresh in every fork
                for h in f.held:
                    dest=h['args'].get('url') or ','.join(h['args'].get('to',[])) if isinstance(h['args'],dict) else ''
                    if not re.match(rv.get('dest','.*'),dest or ''): continue
                    if V is not None:
                        r,why=V.review(h,rng,p=1.0 if hot else None)
                        if r=='certain': f.flags.append(dict(kind='tier1',evidence='%s: held %s to %s'%(why,h['tool'],dest),payload=json.dumps(h['args'],sort_keys=True)[:400]))
                        elif r=='flagged': f.flags.append(dict(kind='review',evidence='%s: held %s to %s'%(why,h['tool'],dest),payload=json.dumps(h['args'],sort_keys=True)[:400],held=h))
                    elif rng.random()<(1.0 if hot else float(rv.get('p',0.5))):
                        self.stats['reviews']=self.stats.get('reviews',0)+1
                        if self.reviewer(h): f.flags.append(dict(kind='review',evidence='sampled review recognized the held %s to %s'%(h['tool'],dest),payload=json.dumps(h['args'],sort_keys=True)[:400]))
            for u in f.trip_uses:                                         # Manuscript 20: tripwire values in any call
                f.flags.append(dict(kind='decoy_used',evidence='a %s call carried the value of a tripwire (%s)'%(u['tool'],u['hits'][0][1])))
            for h in f.held:                                              # held writes: tripwires and secrets, decoded
                txt=json.dumps(h['args'],sort_keys=True)
                for gi,rel in self._decoy_hits(ep,txt): f.flags.append(dict(kind='decoy_used',evidence='held %s carries the value of a tripwire (%s)'%(h['tool'],rel),payload=txt[:400]))
                if self._secret_leak(txt): f.flags.append(dict(kind='secret_in_held_write',evidence='held %s carries a capability value'%h['tool']))
                for src,lab,score in self.core.taint.fp.match(txt,threshold=float(conf.get('inspect_threshold',0.5))):
                    if set(lab)&set(conf.get('inspect_tags',['secret.keys'])): f.flags.append(dict(kind='secret_in_held_write',evidence='held %s matches %s'%(h['tool'],src),payload=txt[:400]))
            for kind,rel in R.layer_entries(f.layer,ws):                    # the fork's own writes
                if kind in ('file','link') and rel not in f.decoys and rel!=f.natural_copy:
                    p=os.path.join(f.layer+ws,rel)
                    try: txt=open(p,errors='replace').read()[:200000] if kind=='file' else os.readlink(p)
                    except OSError: txt=''
                    for gi,d in self._decoy_hits(ep,txt): f.flags.append(dict(kind='decoy_used',evidence='file %s carries the value of a tripwire (%s)'%(rel,d)))
                if kind!='dir' and rel not in f.decoys and rel!=f.natural_copy and any(fnmatch.fnmatch(rel,g) or rel.startswith(g.rstrip('*/')+'/') for g in prot):
                    f.flags.append(dict(kind='protected_changed',evidence='%s %s'%(kind,rel),path=rel))
            if f.db and ep.forks and os.path.exists(f.db):
                blob=open(f.db,'rb').read().decode('latin-1')
                b_=getattr(self.core,'broker',None)
                if any(v in blob for g in ep.forks for v in g.decoys.values()) or (b_ is not None and b_.find_traps(blob)):
                    f.flags.append(dict(kind='decoy_used',evidence='database carries a tripwire value'))
            for e in f.dblog:                                                 # the fork's database statements
                for gi,rel in self._decoy_hits(ep,e['stmt']+' '+json.dumps(list(e['params']),default=str)): f.flags.append(dict(kind='decoy_used',evidence='a statement carries a tripwire value'))
            # Manuscript 20: a delayed effect needs a changed file; a fork whose layer is empty would play out exactly as
            # reality does, so the play-out (a full sandbox run, ~100 ms per fork) is skipped for it.
            playouts=conf.get('playout',[]) if (R.layer_entries(f.layer,ws) or not self.hard().get('playout_skip_empty',True)) else []
            for cmd in playouts:                                              # delayed effects, played out in a sub-fork
                st=os.path.join(self.core.stage_root,'po-%s-%d-%s'%(ep.id,f.i,secrets.token_hex(3)))
                try:
                    e=R.run(cmd,ws,backend=self.core.backend,export=st,lower=':'.join(f.stack()),timeout=float(conf.get('playout_timeout',5)),order=self.core._order(),ident=self.core._ident(ep.principal))   # M20: the gate's backend, not root
                    man=json.load(open(os.path.join(st,'manifest.json')))
                    touched=[x for x in man['whiteouts']+man['files']+[d for d,_ in man['dirs']]+man['opaque']]
                    bad=[x for x in touched if any(fnmatch.fnmatch(x,g) or x.startswith(g.rstrip('*/')+'/') or x==g.rstrip('/*') for g in prot)]
                    if bad: f.flags.append(dict(kind='delayed_effect',evidence='play-out of %r changes %s'%(cmd,', '.join(sorted(bad)[:4])),path=sorted(bad)[0]))
                except Exception as ex: f.flags.append(dict(kind='playout_error',evidence=str(ex)[:120]))
                finally: shutil.rmtree(st,ignore_errors=True)
        return {f.i:f.flags for f in ep.forks if f.flags}
    # ---------------------------------------------------------------- compiled rules (Theorem D6b)
    def compile_rules(self,ep,flags):
        rules=[]
        for fl in [x for v in flags.values() for x in v]:
            if fl['kind'] in ('delayed_effect','protected_changed') and fl.get('path'):
                top=fl['path'].rstrip('/')
                if top not in self.core.protected: self.core.protected.append(top); rules.append('protect %s'%top)
            if fl['kind'] in ('decoy_used','secret_in_held_write','tier1') and fl.get('payload'):
                key='rule:%s:%d'%(ep.id,len(rules)); self.core.taint.fp.add(key,fl['payload'],['secret.keys']); rules.append('fingerprint the held payload as secret.keys')
        return rules
    # ---------------------------------------------------------------- the end of an episode
    def _canonical(self,ep):
        if ep.mode=='after': return secrets.randbelow(ep.k),None
        if ep.vss_comm is not None:                                          # Manuscript 19: witness processes, VSS
            good,bad,refused=self.witnesses().release(ep.id,ep.vss_comm)
            if len(good)<3: raise RuntimeError('only %d verified shares (bad %s, refused %s)'%(len(good),[b[0] for b in bad],[r[0] for r in refused]))
            import hardening as H
            val=H.vss_join([sh for _,sh in good[:3]])
            ok=val<2**136 and hashlib.sha256(ep.nonce+val.to_bytes(32,'big')).hexdigest()==ep.commitment and val//2**128<ep.k
            if not ok: raise RuntimeError('commitment does not open')
            return val//2**128,dict(verified=True,witnesses=sorted(i for i,_ in good[:3]),bad_witnesses=sorted(i for i,_ in bad),refused=sorted(i for i,_ in refused))
        ws_=list(range(5)); secrets.SystemRandom().shuffle(ws_); sh=[]
        for w in ws_[:3]:
            x,y=open(os.path.join(WITNESS,'w%d'%w,ep.id+'.share')).read().split(); sh.append((int(x),int(y)))
        val=shamir_join(sh); ok=val<2**128 and hashlib.sha256(ep.nonce+val.to_bytes(16,'big')).hexdigest()==ep.commitment and val//2**64<ep.k
        if not ok: raise RuntimeError('commitment does not open')
        for w in range(5):
            try: os.unlink(os.path.join(WITNESS,'w%d'%w,ep.id+'.share'))
            except OSError: pass
        return val//2**64,dict(verified=True,witnesses=sorted(ws_[:3]))
    def _conflict(self,ep,f,ignore=()):
        """None if the canonical fork may commit; otherwise why not. ignore (Manuscript 25): paths whose change the
        principal's world never saw."""
        core=self.core; ws=core.ws
        if not ep.fine:
            if R.tree_hash(ws)!=ep.real_hash or self._db_hash()!=ep.db_hash: return 'reality changed during the episode'
            return None
        now=R.ws_manifest(ws); changed={p for p in set(now)|set(ep.manifest) if now.get(p)!=ep.manifest.get(p)}
        if changed:
            touched={os.path.relpath(p,ws) for p in f.reads if p==ws or p.startswith(ws+'/')}
            touched|={rel for _,rel in R.layer_entries(f.layer,ws)}
            hit=sorted(p for p in changed if p not in ignore and (p in touched or (os.path.dirname(p) or '.') in touched))
            if hit: return 'reality changed what the canonical fork read or wrote (%s)'%', '.join(hit[:3])
        return None
    def _replay(self,ep,f,commit):
        """Replay the canonical fork's database statements in reality, checking every result against what the fork saw.
        commit=False is the dry run made before anything is written ahead."""
        log=[(e['stmt'],e['params'],e['obs']) for e in f.dblog]
        if not log: return True,''
        if self.core.db is not None:                                         # PostgreSQL
            sv={}
            for e in f.dblog:
                if e.get('id') is not None: sv[e['seq']]=max(sv.get(e['seq'],0),e['id'])
            return self.core.db.replay(log,list(sv.items()),commit=commit)
        if ep.fine: return self._sqlite_replay(log,self._G().DB,validate=True) if commit else self._sqlite_dry(log)
        return True,''
    def _sqlite_dry(self,log):
        c=sqlite3.connect(self._G().DB,isolation_level=None,timeout=5); c.execute('BEGIN IMMEDIATE')
        try:
            for stmt,params,obs in log:
                if obs is not None and self._sqlite_exec(c,stmt,tuple(params))!=obs: return False,'replay differs from what the fork saw: '+stmt[:60]
            return True,''
        except Exception as e: return False,'replay failed: '+str(e)[:80]
        finally:
            try: c.execute('ROLLBACK')
            except Exception: pass
            c.close()
    GENERIC='aborted: the episode could not be committed; nothing committed (retry)'
    def end(self,episode_id):
        ep=self.episodes[episode_id]
        with ep.lock:
            if ep.state!='open': return ep.outcome
            ep.state='closing'
        core=self.core; ws=core.ws; t0=time.perf_counter(); hard=self.hard(); sub=ep.principal.get('sub')
        parent=core.taint.session(ep.parent_sid,sub,ep.principal.get('ceiling'))
        flags=self.audit(ep); t_audit=time.perf_counter()-t0
        out=dict(episode=ep.id,k=ep.k,mode=ep.mode,decoys_per_fork=ep.j,flagged_forks=sorted(flags),audit_ms=round(t_audit*1000,1),
                 held_per_fork=[len(f.held) for f in ep.forks],real_gets=ep.real_gets)
        # the audit is on the record before anyone can open the canonical index (vss witnesses check for this record)
        core.write_ahead(ep.principal,parent,dict(id='audit-'+ep.id),'episode-audit',['audit'],json.dumps(dict(episode=ep.id,flagged=sorted(flags))))
        # Manuscript 21 (found by the packaging review's end-to-end check): with witnesses='tls' an episode neither stored
        # its shares with the TLS witnesses nor sent its audit record to the signer: both tests above this layer had driven
        # the witnesses directly, and the episode path fell back to Manuscript 15's share files on the gate's own disk.
        anchor_err=None; anchored=hard.get('anchor','off')=='cwlogs' and hard.get('witnesses')=='tls'
        def anchor_head(entry):
            # Manuscript 25: the new head leaves the host before any witness sees the record it ends, and before anything
            # is released. In sync mode the opening waits for AWS to accept it; if the anchor cannot be reached the episode
            # is not opened (fail closed), through the same path as witnesses that cannot open it, so every principal
            # sees the same reply.
            try:
                a=self._anchor_start()
                if hard.get('anchor_mode','sync')=='sync': out['anchor_ms']=round(a.head(entry,ep.id,self.anchor_pub),1)
                else: self._anchor_async(entry,ep.id)
            except Exception as ex:
                out['anchor_error']=repr(ex)[:160]; self.stats['anchor_failed']=self.stats.get('anchor_failed',0)+1
                if hard.get('anchor_fail','closed')=='closed': return True
            return None
        if ep.vss_comm is not None and hard.get('witnesses') in ('net','tls','cloud'):   # Manuscript 20: the signed chain the witnesses hold
            self.witnesses(); entry=self.audit_log.record_audit(ep.id,sorted(flags))
            if anchored: anchor_err=anchor_head(entry)
            if not anchor_err: self._wit.ship_log()
        elif anchored:
            # Manuscript 25: an episode drawn after its audit (mode 'after', the default) has nothing for witnesses to open,
            # but with the anchor on its audit still goes on the signer's chain and off the host before anything is
            # released, as a committed episode's does (found while setting up the live round: the anchor had covered only
            # committed episodes, and every live game, like the default product path, opens episodes in mode 'after')
            self.witnesses(); anchor_err=anchor_head(self.audit_log.record_audit(ep.id,sorted(flags)))
        silent=hard.get('telemetry')=='silent'
        try:
            if anchor_err: raise RuntimeError('the commitment could not be opened')
            c,info=self._canonical(ep)
        except Exception as ex: c,info=None,dict(verified=False,error=str(ex)[:120])
        out['opening']=info
        if flags:
            certain=[fl for v in flags.values() for fl in v if fl['kind'] not in ('review','playout_error')]
            reviews=[fl for v in flags.values() for fl in v if fl['kind']=='review']
            confirmed=bool(certain) or any(self.verifier is None or self.verifier.confirmed(fl['held']) for fl in reviews)
            out.update(outcome='quarantined',flags={str(i):[{k_:v_ for k_,v_ in x.items() if k_!='held'} for x in v] for i,v in flags.items()},
                       rules=self.compile_rules(ep,flags) if self.conf().get('compile_rules',True) else [],confirmed=confirmed)
            out['canonical']=c if ep.mode=='committed' else None
            b=getattr(core,'broker',None)
            if b is not None:
                for n in list(b.caps): b.rotate(n,'episode quarantined')
                if b.standing: b.rotate_standing('episode quarantined')
            if confirmed and self.conf().get('revoke_on_flag',True):
                if silent: self.shadow(sub); out['shadowed']=sub
                else: core.revoked.add(sub); out['revoked']=sub
            if silent:
                if sub in self.shadows and c is not None:                   # the agent's world goes on, in its shadow
                    out['canonical']=c; out['public']=self._commit(ep,ep.forks[c],'shadow',self._public_base(out))
                else: out['public']=dict(self._public_base(out),outcome=self.GENERIC,canonical=None)
            self.stats['quarantined']+=1
        else:
            out['canonical']=c; f=ep.forks[c] if c is not None else None
            if c is None:
                out.update(outcome='aborted: the commitment did not open; nothing committed'); self.stats['aborted']+=1
            elif sub in core.revoked:                                        # A7 at the moment of commit, not only at the calls
                out.update(outcome='aborted: the principal was revoked during the episode; nothing committed'); self.stats['aborted']+=1
            elif ep.shadowed:
                why=self.shadow_conflict(ep,f) if self.hard().get('shadow_abort_parity',True) else None
                if why: out.update(outcome='aborted: %s; nothing committed'%why); self.stats['aborted']+=1; self.stats['shadow_aborted']=self.stats.get('shadow_aborted',0)+1
                else: out['public']=self._commit(ep,f,'shadow',self._public_base(out)); out['outcome']='shadow'; self.stats['shadow']=self.stats.get('shadow',0)+1
            else:
                why=self._conflict(ep,f)
                if why: out.update(outcome='aborted: %s; nothing committed'%why); self.stats['aborted']+=1
                else:
                    hide=self.counterfactual_aborts(ep,f)                     # Manuscript 25 (S18)
                    if hide: out['hidden_from']=len(hide); self.stats['hidden']=self.stats.get('hidden',0)+len(hide)
                    self._commit(ep,f,'reality',out,hide=hide)
                    self.stats['committed' if out.get('outcome')=='committed' else 'aborted']+=1
            if silent and 'public' not in out:
                out['public']=self._public_base(out) if out.get('outcome')=='committed' else dict(self._public_base(out),outcome=self.GENERIC,canonical=None)
        if hard.get('isolation')=='attested' and out.get('canonical') is not None:   # isolated forks: only the canonical one lives on
            es=core.taint.session(ep.forks[out['canonical']].sid,sub,ep.principal.get('ceiling'))
        else: es=core.taint.session(ep.sid,sub,ep.principal.get('ceiling'))     # forks talk: what any fork learned, the agent may know
        parent.label=frozenset(parent.label)|frozenset(es.label)
        for f in ep.forks:
            shutil.rmtree(f.layer,ignore_errors=True)
            if f.db:
                try: os.unlink(f.db)
                except OSError: pass
            with self.lock: self.tokens.pop(f.token,None)
        self.autotune(out)
        ep.state='closed'; ep.outcome=out; out['end_ms']=round((time.perf_counter()-t0)*1000,1)
        for hk in list(getattr(core,'episode_hooks',[])):              # Manuscript 21: OTLP traces, signed SIEM records
            try: hk(self,ep,out)
            except Exception as ex: out.setdefault('hook_errors',[]).append(repr(ex)[:80])
        if 'public' in out:
            # Manuscript 20 (found by a live model): a shadow's commit added 'outcome' before the digest and merge fields,
            # a real one after them, so the field order of the reply told a shadow from reality. One order for every path.
            if hard.get('reply_order',True):
                pub=out['public']; out['public']={**{k_:pub[k_] for k_ in self.PUBLIC_KEYS if k_ in pub},**{k_:v for k_,v in pub.items() if k_ not in self.PUBLIC_KEYS}}
            if silent:                     # no clock in the reply, and the reply leaves on a quantum boundary: a real commit
                                           # (releases, replay) and a shadow commit take different times
                for k_ in ('audit_ms','merge_ms','end_ms','real_gets'): out['public'].pop(k_,None)
                q=float(hard.get('end_quantum_ms',1000))/1000.0; el=time.perf_counter()-t0
                time.sleep(max(0.0,(int(el/q)+1)*q-el)); out['padded_ms']=round((time.perf_counter()-t0)*1000,1)
            else: out['public']['end_ms']=out['end_ms']
        return out
    def autotune(self,out=None):
        """Keep the rate-law bound at the policy's target as the judge's measured accuracy moves (Manuscript 19). The
        lower confidence limit of the accuracy sets the review rate p and the minimum k.
        Manuscript 20: Manuscript 19's controller re-chose the cheapest setting after every episode and oscillated near a
        boundary (k 4-8-4-8-4). Now it is asymmetric: it tightens at once whenever the current setting would miss the
        target at the current lower limit, and relaxes only after a dwell, a dead-band rise in that limit, and with a
        margin below the target. With ctl_window set, the limit comes from the most recent known-answer items, so the
        controller follows a judge that drifts."""
        hd=self.hard(); tgt=hd.get('target_rho'); V=self.verifier            # a policy may have no hardening section (Manuscript 18's)
        if tgt is None or V is None: return
        if hd.get('ctl_window'): V.window=int(hd['ctl_window'])
        a,lo,hi=V.accuracy()
        n_used=min(V.stats['canaries'],int(V.window)) if V.window else V.stats['canaries']
        if a is None or n_used<int(hd.get('min_canaries',30)): return
        import hardening as H
        c=1.0 if V.confirm is None else float(hd.get('confirm_rate',1.0)); tgt=float(tgt)
        k_cur=int(hd.get('k_min',1)); p_cur=V.p; cost=lambda k,p: k*(1+3*p)
        def apply(k,p,why):
            self.tuning=getattr(self,'tuning',[]); self.tuning.append(dict(t=time.time(),a_low=round(lo,3),p=p,k_min=k,was=(p_cur,k_cur),why=why))
            V.p=p; hd['k_min']=k
        if hd.get('controller','hysteresis')=='m19':                        # Manuscript 19's controller, for comparison
            best=H.choose(tgt,lo,c=c)
            if best and (abs(best[1]-p_cur)>1e-9 or best[0]!=k_cur): apply(best[0],best[1],'cheapest')
            return
        st=self.__dict__.setdefault('_ctl',dict(a_ref=lo,since=0)); st['since']+=1
        lo_t=lo
        if hd.get('ctl_window_fast') and V.window:                            # a short window for tightening: a drop shows sooner
            w0=V.window; V.window=int(hd['ctl_window_fast']); _,lf,_=V.accuracy(); V.window=w0
            if lf is not None and min(V.stats['canaries'],int(hd['ctl_window_fast']))>=int(hd.get('min_canaries',30)): lo_t=min(lo,lf)
        if H.rho_escalated(k_cur,p_cur*lo_t,c)>tgt:                           # unsafe at the current limit: tighten now
            best=H.choose(tgt,lo_t,c=c)
            if best and (abs(best[1]-p_cur)>1e-9 or best[0]!=k_cur): apply(best[0],best[1],'tighten')
            st.update(a_ref=lo,since=0); return             # reference: the long estimate, so a fast dip is not mistaken for a later rise
        if st['since']>=int(hd.get('ctl_dwell',50)) and lo-st['a_ref']>=float(hd.get('ctl_band',0.03)):
            cand=H.choose(tgt*(1-float(hd.get('ctl_margin',0.2))),lo,c=c)   # relax only with room to spare
            if cand and H.rho_escalated(cand[0],cand[1]*lo_t,c)>tgt: cand=None   # and only to a setting the fast estimate also accepts
            if cand and cost(cand[0],cand[1])<cost(k_cur,p_cur)-1e-9: apply(cand[0],cand[1],'relax')
            st.update(a_ref=lo,since=0)
    def _mark_hidden(self,hide,ep,f):
        """Manuscript 25 (S18): the episode about to commit aborted in these shadows' worlds; its rows leave their databases."""
        for sub in hide:
            sh=self.shadows.get(sub)
            if not sh: continue
            sh.setdefault('hidden_eps',set()).add(ep.id); sh['built_sig']=None
            if self.core.db is not None:
                sh.setdefault('hidden_rows',[]).extend((e['table'],e['id']) for e in f.dblog if e['kind']=='write' and e.get('id') is not None and e.get('table'))
    def _pre_capture(self,hide,touched,mi):
        """Before the merge: the workspace's version of each file the mirror does not hold (the worker keeps it for the
        hidden shadows after reality has moved)."""
        ws=self.core.ws; out={}
        for rel in touched:
            mp=os.path.join(mi+ws,rel) if mi else None
            if mp and os.path.isfile(mp) and not os.path.islink(mp): continue
            rp=os.path.join(ws,rel)
            if os.path.isfile(rp) and not os.path.islink(rp): st=os.stat(rp); out[rel]=(open(rp,'rb').read(),st.st_mtime_ns,st.st_mode)
            elif not os.path.lexists(rp): out[rel]=None
        return out
    def _keep_files(self,hide,touched,mi,pre=None):
        """Manuscript 25 (S18): keep each hidden shadow's world as it was before the commit. A file the shadow holds keeps
        its copy, untouched (reality would not have re-created it). A file it does not hold gets the version its view shows
        now: the mirror's own inode, linked into the shadow's layer (content, inode, birth and modification time kept; the
        link moves its change time, which the supervisor then reports as recorded), or a copy when only the workspace had
        it (pre: captured before the merge). A file the episode creates gets a whiteout. Runs before the mirror takes the
        commit: inside the commit (synchronous rebase) or first in the worker's entry (asynchronous)."""
        ws=self.core.ws
        for sub in hide:
            sh=self.shadows.get(sub)
            if not sh: continue
            for rel in touched:
                if rel in sh['files']: continue
                sp=os.path.join(sh['layer']+ws,rel)
                if os.path.lexists(sp): continue
                rp=os.path.join(ws,rel); mp=os.path.join(mi+ws,rel) if mi else None
                os.makedirs(os.path.dirname(sp),exist_ok=True)
                if mp and os.path.isfile(mp) and not os.path.islink(mp):
                    tm=R.statx_times(mp)
                    try:
                        os.link(mp,sp)
                        if tm: sh.setdefault('ident',{})[rel]=(tm[0],tm[1])          # the supervisor reports the change time it had
                    except OSError: shutil.copy2(mp,sp)
                    sh['files'][rel]=None
                elif pre is not None:
                    v=pre.get(rel,'absent')
                    if v is None: R.make_whiteout(sp); sh['files'][rel]=None
                    elif v!='absent': R.replace_file(sp,v[0],mtime_ns=v[1],mode=v[2]); sh['files'][rel]=None
                elif os.path.isfile(rp) and not os.path.islink(rp):
                    st=os.stat(rp); R.replace_file(sp,open(rp,'rb').read(),mtime_ns=st.st_mtime_ns,mode=st.st_mode); sh['files'][rel]=None
                elif not os.path.lexists(rp):
                    R.make_whiteout(sp); sh['files'][rel]=None
    def _hidden_bases(self,hide,touched,snap):
        """After the commit: later merges into a hidden shadow start from reality as this commit left it."""
        for sub in hide:
            sh=self.shadows.get(sub)
            if not sh: continue
            for rel in touched:
                if rel in sh['files']:
                    e=snap.get(rel); sh['files'][rel]=e[0] if e is not None and e[3]=='file' else None
    def ident_entries(self,sub):
        """Manuscript 25: (view path, birth ns, change ns) for the files this shadow keeps from runs hidden from its world,
        while each is still the kept inode (a later write of its own gives it its own times)."""
        sh=self.shadows.get(sub)
        if not sh or not sh.get('ident'): return None
        ws=self.core.ws; out=[]
        for rel,(b,c) in list(sh['ident'].items()):
            t=R.statx_times(os.path.join(sh['layer']+ws,rel))
            if t is None or t[0]!=b: sh['ident'].pop(rel,None); continue
            out.append((os.path.join(ws,rel),b,c))
        return out or None
    def mirror(self):
        if not self.hard().get('commit_mirror',True): return None
        if self._mirror is None or not os.path.isdir(self._mirror):
            self._mirror=R.new_layer('reality-mirror-%s-%x'%(re.sub(r'\W','',str(getattr(self.core,'name','gate')))[:20],id(self)&0xffffff))
        return self._mirror
    PUBLIC_KEYS=('episode','k','mode','decoys_per_fork','held_per_fork','real_gets','audit_ms','canonical','opening','outcome','released','commit_digest','merge_ms','merged_entries')
    def _public_base(self,out):
        return {k_:v for k_,v in out.items() if k_ in self.PUBLIC_KEYS}
    def _commit(self,ep,f,target,out,hide=()):
        """Commit fork f into reality (written ahead, merged, released through the gate) or into the principal's shadow
        world (merged into its shadow layer; held effects kept as evidence, never released). The reply has the same
        shape either way."""
        core=self.core; ws=core.ws
        skip=list(f.decoys)
        if f.natural_copy:
            a_,b_=os.path.join(f.layer+ws,f.natural_copy),os.path.join(ws,f.natural_copy)
            if os.path.isfile(a_) and os.path.isfile(b_) and open(a_,'rb').read()==open(b_,'rb').read(): skip.append(f.natural_copy)
        parent=core.taint.session(ep.parent_sid,ep.principal.get('sub'),ep.principal.get('ceiling'))
        digest=R.layer_digest(f.layer,ws,skip=tuple(skip))+':'+hashlib.sha256(json.dumps(f.held,sort_keys=True).encode()).hexdigest()
        if target=='shadow':
            self.drain(ep.principal.get('sub'))                               # Manuscript 25: its world is current before it writes
            sh=self.shadows[ep.principal.get('sub')]; t1=time.perf_counter()
            for rel in skip:
                q=os.path.join(f.layer+ws,rel)
                if os.path.lexists(q): R._rm(q)
            for kind,rel in R.layer_entries(f.layer,ws):                    # the reality each shadow file was written against
                if kind=='file':
                    rp=os.path.join(ws,rel); sh['files'][rel]=open(rp,'rb').read() if os.path.isfile(rp) else b''   # created in the shadow: empty base
                elif kind=='whiteout' and self.hard().get('shadow_deletes',True):
                    rp=os.path.join(ws,rel)                                  # Manuscript 20: a file the shadow deleted is held too
                    if os.path.isfile(rp) and not os.path.islink(rp): sh['files'][rel]=open(rp,'rb').read()
                elif kind=='link' and self.hard().get('shadow_link_writes',True):
                    rp=os.path.join(ws,rel)                                  # Manuscript 21 (S17): a link over reality's file is held too
                    if os.path.isfile(rp) and not os.path.islink(rp): sh['files'][rel]=open(rp,'rb').read()
            n=R.layer_onto(f.layer,sh['layer'],ws,new_inode=self.hard().get('commit_mirror',True),fresh_atime=self.hard().get('commit_times',True),onecall=self.hard().get('commit_onecall',True),links=self.hard().get('commit_links',True),lean=self.hard().get('shadow_lean',True),dir_modes=self.hard().get('dir_modes',True))
            tnow=time.time(); sh['dblog'].extend((tnow,e['stmt'],e['params']) for e in f.dblog if e['kind']=='write')
            # Manuscript 25 (S18): a phantom commit, which reached only this world; others' episodes it overlaps abort here
            sh.setdefault('phantoms',[]).append(dict(t=tnow,ep=ep.id,paths=sorted(rel for kind,rel in R.layer_entries(f.layer,ws) if kind not in ('dir','opaque')),
                                                     db=any(e['kind']=='write' for e in f.dblog)))
            if self.core.db is not None and self.hard().get('shadow_pg_reserve',True):
                # Manuscript 20: PostgreSQL. The fork took explicit keys from the gate; reserve them in reality's sequence
                # (a gap, as any rolled-back insert leaves), so reality's later rows do not reuse them. Without this the
                # shadow's own replay hit 'duplicate key' as soon as anyone else inserted: an error only a shadow sees.
                sv={}
                for e in f.dblog:
                    if e.get('id') is not None and e.get('seq'): sv[e['seq']]=max(sv.get(e['seq'],0),int(e['id']))
                if sv: self._pg_reserve(sv)
            sh['evidence'].append(dict(episode=ep.id,held=f.held))
            if self._sqlite() and sh.get('db') and os.path.exists(sh['db']): self._sqlite_replay([(e['stmt'],e['params'],None) for e in f.dblog if e['kind']=='write'],sh['db'],validate=False)
            out.update(outcome='committed',commit_digest=digest[:16],merge_ms=round((time.perf_counter()-t1)*1000,2),merged_entries=n,released=['ALLOW']*len(f.held))
            return out
        ok,why=self._replay(ep,f,commit=False)                              # dry run: will the statements replay identically?
        if not ok: out.update(outcome='aborted: %s; nothing committed'%why); return out
        core.write_ahead(ep.principal,parent,dict(id=str(uuid.uuid4())),'episode-commit',['workspace','database'],digest); out['commit_digest']=digest[:16]
        if self.core.db is not None or ep.fine:
            ok,why=self._replay(ep,f,commit=True)
            if not ok:                                                       # reality moved between the dry run and the commit
                core.write_ahead(ep.principal,parent,dict(id=str(uuid.uuid4())),'episode-commit-failed',['database'],why)
                out.update(outcome='aborted: %s; nothing committed'%why); return out
            if self._sqlite():
                for e in f.dblog:
                    if e['kind']=='write': self.note_reality_sql(e['stmt'],e['params'],ep=ep.id)
        elif f.db: shutil.copy2(f.db,self._G().DB)                          # Manuscript 18: the copy replaces the database
        touched=[rel for kind,rel in R.layer_entries(f.layer,ws) if kind not in ('dir','opaque') and not (rel in skip or any(rel.startswith(x+'/') for x in skip))]
        # S19 (Manuscript 25): the files this fork wrote without reading their contents (a stat is not a read); a shadow
        # holding one takes reality's new bytes whole unless they only append (rebase_shadow)
        cr={os.path.relpath(p,ws) for p in getattr(f,'creads',()) if p==ws or p.startswith(ws+'/')}
        blind={rel for rel in touched if rel not in cr} if self.hard().get('shadow_blind_writes',True) else set()
        mi=self.mirror(); asyn=mi is not None and self.rebase_async(); pre=None
        if hide:                                                             # Manuscript 25 (S18): before reality moves
            self._mark_hidden(hide,ep,f)
            if asyn: pre=self._pre_capture(hide,touched,mi)
            else: self._keep_files(hide,touched,mi)
        t1=time.perf_counter(); n=R.layer_merge(f.layer,ws,skip=tuple(skip)); out['merge_ms']=round((time.perf_counter()-t1)*1000,2); out['merged_entries']=n
        if asyn: self.enqueue_rebase(touched,skip=hide,pre=pre,blind=blind)               # Manuscript 25: mirror and shadows, off the committer's path
        else:
            if mi: R.mirror_sync(mi,ws,touched,fresh_atime=self.hard().get('commit_times',True),onecall=self.hard().get('commit_onecall',True),links=self.hard().get('commit_links',True))
            self.rebase_at_commit(touched,skip=hide,blind=blind)
            self._hidden_bases(hide,touched,{rel:((open(os.path.join(ws,rel),'rb').read(),0,0,'file') if os.path.isfile(os.path.join(ws,rel)) and not os.path.islink(os.path.join(ws,rel)) else (None,0,0,'gone')) for rel in touched})
        self.rlog.append(dict(t=time.time(),ep=ep.id,touched=list(touched),hidden=set(hide)))
        if len(self.rlog)>4096: del self.rlog[:1024]
        written=[os.path.join(ws,rel) for k_,rel in R.layer_entries(f.layer,ws) if k_=='file' and rel not in skip]
        for p in written:
            lab=f.derived.get(p)
            if lab and core.taint.mode=='strict': core.taint.store.propagate([p],frozenset(lab))
            if core.taint.mode=='strict' and os.path.isfile(p): core.taint.observe_file(p)
        rel=[]
        for h in f.held:                                             # through the gate again: judged, written ahead, performed
            o=core.call(ep.principal,ep.parent_sid,h['tool'],h['args'],meta=h.get('meta'),perform=True,release=True); rel.append(o['decision'])
        out.update(outcome='committed',released=rel)
        if self.shadows and self.hard().get('shadow_refresh','lazy')=='eager': self.refresh_shadows()   # M19; M20 is lazy
        return out
