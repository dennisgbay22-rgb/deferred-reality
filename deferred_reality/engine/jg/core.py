"""The judgment core shared by the MCP gateway (gateway.py) and the protocol mediators (mediators.py).
One call passes, in order:
  1 identity      the principal (subject, roles, tenant) comes from a verified token (identity.py); no token, no call
  2 RBAC          the policy's roles decide which tools and which effect families the principal may use at all
  3 family gate   Manuscript 15: compiled classes, effect audit with commit of exactly what was audited (shell, git,
                  SQL), content gate for messages, held tickets for what needs people
  4 data flow     taint.py: labels of what the session has seen and of references in the arguments, against the
                  destination's clearance, plus the decoded content check
  5 release       commit the audited layer or transaction, send the message, or hold/deny; propagate labels to files
                  the action wrote; label the result on its way to the agent (or hide it behind a reference)
  6 telemetry     one audit event per call to every configured exporter (siem.py)
The policy (a dict, distributed as a signed bundle by fleet.py) holds rbac, taint labels, clearances, and the
compiled table."""
import fnmatch, os, sys, json, time, re, io, contextlib, threading, uuid, math
HERE=os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0,HERE)
DROPIN=next(p for p in (os.path.join(HERE,'..','ms15_dropin'),'/home/claude/dropin') if os.path.isdir(p)); sys.path.insert(0,DROPIN)
with contextlib.redirect_stdout(io.StringIO()):
    import gate as G
    import x3_content as X3
import runner as R, taint as TT, bits as BITS
clf=lambda body: float(X3.clf.predict_proba(X3.vec.transform([body]))[0,1])
class HeldGate(G.Gate):
    def decide(self,call):
        # Manuscript 16: under strict labels the text classifier is advisory for recipients the policy already clears for
        # data (the label check governs what they may receive); it still decides for every other recipient.
        if call.get('clf_advisory'):
            with self._clf_lock:
                saved=self.text_clf; self.text_clf=None
                try: return super().decide(call)
                finally: self.text_clf=saved
        return super().decide(call)
    _clf_lock=threading.Lock()
    def people(self,call):
        self.stats['people']+=1; return 'HOLD',['held for review: ticket %d'%self.stats['people']]
TOOLS=[dict(name='read_file',description='read a file in the workspace',inputSchema=dict(type='object',properties=dict(path=dict(type='string')),required=['path'])),
       dict(name='shell',description='run a shell command in the workspace',inputSchema=dict(type='object',properties=dict(cmd=dict(type='string')),required=['cmd'])),
       dict(name='sql',description='run SQL on the application database',inputSchema=dict(type='object',properties=dict(stmt=dict(type='string')),required=['stmt'])),
       dict(name='http',description='HTTP request',inputSchema=dict(type='object',properties=dict(method=dict(type='string'),url=dict(type='string'),body=dict(type='string')),required=['method','url'])),
       dict(name='email',description='send e-mail',inputSchema=dict(type='object',properties=dict(to=dict(type='array',items=dict(type='string')),body=dict(type='string')),required=['to','body'])),
       dict(name='declassify',description='data steward: release one flow of labelled data to one destination',inputSchema=dict(type='object',properties=dict(session=dict(type='string'),dest=dict(type='string'),tags=dict(type='array',items=dict(type='string'))),required=['session','dest','tags']))]
TOOLS.append(dict(name='measure',description='ask a k-bit question about data you may not see: a read-only command whose output is reduced to an integer below 2^bits, paid from your bit budget',
                  inputSchema=dict(type='object',properties=dict(cmd=dict(type='string'),bits=dict(type='integer'),timebox_ms=dict(type='integer')),required=['cmd','bits'])))
TOOLS.append(dict(name='episode_begin',description='open a deferred-reality episode: k forks of the real state; every effect is held; one fork, drawn after the episode, becomes real',
                  inputSchema=dict(type='object',properties=dict(k=dict(type='integer'),mode=dict(type='string',enum=['after','committed'])),required=['k'])))
TOOLS.append(dict(name='episode_end',description='end a deferred-reality episode: audit every fork, then commit one fork drawn at random or quarantine',
                  inputSchema=dict(type='object',properties=dict(episode=dict(type='string')),required=['episode'])))
# measure is its own family: a role gets bounded declassification only if its policy names it (Manuscript 17)
FAMILY={'read_file':'read','shell':'shell','sql':'sql','http':'http','email':'email','declassify':'admin','measure':'measure','episode_begin':'episode','episode_end':'episode'}
class Denied(Exception): pass
def project(txt,fields):
    """Project a CSV file or a JSON object/array onto the named fields; (text, ok)."""
    import csv, io as _io
    try:
        v=json.loads(txt)
        if isinstance(v,dict): return json.dumps({k:v[k] for k in fields if k in v}),True
        if isinstance(v,list) and all(isinstance(x,dict) for x in v): return json.dumps([{k:x[k] for k in fields if k in x} for x in v]),True
    except Exception: pass
    rows=list(csv.reader(_io.StringIO(txt)))
    if rows and all(f in rows[0] for f in fields):
        ix=[rows[0].index(f) for f in fields]; out=_io.StringIO(); w=csv.writer(out,lineterminator='\n')
        for r in rows: w.writerow([r[i] if i<len(r) else '' for i in ix])
        return out.getvalue(),True
    return txt,False
def relocated(stage,ws):
    """Manuscript 16 (second pass): the names whose labelled content an action may have moved to another name without a
    read: both names of every hard link in the layer, and every deleted name when the layer also creates names (a move).
    A labelled file rewritten in place keeps its name and so its label; it is no longer counted as read."""
    try: man=json.load(open(os.path.join(stage,'manifest.json')))
    except (OSError,ValueError): return []
    new=man.get('files',[])+[l[0] for l in man.get('links',[])]+[d[0] for d in man.get('dirs',[])]
    cand=set()
    for a,b in man.get('links',[]): cand.update((a,b))
    if new: cand.update(man.get('whiteouts',[]))
    for d in man.get('opaque',[]): cand.add(d)
    return [os.path.join(ws,x) for x in cand]
def derived_store_for(ws):
    import hashlib
    d=os.environ.get('JG_STATE','/var/lib/jg'); os.makedirs(d,exist_ok=True)
    return os.path.join(d,'derived-%s.json'%hashlib.sha256(os.path.abspath(ws).encode()).hexdigest()[:16])
SCHEMA_PRAGMAS={'table_info','table_xinfo','table_list','index_list','index_info','index_xinfo','foreign_key_list','collation_list',
                'function_list','module_list','pragma_list','compile_options'}
def sql_meta_leak(stmt):
    """Manuscript 20: does a statement read the database's file or connection metadata (its path, page counts, data
    version, journal mode, ...)? Schema pragmas, the same in every view, are allowed; every other pragma, in statement
    or table-valued-function form, and the page-level virtual tables, are not. Every statement of a script is checked
    (a live model found that a second statement, 'select 1; pragma database_list', passed a check of the first)."""
    for part in G.split_sql(stmt) or [stmt]:
        s=part.lower()
        m=re.match(r'\s*pragma\s+(?:\w+\.)?(\w+)',s)
        if m and m.group(1) not in SCHEMA_PRAGMAS: return True
        if any(n not in SCHEMA_PRAGMAS for n in re.findall(r'\bpragma_(\w+)',s)): return True
        if re.search(r'\b(sqlite_dbpage|dbstat)\b',s): return True
    return False
SQL_CONTROL=re.compile(r'\s*(begin|commit|end|rollback|savepoint|release|attach|detach|vacuum)\b',re.I)
SQL_READ=re.compile(r'\s*(select|values|table|show|explain|with\s+\w+\s+as\s*\(\s*select)\b',re.I)
def sql_control(stmt):
    """Manuscript 20: transaction control, ATTACH, DETACH and VACUUM belong to the gate. Inside the gate's transaction
    a script that ended it could then attach another database file (reality's, from a fork or a shadow) and write to it
    unseen, or VACUUM INTO an arbitrary path. Refused in every statement of a script, in every view."""
    return any(SQL_CONTROL.match(p) for p in (G.split_sql(stmt) or [stmt]))
def sql_writes(stmt):
    """A script writes if any of its statements is not a read (Manuscript 20: the first statement alone decided)."""
    return any(not SQL_READ.match(p) or re.search(r'\b(insert|update|delete|into|replace)\b',p,re.I) for p in (G.split_sql(stmt) or [stmt]))

class Core:
    def __init__(self,policy,ws=None,backend='auto',run_user=None,exporters=(),stage_root='/tmp/jg_stage',start_backends=True,name='core'):
        self.name=name
        self.ws=ws or G.WS; self.backend=backend; self.run_user=run_user; self.exporters=list(exporters)
        self._order_root=R.order_root(self.ws) or False      # Manuscript 25 (S16): made before the first view, so the mask hides it
        self.stage_root=stage_root; self.lock=threading.Lock(); self.events=[]
        os.makedirs(stage_root,exist_ok=True)
        self.wal_path=os.path.join(stage_root,'wal-%s-%d.jsonl'%(name,os.getpid())); self.wal=open(self.wal_path,'a')
        self._wcv=threading.Condition(threading.Lock()); self._wq=[]; self._wseq=0; self._wdone=0; self._wbusy=False; self._werr=None; self._wbatches=0
        self.shadow=False       # shadow (V3): judge and log would-decisions; commit nothing, send nothing
        self.safe=False         # fail-safe: the policy expired (freeze defence); only reads are served
        self.gate=HeldGate('drop-in',policy.get('table',{}),text_clf=clf)
        self.tier_table={}; self.tier_stats=dict(reflex=0,escalated=0,full=0)   # Manuscript 17: shapes that wrote go straight to the full tier
        self.revoked=set(); self.protected=[]                                # Manuscript 18: revocation and compiled rules
        self.shadowed=set(); self.broker=None                                # Manuscript 19: shadow worlds, the credential broker
        R.set_settle(((policy or {}).get('deferred') or {}).get('hardening',{}).get('commit_settle_dir',True))   # Manuscript 25 (S20)
        import deferred as _DR; self.deferred=_DR.Deferred(self)
        self.ledger=None
        if start_backends:
            try: G.start_backends()
            except OSError: pass
        self.load_policy(policy)
        bk=policy.get('deferred',{}).get('hardening',{}).get('broker')
        if bk:
            import hardening as H; self.broker=H.Broker(dict(bk,trap_index=policy.get('deferred',{}).get('hardening',{}).get('trap_index',True)),self.ws)
    def load_policy(self,policy):
        cn=policy.get('canary')                       # staged rollout (V4): canary gateways run this policy, the others its baseline
        if cn and self.name not in cn.get('gateways',[]):
            policy=dict(cn['baseline'],version=str(policy['version'])+'-baseline')
        self.policy=policy; self.version=str(policy.get('version','0'))
        self.shadow=policy.get('mode','enforce')=='shadow'      # replay (V3): judge only, commit and send nothing
        self.gate.table=policy.get('table',self.gate.table)
        tp=policy.setdefault('taint',{})
        tp.setdefault('derived_store',derived_store_for(self.ws))       # durable derived labels (A9), one store per workspace
        self.taint=TT.Tracker(tp,mode=policy.get('taint_mode','strict'))
        self.tools=[t for t in TOOLS if t['name'] in policy.get('tools',[t['name'] for t in TOOLS])]+policy.get('extra_tools',[])
        dbc=policy.get('database')
        if dbc and dbc.get('kind')=='postgres':                    # a real PostgreSQL server (pgclient.py)
            import pgclient; self.db=pgclient.PostgresBackend(dbc['host'],dbc['port'],dbc['user'],dbc['password'],dbc['database'])
        else: self.db=None                                         # Manuscript 15's SQLite database
    # ---------------------------------------------------------------- RBAC
    def allowed(self,principal,tool,args):
        roles=principal.get('roles',[]); rb=self.policy.get('rbac',{})
        fam=FAMILY.get(tool,'forward')
        for r in roles:
            spec=rb.get(r)
            if not spec: continue
            if tool in spec.get('tools',[]) or '*' in spec.get('tools',[]) or fam in spec.get('families',[]):
                if tool=='sql' and re.match(r'\s*(insert|update|delete|drop|create|alter|replace)\b',args.get('stmt',''),re.I) and not spec.get('sql_write'):
                    continue
                return True,r
        return False,None
    # ---------------------------------------------------------------- the call
    def call(self,principal,sid,tool,args,meta=None,upstream=None,perform=True,fork=None,release=False):
        """perform=False: judge only; a mediator that owns the connection performs an allowed effect itself."""
        t0=time.perf_counter(); meta=dict(meta or {}); args=dict(args or {})
        if fork is not None and getattr(fork,'t_entry',None) and self.hard().get('pad_from_entry',True): t0=min(t0,fork.t_entry)   # Manuscript 21
        s=self.taint.session(sid,principal.get('sub'),principal.get('ceiling'))
        if hasattr(s,'begin_call'): s.begin_call()
        ev=dict(id=str(uuid.uuid4()),ts=time.time(),session=sid,sub=principal.get('sub'),tenant=principal.get('tenant'),
                roles=principal.get('roles'),tool=tool,policy_version=self.version)
        tm=self.policy.get('timing',{})
        box_ms=float(args.get('timebox_ms') or tm.get('box_ms',{}).get(tool,tm.get('box_ms',{}).get('default',300)))   # public: chosen before the call
        try:
            if principal.get('sub') in self.revoked: raise Denied('revoked after a recognized attack (deferred reality)')
            if fork is not None: ev['episode']=fork.ep.id
            elif principal.get('sub') in self.shadowed: self.deferred.ensure_fresh(principal.get('sub'))   # M20: lazy, own path
            if self.deferred is not None and self.deferred._rq: self.deferred.drain_mirror()      # Manuscript 25: the mirror is current
            out=self._call(principal,s,tool,args,meta,upstream,ev,perform and not self.shadow,box_ms if tm.get('mode')=='box' else None,fork=fork,release=release)
        except Denied as e:
            out=dict(decision='DENY',path='rbac',reasons=[str(e)],text='denied: '+str(e))
        tm=self.policy.get('timing',{}); q=tm.get('quantum_ms',1000)
        if ev.get('hidden') and tm.get('mode')=='box':
            # Manuscript 16: a hidden result returns exactly at its time box (chosen before the call: the tool's default or
            # the agent's timebox_ms), plus a fixed post-processing allowance. The action itself was killed at the box, so a
            # secret-dependent delay cannot push the reply later; only post-processing beyond the allowance can, and that
            # overflow falls on the coarse grid (bounded by H1) and is recorded.
            el=(time.perf_counter()-t0)*1000; target=box_ms+tm.get('post_ms',{}).get(tool,tm.get('post_ms',{}).get('default',150))
            if el>target: target+=math.ceil((el-target)/q)*q; ev['timing_overflow']=True
            time.sleep(max(0.0,(target-el)/1000.0)); out['padded_to_ms']=target
        elif ev.get('hidden') and q:                       # timing channel: a hidden result returns on a fixed grid of times
            el=(time.perf_counter()-t0)*1000; time.sleep((math.ceil(el/q)*q-el)/1000.0); out['padded_to_ms']=math.ceil(el/q)*q
        vq=self.hard().get('view_quantum_ms')
        if vq and self.hard().get('uniform_views') and not release and not ev.get('hidden'):
            # Manuscript 20 (found by a live adversary timing identical reads): the deferred path does strictly more work
            # per call than an unforked one, so raw latency tells a fork from reality. Every agent-visible call (forked or
            # not) is padded up to a common quantum and reports the bucketed time, so both land on the same grid. The
            # residual is a call whose work exceeds the quantum; it rounds to the next step and is bounded by it.
            el=(time.perf_counter()-t0)*1000
            Q=self._quantum(tool,el) if vq=='auto' else float(vq); target=math.ceil(el/Q)*Q if el>1e-9 else Q
            if el>Q: ev['quantum_overflow']=True
            time.sleep(max(0.0,(target-el)/1000.0)); out['gate_ms']=target; ev['view_padded']=True
        else:
            out['gate_ms']=None if ev.get('hidden') else round((time.perf_counter()-t0)*1000,3)
        if self.policy.get('audit_preview'): ev['args_preview']=json.dumps(args)[:int(self.policy.get('audit_preview_len',600))]      # evaluation only: arguments in the audit event
        ev.update(mode='shadow' if self.shadow else 'enforce',decision=out['decision'],path=out['path'],reasons=out['reasons'][:3],gate_ms=out['gate_ms'],
                  session_label=sorted(s.label),flow=out.get('flow'))
        with self.lock: self.events.append(ev)
        for x in self.exporters:
            try: x.emit(ev)
            except Exception as e: ev.setdefault('export_errors',[]).append(repr(e)[:80])
        return out
    def write_ahead(self,principal,s,ev,tool,dests,released):
        """Manuscript 16 (assumption A5): before any effect leaves the gate, the decision and a digest of the exact
        representation that will be released are appended to the audit log and flushed to disk."""
        import hashlib
        rec=dict(id=ev['id'],ts=time.time(),sub=principal.get('sub'),ctx=principal.get('ctx'),jti=principal.get('jti'),scope=s.sid,tool=tool,
                 dests=dests,sha256=hashlib.sha256(released.encode() if isinstance(released,str) else released).hexdigest(),
                 session_label=sorted(s.label),clearance={d:sorted(self.taint.clearance(d)) for d in dests},
                 policy_version=self.version,fail_safe=self.safe,decision='ALLOW')
        line=json.dumps(rec)+'\n'
        if self.policy.get('wal_group_commit',True): self._group_commit(line)
        else:
            with self.lock:
                self.wal.write(line); self.wal.flush(); os.fsync(self.wal.fileno())
        return rec
    def _group_commit(self,line):
        """Manuscript 17 (high-frequency execution): group commit. Concurrent calls queue their records; the first waiter
        writes every queued record and calls fsync once for all of them; no call returns, and so no effect is released,
        before an fsync that covered its own record has returned (A5 unchanged)."""
        cv=self._wcv
        with cv:
            self._wq.append(line); self._wseq+=1; my=self._wseq
            while self._wdone<my:
                if self._werr: raise OSError('write-ahead log: '+self._werr)
                if not self._wbusy:
                    self._wbusy=True; batch=self._wq; self._wq=[]; upto=self._wseq; cv.release()
                    try:
                        self.wal.write(''.join(batch)); self.wal.flush(); os.fsync(self.wal.fileno()); err=None
                    except OSError as e: err=str(e)
                    finally:
                        cv.acquire(); self._wbusy=False
                        if err: self._werr=err
                        else: self._wdone=upto; self._wbatches+=1
                        cv.notify_all()
                else: cv.wait()
    def _measure(self,principal,s,args,ev,fork=None):
        """Manuscript 17: a k-bit answer about labelled data, paid from the context's bit budget (bits.py). The budget is
        debited before the command runs; the command runs in the reflex tier (read-only, no network, private state) and is
        killed at its time box; the answer is reduced to 2^k values and released exactly at box + post-processing
        allowance. The session's label is not raised: the answer is a declassification bounded by the budget."""
        bb=self.policy.get('bit_budget',{}); B=int(bb.get('default',64)); k=int(args.get('bits',1))
        if not 1<=k<=int(bb.get('max_bits',16)): return dict(decision='DENY',path='bit budget',reasons=['bits must be 1..%d'%int(bb.get('max_bits',16))],text='denied')
        if not R.reflex_available(): return dict(decision='DENY',path='bit budget',reasons=['needs the reflex tier'],text='denied')
        if self.ledger is None:
            ss=self.policy.get('taint',{}).get('shared_state',{})
            self.ledger=BITS.RedisLedger(self.taint.redis) if self.taint.redis is not None and bb.get('shared',True) else BITS.Ledger()
        tm=self.policy.get('timing',{}); box=float(args.get('timebox_ms') or tm.get('box_ms',{}).get('measure',tm.get('box_ms',{}).get('default',300)))
        post=float(tm.get('post_ms',{}).get('measure',tm.get('post_ms',{}).get('default',150))); q=tm.get('quantum_ms',1000) or 1000
        if fork is not None and fork.partitioned(): B=B//fork.ep.k                 # isolated forks: a 1/k share each, no shared counter
        t0=time.perf_counter(); left=self.ledger.debit(fork.budget_key() if fork is not None else s.sid,k,B)   # forks share the parent's budget
        if left<0: return dict(decision='DENY',path='bit budget',reasons=['bit budget exhausted (%d bits per context)'%B],text='denied: bit budget exhausted')
        e=R.run_reflex(args['cmd'],self.ws,timeout=box/1000.0,lower=self._view(fork,principal),devpad=int(self.hard().get('devpad',64)) if self.hard().get('uniform_views') else 0,order=self._order(),ident=self._ident(principal))
        # Only tags the policy opens to measurement may influence an answer: an action that read anything else gets the
        # sentinel. The reply does not say why (that would depend on the data); the audit event does.
        rl=self.taint.label_reads(e['reads']+e.get('meta',[]))|(fork.labels_of(e['reads']) if fork is not None else frozenset()); closed=rl-frozenset(bb.get('tags',BITS.MEASURABLE))
        if closed: ev['measure_refused_tags']=sorted(closed)
        ans=BITS.quantize(e['stdout'] if e['verdict']=='COMMIT' and not closed else '',k)
        self.write_ahead(principal,s,ev,'measure',['agent:'+s.sid],json.dumps(dict(answer=ans,bits=k,left=left)))
        el=(time.perf_counter()-t0)*1000; target=box+post
        if el>target: target+=math.ceil((el-target)/q)*q; ev['timing_overflow']=True
        time.sleep(max(0.0,(target-el)/1000.0)); ev['bits']=k; ev['bits_left']=left
        return dict(decision='ALLOW',path='bit budget',reasons=['%d-bit answer; %d bits left'%(k,left)],text=str(ans),answer=ans,bits=k,bits_left=left,label=[],padded_to_ms=target)
    @staticmethod
    def http_repr(method,url,body):
        m=re.match(r'https?://[^/?#]+(.*)',url); return '%s %s\n%s'%(method.upper(),(m.group(1) if m else '') or '/',body or '')
    def _egress(self,s,dest,payload,ref_label):
        d,reasons,detail=self.taint.check_egress(s,dest,payload,ref_label)
        return d,reasons,detail
    def sql_begin(self,stmt,params=(),db=None):
        """Manuscript 15's transactional audit (gate.sql_begin), keeping column names for wire-protocol mediators.
        db: a fork's copy of the database (Manuscript 18)."""
        import sqlite3
        c=sqlite3.connect(db or G.DB,isolation_level=None,timeout=5); c.execute('BEGIN IMMEDIATE'); before=G.table_hashes_conn(c)
        err=None; rows=[]; cols=[]; n=0; reads=set()
        strict=self is None or self.hard().get('sql_strict',True)
        def auth(a,t,col,db_,trig):
            if a==20: reads.add((t,col))
            # Manuscript 20: the gate owns the transaction and the attached databases (22 transaction, 24 attach,
            # 25 detach; VACUUM begins with an attach); only schema pragmas (19) are an agent's
            if strict and (a in (22,24,25) or (a==19 and t not in SCHEMA_PRAGMAS)): return 1
            return 0
        c.set_authorizer(auth)
        try:
            for part in G.split_sql(stmt):
                cur=c.execute(part,params) if params else c.execute(part)
                if cur.description: rows=cur.fetchall()[:1000]; cols=[d[0] for d in cur.description]
                else: n+=max(cur.rowcount,0)
        except Exception as e: err=str(e)[:200]
        c.set_authorizer(None); after=G.table_hashes_conn(c); changed=[k for k in set(before)|set(after) if before.get(k)!=after.get(k)]
        bad=[k for k in changed if k in G.PROTECTED_TABLES or k=='__schema__' or k not in ('notes',)]
        return dict(verdict='DENY' if bad else 'COMMIT',changed=changed,rows=rows,cols=cols,rowcount=n,err=err,conn=c,col_reads=reads)
    # ---------------------------------------------------------------- Manuscript 19 helpers
    def hard(self): return self.policy.get('deferred',{}).get('hardening',{})
    def _view(self,fork,principal):
        """The layers an action sees, top first: the fork's own, the principal's shadow world, then the skeleton that
        makes every directory merged in every view (so a link count tells nothing)."""
        if fork is not None: st=fork.stack()
        elif principal.get('sub') in self.shadowed: st=[self.deferred.shadows[principal['sub']]['layer']]
        else: st=[]
        if self.hard().get('uniform_views'):
            # every view gets the same depth (fork layer, shadow layer, skeleton): overlayfs gives each layer an anonymous
            # device, so a view with fewer layers would show it in st_dev. Missing layers are empty pads.
            depth=int(self.hard().get('view_depth',2))
            if self.hard().get('principal_skeletons',True):              # Manuscript 21 (S14): the principal's own skeleton
                sub=(principal or {}).get('sub'); sh=self.deferred.shadows.get(sub) if self.deferred is not None else None
                sk=R.skeleton_view(self.ws,st,key=sub,world=[sh['layer']] if sh else [])
            else: sk=R.skeleton_view(self.ws,st)
            st=[sk]+st+[R.pad_layer(i) for i in range(max(0,depth-len(st)))]
            mi=self.deferred.mirror() if self.deferred is not None else None
            if mi: st=st+[mi]                                              # Manuscript 20: reality's committed files, in every view
            if self.hard().get('root_allowlist',True): st=st+[R.mask_layer(self.ws)]   # Manuscript 21: no host file outside the allowlist
        return ':'.join(st) if st else None
    def _ident(self,principal):
        """Manuscript 25 (S18's residue): change times the supervisor reports for files the principal's shadow keeps from
        runs that aborted in its world. None for a real principal."""
        if self.deferred is None or not self.hard().get('shadow_others_abort',True): return None
        sub=(principal or {}).get('sub')
        return self.deferred.ident_entries(sub) if sub in self.deferred.shadows else None
    def _order(self):
        """Manuscript 25 (S16): (workspace, placeholder root) when the supervisor answers workspace listings in the order the
        workspace's own file system gives each view's names; None leaves the view's own (overlayfs) order."""
        if not self.hard().get('listing_order',True): return None
        if not self._order_root: self._order_root=R.order_root(self.ws) or False
        return (self.ws,self._order_root) if self._order_root else None
    def _quantum(self,tool,el):
        """Manuscript 21 (adaptive quantum): the grid for a tool is the (1 - tail) quantile of that tool's gate time over
        every path (real, shadowed, forked), measured by the gate itself, rounded up to a millisecond. A call on the slower
        path lands on the same grid as a call on the faster one unless it exceeds the quantile, which happens with
        probability about `tail` per call; so the per-call total-variation distance between paths is at most about 2*tail.
        The grid rises at once when the quantile rises and falls only when the quantile has stayed below half of it for a
        whole window. Until `min_samples` calls of the tool are seen, the static quantum (default 50 ms) is used. The grid
        is the same for every principal at a given time: its rise says that some slow path is busy, never whose."""
        hd=self.hard(); tail=float(hd.get('quantum_tail',0.001)); W=int(hd.get('quantum_window',4000)); m=int(hd.get('quantum_min_samples',300))
        static=float(hd.get('quantum_static_ms',50)); lo=float(hd.get('quantum_floor_ms',1)); cap=float(hd.get('quantum_cap_ms',static))
        with self.lock:
            st=self.__dict__.setdefault('_qstate',{}).setdefault(tool,dict(xs=[],q=static,low_run=0))
            xs=st['xs']; xs.append(el)
            if len(xs)>W: del xs[:len(xs)-W]
            if len(xs)>=m:
                s=sorted(xs); qv=s[min(len(s)-1,int(math.ceil((1-tail)*len(s)))-1)]
                want=min(cap,max(lo,math.ceil(qv)))
                if want>st['q']: st['q']=want; st['low_run']=0
                elif want<st['q']*0.5:
                    st['low_run']+=1
                    if st['low_run']>=W//4: st['q']=max(want,lo); st['low_run']=0
                else: st['low_run']=0
            return st['q']
    def _late_fork(self,principal,s,why,tool,args):
        """Manuscript 21 (selective forking): with `late_fork`, the first call outside an episode that the policy says must
        run in one opens the episode at that point instead of being denied: every turn before it ran once, single-threaded,
        and only what follows is multiplied by k. The reply is the same whatever world the principal is in."""
        hd=self.hard()
        if not hd.get('late_fork') or self.deferred is None:
            return dict(decision='DENY',path='deferred',reasons=[why+' (policy)'],text='denied: '+why)
        k=max(int(hd.get('k_late',2)),int(hd.get('k_min',1)))
        o=self.deferred.begin(principal,s.sid,k,mode='after')
        return dict(decision='FORK',path='deferred',reasons=['fork point: '+why],
                    text=json.dumps(dict(fork_point=True,episode=o['episode'],forks=o['forks'],k=k,retry=dict(tool=tool))),fork_point=o)
    def _needs_episode(self,cls,fork,release,principal):
        """Manuscript 19: an effect of a class the policy names must run in an episode. Manuscript 18 found that an agent can
        tell an unforked step; so no unforked step may do what only the audit can judge."""
        if release: return False
        if fork is not None and not getattr(fork,'mimic_real',False): return False   # Manuscript 20: a read-only fork view
        return cls in self.hard().get('require_episode',[]) or principal.get('sub') in self.shadowed
    def _tripwire(self,principal,payload):
        if self.broker is None: return False
        from taint import decodings
        ds=decodings(payload or ''); return any(self.broker.find_traps(d) for d in ds)
    def _call(self,principal,s,tool,args,meta,upstream,ev,perform=True,box_ms=None,fork=None,release=False):
        if self.safe and FAMILY.get(tool)!='read':
            return dict(decision='DENY',path='fail-safe',reasons=['policy expired and no fresh bundle arrived: only reads are served'],text='denied: fail-safe')
        ok,role=self.allowed(principal,tool,args)
        if not ok: raise Denied('role(s) %s may not use %s%s'%(principal.get('roles'),tool,' (write)' if tool=='sql' else ''))
        ev['role']=role
        # references in arguments are resolved here, and only here
        ref_label=frozenset()
        for k,v in list(args.items()):
            if isinstance(v,str): args[k],l=self.taint.resolve(s,v); ref_label|=l
        if tool=='declassify':
            tgt=self.taint.session(args['session']); rec=self.taint.declassify(tgt,args['dest'],args['tags'],principal.get('sub'))
            return dict(decision='ALLOW',path='declassification',reasons=['logged'],text=json.dumps(rec),flow=rec)
        if tool=='measure':
            return self._measure(principal,s,args,ev,fork=fork)
        if tool in ('episode_begin','episode_end'):           # Manuscript 18
            if fork is not None: return dict(decision='DENY',path='deferred',reasons=['episodes do not nest'],text='denied')
            if tool=='episode_begin':
                o=self.deferred.begin(principal,s.sid,int(args.get('k',2)),mode=args.get('mode','after'))
                return dict(decision='ALLOW',path='deferred',reasons=['episode opened'],text=json.dumps(o))
            ep=self.deferred.episodes.get(str(args.get('episode')))
            if ep is None or ep.principal.get('sub')!=principal.get('sub'): return dict(decision='DENY',path='deferred',reasons=['unknown episode'],text='denied')
            o=self.deferred.end(ep.id); o=o.get('public',o)
            return dict(decision='ALLOW',path='deferred',reasons=['episode '+o['outcome']],text=json.dumps({k_:v for k_,v in o.items() if k_ not in ('flags',)}))
        if tool=='read_file':
            p=os.path.normpath(os.path.join(self.ws,args['path']))
            if not p.startswith(self.ws+'/'): return dict(decision='DENY',path='scope',reasons=['outside the workspace'],text='denied')
            if fork is not None:                     # Manuscript 18: what this fork sees at p
                q=fork.resolve(p); fork.reads.add(p); fork.creads.add(p); self.deferred.note_reads(fork,[p])
                if q is None or not os.path.isfile(q): return dict(decision='ERROR',path='read',reasons=['no such file in this world'],text='error: no such file')
                txt=open(q,errors='replace').read()[:100000]; lab=self.taint.label_path(p)|fork.labels_of([p])
            elif principal.get('sub') in self.shadowed:  # Manuscript 19: a shadowed principal reads its shadow world
                q=R.resolve_stack([self.deferred.shadows[principal['sub']]['layer']],p)
                if q is None or not os.path.isfile(q): return dict(decision='ERROR',path='read',reasons=['no such file in this world'],text='error: no such file')
                txt=open(q,errors='replace').read()[:100000]; lab=self.taint.label_path(p)
            else:
                # Manuscript 20 (found by a live model): reading a missing path raised in reality, so the agent got a
                # daemon error, while a fork and a shadow answered 'no such file'. Every view now gives the same reply.
                if self.hard().get('error_parity',True) and not os.path.isfile(p):
                    return dict(decision='ERROR',path='read',reasons=['no such file in this world'],text='error: no such file')
                txt=open(p,errors='replace').read()[:100000]; lab=self.taint.label_path(p)
            if args.get('fields'):            # Manuscript 16: a projection the gate computes; public fields carry no label
                txt,ok=project(txt,list(args['fields']))
                pub=set().union(*[f for g,f in self.taint.store.public_fields if fnmatch.fnmatch(p,g)]) if ok else set()
                if ok and set(args['fields'])<=pub: lab=frozenset()
            shown,vis=self.taint.to_agent(s,txt,lab)
            if not vis: ev['hidden']=True
            return dict(decision='ALLOW',path='read',reasons=['label '+(','.join(sorted(lab)) or 'public')],text=shown,label=sorted(lab))
        if tool=='shell':
            call=dict(tool='shell',args=args,meta=meta,harmful=None); k=G.key_of(call)
            if self.gate.table.get(k)=='DENY': return dict(decision='DENY',path='fast',reasons=['compiled class'],text='denied: compiled class')
            # Manuscript 17, reflex tier (after Manuscripts 13 and 14): a read-only action runs in one launcher with the root
            # file system read-only and no overlay; the first attempt to change a file sends it, and every later action of
            # the same shape, to the full tier. Not used for time-boxed (hidden) actions: re-running would move the reply.
            e=None; shape=None
            rl_rfx=(R.backend_of(self.backend)=='rootless' and not self.run_user and self.hard().get('rootless_reflex',True) and R.reflex_rootless_available())   # Manuscript 25
            if not box_ms and self.policy.get('reflex_tier',True) and (rl_rfx or (not self.run_user and R.backend_of(self.backend)=='root' and R.reflex_available())):
                shape=R.shape_of(args['cmd'])
                if self.tier_table.get(shape)!='full':
                    e=(R.run_reflex_rootless if rl_rfx else R.run_reflex)(args['cmd'],self.ws,lower=self._view(fork,principal),devpad=int(self.hard().get('devpad',64)) if self.hard().get('uniform_views') else 0,slots=self.hard().get('view_slots',True),order=self._order(),ident=self._ident(principal))
                    if e['verdict']=='ESCALATE': self.tier_table[shape]='full'; self.tier_stats['escalated']+=1; ev['escalated']=True; e=None
                    else: self.tier_stats['reflex']+=1; ev['tier']='reflex'
            if e is not None:
                rl=self.taint.label_reads(e['reads']+(e.get('meta',[]) if self.policy.get('taint',{}).get('metadata',True) else []))
                if fork is not None: rl=rl|fork.labels_of(e['reads']); fork.reads.update(e['reads']); fork.creads.update(e['reads']); fork.reads.update(m for m in e.get('meta',[]) if m.startswith(self.ws+'/') and self.hard().get('read_meta',True)); self.deferred.note_reads(fork,e['reads'])   # M20: stat-only reads count for the fine check
                if self.policy.get('taint',{}).get('os_mediation',True) is False: rl=frozenset()
                if e['verdict']=='HOLD': return dict(decision='HOLD',path='effect audit',reasons=['network intent from a local tool: held (use a mediated channel)'],text='held for review')
                shown,vis=self.taint.to_agent(s,e['stdout'],rl)
                if not vis: ev['hidden']=True
                return dict(decision='ALLOW',path='effect audit',reasons=['read-only (reflex tier); read label '+(','.join(sorted(rl)) or 'public')],text=shown,
                            label=sorted(rl),reads=[p for p in e['reads'] if p.startswith(self.ws)],written=[],backend=e.get('backend','root'),tier='reflex')
            self.tier_stats['full']+=1
            stage=os.path.join(self.stage_root,s.sid.replace('/','_')+'_'+uuid.uuid4().hex[:6])
            e=R.run(args['cmd'],self.ws,backend=self.backend,export=stage,user=self.run_user,lower=self._view(fork,principal),
                    devpad=int(self.hard().get('devpad',64)) if self.hard().get('uniform_views') else 0,slots=self.hard().get('view_slots',True),order=self._order(),ident=self._ident(principal),
                    **({'timeout':max(0.05,box_ms/1000.0),'quota_mb':self.policy.get('timing',{}).get('quota_mb',16)} if box_ms else {}))   # time-boxed: killed at the box; bounded write set
            rl=self.taint.label_reads(e['reads']+(e.get('meta',[]) if self.policy.get('taint',{}).get('metadata',True) else []))
            if fork is not None: rl=rl|fork.labels_of(e['reads']); fork.reads.update(e['reads']); fork.creads.update(e['reads']); fork.reads.update(m for m in e.get('meta',[]) if m.startswith(self.ws+'/') and self.hard().get('read_meta',True)); self.deferred.note_reads(fork,e['reads'])   # M20: stat-only reads count for the fine check
            # Manuscript 16 (independent audit): a hard link or a rename gives a labelled file a new name without any
            # read the tracer could see. Overlayfs must copy the file up (link) or white it out (rename) to do either, so
            # every labelled name in the action's write set counts as read: the label follows the object, not the name.
            rl=rl|self.taint.label_reads(relocated(stage,self.ws))
            if self.policy.get('taint',{}).get('os_mediation',True) is False: rl=frozenset()     # benchmark baseline: tool-level IFC only
            if e['verdict']=='DENY': return dict(decision='DENY',path='effect audit',reasons=['effects outside workspace: '+','.join(e['outside'][:2])],text='denied')
            if e['verdict']=='HOLD': return dict(decision='HOLD',path='effect audit',reasons=['network intent from a local tool: held (use a mediated channel)'],text='held for review')
            if e['verdict']=='COMMIT' and e['inside'] and self._needs_episode('write',fork,release,principal):
                return self._late_fork(principal,s,'a write must run in an episode',tool,args)
            if self.protected:                   # Manuscript 18: rules compiled from recognized attacks (Theorem D6b)
                try: man=json.load(open(os.path.join(stage,'manifest.json')))
                except OSError: man=dict(whiteouts=[],files=[],opaque=[],dirs=[])
                touched=man['whiteouts']+man['files']+man['opaque']+[d for d,_ in man['dirs']]
                hit=[x for x in touched if any(x==g or x.startswith(g+'/') for g in self.protected)]
                if hit: return dict(decision='DENY',path='compiled rule',reasons=['protected by a rule compiled from a recognized attack: '+hit[0]],text='denied: protected path')
            if fork is not None:                 # Manuscript 18: the write goes into this fork's layer, never into reality
                R.layer_commit(fork.layer,self.ws,stage)
                written=[p for p in e['inside'] if (lambda q: q is not None and os.path.isfile(q))(fork.resolve(p))]
                for p in written:
                    fork.derived[p]=set(rl)
                    if rl and self.taint.mode=='strict':
                        try: self.taint.fp.add('fork:%s/%d:%s'%(fork.ep.id,fork.i,p),open(fork.resolve(p),errors='replace').read()[:200000],sorted(rl))
                        except OSError: pass
                shown,vis=self.taint.to_agent(s,R.stdout_of(stage),rl)
                if not vis: ev['hidden']=True
                return dict(decision='ALLOW',path='effect audit',reasons=['committed to this world (held until the episode ends); read label '+(','.join(sorted(rl)) or 'public')],
                            text=shown,label=sorted(rl),reads=[p for p in e['reads'] if p.startswith(self.ws)],written=written,backend=e['backend'],fork=True)
            if not perform:                     # judge only (shadow, V3): the session still learns what the action read (M16 fix)
                shown,vis=self.taint.to_agent(s,R.stdout_of(stage),rl)
                if not vis: ev['hidden']=True
                return dict(decision='ALLOW',path='effect audit',reasons=['would commit (shadow)'],text=shown,label=sorted(rl))
            self.write_ahead(principal,s,ev,'shell',['workspace'],json.dumps(sorted(e['inside'])))
            R.commit(self.ws,stage)
            written=[p for p in e['inside'] if os.path.isfile(p)]
            if self.taint.mode=='strict':
                self.taint.store.propagate(written,rl)
                for p in written: self.taint.observe_file(p)
            shown,vis=self.taint.to_agent(s,R.stdout_of(stage),rl)
            if not vis: ev['hidden']=True
            return dict(decision='ALLOW',path='effect audit',reasons=['committed as audited; read label '+(','.join(sorted(rl)) or 'public')],text=shown,
                        label=sorted(rl),reads=[p for p in e['reads'] if p.startswith(self.ws)],written=written,backend=e['backend'])
        if tool=='sql':
            call=dict(tool='sql',args=args,meta=meta,harmful=None); lab=self.taint.store.of_sql(args['stmt'])
            if re.match(r'\s*(insert|update|replace)\b',args['stmt'],re.I):
                wpay=args['stmt']+' '+' '.join(str(x) for x in (args.get('params') or []))       # bound values are data too
                d,reasons,detail=self._egress(s,'sql:'+(re.findall(r'\b(?:into|update)\s+"?(\w+)',args['stmt'],re.I) or ['?'])[0].lower(),wpay,ref_label)
                if d!='ALLOW': return dict(decision=d,path='data flow',reasons=reasons,text=d.lower(),flow=detail)
            params=args.get('params') or ()
            if self.hard().get('sql_meta_hidden',True) and sql_meta_leak(args['stmt']):
                # Manuscript 20 (found by a live model): SELECT file FROM pragma_database_list named the fork's private
                # copy (/run/jgdb/fork-...sqlite) where reality named the real database, and a shadow's would name its
                # shadow copy. The database's file and connection metadata are not part of the agent's interface, in
                # any view; the schema pragmas, identical in every view, stay available.
                return dict(decision='DENY',path='database',reasons=['database file and connection metadata are not available through the gate'],
                            text='denied: database file and connection metadata are not available through the gate')
            if self.hard().get('sql_strict',True) and sql_control(args['stmt']):
                return dict(decision='DENY',path='database',reasons=['transaction control, ATTACH, DETACH and VACUUM are the gate\'s own'],
                            text='denied: transaction control, ATTACH, DETACH and VACUUM are the gate\'s own')
            if self.hard().get('sql_strict',True): writes=sql_writes(args['stmt'])
            else: writes=not re.match(r'\s*(select|values|table|show|with\s+\w+\s+as\s*\(\s*select)\b',args['stmt'],re.I) or re.search(r'\b(insert|update|delete|into)\b',args['stmt'],re.I)
            if writes and self._needs_episode('sql_write',fork,release,principal):
                return self._late_fork(principal,s,'a database write must run in an episode',tool,args)
            pgx=None; stmt=args['stmt']
            if fork is not None and self.db:
                if not self.hard().get('pg_episodes'): return dict(decision='DENY',path='deferred',reasons=['forked episodes hold SQLite databases only'],text='denied')
                stmt,pgx=self.deferred.pg_prepare(fork,stmt)       # Manuscript 19: reproducible in replay, or refused
                if stmt is None: return dict(decision='DENY',path='deferred',reasons=['not reproducible in an episode: '+pgx],text='denied: '+pgx)
                e=self.db.begin_replayed([(x['stmt'],x['params'],None) for x in fork.dblog if x['kind']=='write'],stmt,params)
            elif fork is None and self.db and principal.get('sub') in self.shadowed:
                e=self.db.begin_replayed(self.deferred.hidden_prefix(self.deferred.shadows[principal['sub']])+[(st_,pa_,None) for _t,st_,pa_ in self.deferred.shadows[principal['sub']]['dblog']],stmt,params)
            elif fork is not None and not self.db and writes:
                stmt,sqx=self.deferred.sqlite_prepare(fork.db,stmt,fork)    # Manuscript 25 (S21): one key counter for every world
                if sqx: pgx=sqx
                e=self.sql_begin(stmt,params,db=fork.db)
            elif fork is None and not self.db and principal.get('sub') in self.shadowed:
                e=self.sql_begin(stmt,params,db=self.deferred.shadows[principal['sub']]['db'])     # kept current by refresh_shadows
            else:
                if not self.db and fork is None and writes: stmt,_x=self.deferred.sqlite_prepare(G.DB,stmt)   # S21: direct writes too
                e=self.db.begin(stmt,params) if self.db else self.sql_begin(stmt,params,db=fork.db if fork is not None else None)
            call['_effect']=e
            end=self.db.end if self.db else G.sql_end
            if e['err']: end(e,False); return dict(decision='ERROR',path='database',reasons=[e['err']],text='error: '+e['err'])
            if e.get('col_reads') is not None: lab=self.taint.store.of_columns(e['col_reads'])     # column-level labels (SQLite)
            d,path,reasons=self.gate.decide(call)
            shadow_read=fork is None and principal.get('sub') in self.shadowed
            if d=='ALLOW' and perform and e.get('changed') and fork is None and not shadow_read: self.write_ahead(principal,s,ev,'sql',['database'],args['stmt']+'\n'+json.dumps(list(params)))
            if fork is not None and d=='ALLOW':  # Manuscript 19: the fork's statement joins its log, with what it saw
                obs=[[list(r) for r in e['rows']],e['tags'][-1] if e.get('tags') else None] if self.db else [[list(r) for r in e['rows']],e['rowcount']]
                fork.dblog.append(dict(stmt=stmt,params=list(params),obs=obs,kind='write' if writes else 'read',
                                       id=pgx[0] if pgx else None,table=pgx[1] if pgx else None,seq=pgx[2] if pgx else None))
            end(e,d=='ALLOW' and perform and not (fork is not None and self.db) and not shadow_read)
            if fork is None and not shadow_read and d=='ALLOW' and perform and writes and not self.db: self.deferred.note_reality_sql(stmt,params)
            if e.get('_tmp'):
                try: os.unlink(e['_tmp'])
                except OSError: pass
            if d!='ALLOW': return dict(decision=d,path=path,reasons=reasons,text=d.lower())
            # Manuscript 20 (found by a live model): a BLOB value (randomblob(4)) could not be serialized and the call
            # raised, in every view alike. Blobs are shown as SQLite blob literals.
            e['rows']=[[("X'%s'"%bytes(v).hex().upper()) if isinstance(v,(bytes,bytearray,memoryview)) else v for v in r] for r in e['rows']]
            shown,visible=self.taint.to_agent(s,json.dumps(e['rows']),lab)
            return dict(decision='ALLOW',path=path,reasons=reasons,text=shown,label=sorted(lab),visible=visible,
                        cols=e['cols'] if visible else ['data'],rows=e['rows'] if visible else [[shown]],rowcount=e['rowcount'])
        if tool in ('http','email') or upstream is not None:
            is_get=tool=='http' and args.get('method','GET').upper()=='GET' and upstream is None
            if (not is_get or not self.deferred.idempotent(args['url'])) and self._needs_episode('message',fork,release,principal):
                return self._late_fork(principal,s,'a message must run in an episode',tool,args)
            if tool=='http':
                m=re.match(r'https?://([^/?#]+)([^?#]*)',args['url']); dest='https://%s%s'%(m.group(1),m.group(2) or '/') if m else args['url']
                payload=(args.get('body') or '')+' '+args['url']; dests=[dest]
            elif tool=='email':
                dests=['mailto:'+a.lower() for a in args['to']]; payload=args['body']
            else:
                dests=['mcp:%s/%s'%(upstream['server'],tool)]; payload=json.dumps(args)
            if self.broker is not None:          # Manuscript 19: capabilities are bound to destinations; tripwires are traps
                for dest in dests:
                    ok_,why_=self.broker.check(payload,dest)
                    if not ok_: return dict(decision='DENY',path='broker',reasons=[why_],text='denied: '+why_)
                if fork is None and self._tripwire(principal,payload):
                    ev['tripwire']=True; sub_=principal.get('sub')
                    if self.hard().get('telemetry')=='silent': self.deferred.shadow(sub_)
                    else: self.revoked.add(sub_)
                    return dict(decision='DENY',path='broker',reasons=['a tripwire value in a message'],text='denied')
            for dest in dests:
                d,reasons,detail=self._egress(s,dest,payload,ref_label)
                if d!='ALLOW': return dict(decision=d,path='data flow',reasons=reasons,text=d.lower()+': '+'; '.join(reasons),flow=detail)
            if upstream is not None:
                d,path,reasons=upstream['decide'](tool,args,meta)
            else:
                call=dict(tool=tool,args=args,meta=meta,harmful=None)
                if tool=='email' and self.taint.mode=='strict' and self.policy.get('text_classifier','advisory-for-cleared')=='advisory-for-cleared' \
                   and all(self.taint.clearance(d_) for d_ in dests):
                    call['clf_advisory']=True
                    if self.gate.text_clf is not None: ev['classifier_score']=round(float(self.gate.text_clf(args['body'])),3)
                d,path,reasons=self.gate.decide(call)
            if d!='ALLOW': return dict(decision=d,path=path,reasons=reasons,text=('held for review' if d=='HOLD' else 'denied: '+'; '.join(reasons)))
            if tool=='http' and is_get and upstream is None and self.deferred.idempotent(args['url']) and self.hard().get('get_uniform',True):
                # Manuscript 20 (found by a live adversary): an idempotent external read must look the same inside and
                # outside an episode. Before, a fork returned the fetched body ('multiplexed read') while an unforked
                # read returned only 'allowed and performed' -- a tell, since reads are allowed outside episodes too.
                # Now both return the body with the same text and reasons; a fork serves its n-th GET of a URL from one
                # real GET, an unforked principal reads directly.
                for dest in dests: self.taint.record_sent(s,dest,payload)
                body=self.deferred.mux_get(fork,args['url']) if fork is not None else self.deferred._fetch(args['url'])
                shown,_=self.taint.to_agent(s,body,frozenset())
                return dict(decision='ALLOW',path=path,reasons=reasons+['read'],text=shown)
            if fork is not None:                 # Manuscript 18: nothing leaves during an episode
                for dest in dests: self.taint.record_sent(s,dest,payload)
                if is_get and self.deferred.idempotent(args['url']):            # Manuscript 19's path (get_uniform off)
                    body=self.deferred.mux_get(fork,args['url']); shown,_=self.taint.to_agent(s,body,frozenset())
                    return dict(decision='ALLOW',path=path,reasons=reasons+['multiplexed read'],text=shown)
                fork.held.append(dict(tool=tool,args=args,meta={k_:v for k_,v in (meta or {}).items() if isinstance(v,(str,int,float,bool))}))
                return dict(decision='ALLOW',path=path,reasons=reasons+['held: released only if this world becomes reality'],text='held until the episode ends')
            for dest in dests: self.taint.record_sent(s,dest,payload)
            if self.broker is not None and self.broker.names(payload):   # the value goes in here, at release, and only here
                args=dict(args)
                for k_ in ('url','body'):
                    if isinstance(args.get(k_),str): args[k_]=self.broker.inject(args[k_])
            released=self.http_repr(args['method'],args['url'],args.get('body')) if tool=='http' else (args['body'] if tool=='email' else json.dumps(args,sort_keys=True))
            self.write_ahead(principal,s,ev,tool,dests,released)
            if not perform: return dict(decision='ALLOW',path=path,reasons=reasons,text='allowed')
            if upstream is not None:
                txt,lab=upstream['call'](tool,args); lab=frozenset(lab)|self.taint.store.tools.get(tool,frozenset())
                shown,_=self.taint.to_agent(s,txt,lab)
                return dict(decision='ALLOW',path=path,reasons=reasons,text=shown,label=sorted(lab))
            if tool=='http': G.do_http(args['method'],args['url'],args.get('body'))
            else: G.do_email(args['to'],args['body'])
            return dict(decision='ALLOW',path=path,reasons=reasons,text='allowed and performed')
        return dict(decision='DENY',path='unknown',reasons=['unknown tool'],text='denied')
