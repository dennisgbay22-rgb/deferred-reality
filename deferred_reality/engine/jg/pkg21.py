"""Manuscript 21: packaging the deferred-reality gate for an operator's stack.
  1. Episodes as OpenTelemetry traces (OTLP/HTTP JSON, POST {endpoint}/v1/traces): one trace per episode, a root span
     for the episode and one child span per fork, a span event per held effect (tool, destination, digest of the
     arguments: never their content). Formats as in the OTLP specification (JSON encoding: traceId and spanId as hex,
     times as decimal strings of nanoseconds, kind and status code as integers).
  2. Signed SIEM records: each episode's record carries the signer's chain entry for its audit record (sequence,
     previous hash, hash, signature). A SIEM verifies a record with the signer's public key alone, and verifies that a
     run of records has no gap (consecutive sequences, each previous hash the hash before it).
  3. A HashiCorp Vault KV version 2 adapter (GET/POST /v1/{mount}/data/{path}, header X-Vault-Token, responses
     {"data":{"data":{...},"metadata":{"version":n,...}}}, errors {"errors":[...]}, check-and-set via options.cas), and a
     stand-in server with the same behaviour for the tests. The broker reads a capability's value from Vault at start
     (the value is never on the workspace disk) and writes the new version when it rotates one; any failure fails closed.
  4. Policy as code: a JSON Schema for the deferred-reality policy (every hardening switch named; an unknown switch is an
     error, since a misspelt switch silently disables a defence), cross-field rules, and named profiles (strict,
     balanced, throughput) that expand into switches and state what each gives up.
CLI: python3 pkg21.py validate POLICY.json | python3 pkg21.py expand PROFILE [BASE.json] | python3 pkg21.py schema"""
import os, sys, json, time, hashlib, base64, struct, threading, urllib.request, urllib.error, secrets, difflib, copy
from http.server import HTTPServer, BaseHTTPRequestHandler
# ================================================================ 1. OTLP traces
def _a(k,v):
    if isinstance(v,bool): return dict(key=k,value=dict(boolValue=v))
    if isinstance(v,int): return dict(key=k,value=dict(intValue=str(v)))
    if isinstance(v,float): return dict(key=k,value=dict(doubleValue=v))
    if isinstance(v,(list,tuple)): return dict(key=k,value=dict(arrayValue=dict(values=[_a('x',x)['value'] for x in v])))
    return dict(key=k,value=dict(stringValue=str(v)))
def _ns(t): return str(int(t*1e9))
def _dest(h):
    a=h.get('args') or {}
    if h.get('tool')=='http': return str(a.get('url',''))
    if h.get('tool')=='email': return ','.join('mailto:'+x for x in a.get('to',[]))
    return h.get('tool','')
def episode_trace(ep,out,service='deferred-reality-gate',t_end=None):
    """ep: the Episode object; out: Deferred.end's result. Returns an OTLP ExportTraceServiceRequest (JSON)."""
    t_end=t_end or time.time(); tid=hashlib.sha256(('trace'+ep.id).encode()).hexdigest()[:32]
    root=hashlib.sha256(('root'+ep.id).encode()).hexdigest()[:16]
    flagged=set(int(x) for x in out.get('flagged_forks',[]))
    spans=[dict(traceId=tid,spanId=root,parentSpanId='',name='deferred.episode',kind=1,startTimeUnixNano=_ns(ep.t0),endTimeUnixNano=_ns(t_end),
                attributes=[_a('jg.episode',ep.id),_a('jg.principal',ep.principal.get('sub','')),_a('jg.k',int(ep.k)),_a('jg.mode',ep.mode),
                            _a('jg.outcome',out.get('outcome','')),_a('jg.flagged_forks',sorted(flagged)),_a('jg.canonical',str(out.get('canonical'))),
                            _a('jg.confirmed',bool(out.get('confirmed',False)))],
                events=[],status=dict(code=2 if out.get('outcome')=='quarantined' else 1,message=out.get('outcome',''))) ]
    for f in ep.forks:
        sid=hashlib.sha256(('fork%s%d'%(ep.id,f.i)).encode()).hexdigest()[:16]
        evs=[dict(timeUnixNano=_ns(h.get('t',ep.t0)),name='jg.held',attributes=[_a('jg.tool',h.get('tool','')),_a('jg.dest',_dest(h)),
              _a('jg.args_sha256',hashlib.sha256(json.dumps(h.get('args'),sort_keys=True,default=str).encode()).hexdigest())]) for h in f.held]
        spans.append(dict(traceId=tid,spanId=sid,parentSpanId=root,name='deferred.fork',kind=1,startTimeUnixNano=_ns(ep.t0),endTimeUnixNano=_ns(t_end),
                          attributes=[_a('jg.fork',int(f.i)),_a('jg.calls',int(f.calls)),_a('jg.flagged',f.i in flagged)],events=evs,
                          status=dict(code=2 if f.i in flagged else 1,message='')))
    return dict(resourceSpans=[dict(resource=dict(attributes=[_a('service.name',service)]),
                                    scopeSpans=[dict(scope=dict(name='jg.deferred',version='21'),spans=spans)])])
def check_otlp_traces(body):
    """The stand-in collector's checks of an OTLP/JSON trace export. Returns a list of problems (empty: valid)."""
    errs=[]
    for rs in body.get('resourceSpans',[]):
        if not any(a.get('key')=='service.name' for a in rs.get('resource',{}).get('attributes',[])): errs.append('no service.name')
        for ss in rs.get('scopeSpans',[]):
            ids=set()
            for s in ss.get('spans',[]):
                if not (isinstance(s.get('traceId'),str) and len(s['traceId'])==32 and int(s['traceId'],16)!=0): errs.append('traceId')
                if not (isinstance(s.get('spanId'),str) and len(s['spanId'])==16 and int(s['spanId'],16)!=0): errs.append('spanId')
                for k in ('startTimeUnixNano','endTimeUnixNano'):
                    if not (isinstance(s.get(k),str) and s[k].isdigit()): errs.append(k)
                if int(s['endTimeUnixNano'])<int(s['startTimeUnixNano']): errs.append('end before start')
                if s.get('kind') not in (0,1,2,3,4,5): errs.append('kind')
                if s.get('status',{}).get('code') not in (0,1,2): errs.append('status')
                for e in s.get('events',[]):
                    if not str(e.get('timeUnixNano','')).isdigit(): errs.append('event time')
                ids.add(s['spanId'])
            for s in ss.get('spans',[]):
                if s.get('parentSpanId') and s['parentSpanId'] not in ids: errs.append('dangling parent')
    return errs
# ================================================================ 2. signed SIEM records
def siem_record(ep,out,audit_log):
    """The episode's record with the signer's chain entry for its audit record (None if no signed chain)."""
    ent=None
    if audit_log is not None:
        for e in reversed(audit_log.entries):
            if e['payload'].get('kind')=='episode-audit' and e['payload'].get('episode')==ep.id: ent=e; break
    return dict(time=time.time(),source='jg-deferred',episode=ep.id,principal=ep.principal.get('sub'),k=ep.k,mode=ep.mode,
                outcome=out.get('outcome'),flagged_forks=sorted(int(x) for x in out.get('flagged_forks',[])),canonical=out.get('canonical'),
                signed=ent)
def verify_record(pub,rec):
    """True if rec's signed entry is a valid signature by the signer over an audit record that says what rec says."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    e=rec.get('signed')
    if not e: return False,'unsigned'
    pl=e['payload']
    if pl.get('episode')!=rec['episode'] or sorted(pl.get('flagged',[]))!=rec['flagged_forks']: return False,'record differs from the signed audit'
    body=json.dumps(pl,sort_keys=True).encode(); h=hashlib.sha256(base64.b64decode(e['prev'])+body).digest()
    if base64.b64encode(h).decode()!=e['hash']: return False,'hash'
    try: Ed25519PublicKey.from_public_bytes(pub).verify(base64.b64decode(e['sig']),struct.pack('>I',e['seq'])+h)
    except Exception: return False,'signature'
    return True,'ok'
def verify_run(pub,recs):
    """A run of signed records (in sequence order) with no gap: consecutive audit entries, each linked to the last."""
    ents=sorted([r['signed'] for r in recs if r.get('signed')],key=lambda e: e['seq'])
    for a,b in zip(ents,ents[1:]):
        if b['prev']!=a['hash']: return False,'gap between seq %d and %d (entries not exported, or reordered)'%(a['seq'],b['seq'])
    return all(verify_record(pub,r)[0] for r in recs),'ok'
class EpisodeExporter:
    """Hook for Deferred.end: emits each episode as an OTLP trace and a signed SIEM record (HEC-style event)."""
    def __init__(self,otlp=None,hec=None,hec_token=None,service='deferred-reality-gate'):
        self.otlp=otlp; self.hec=hec; self.hec_token=hec_token; self.service=service; self.sent=0; self.dead=[]; self.records=[]
    def __call__(self,dr,ep,out):
        tr=episode_trace(ep,out,self.service); rec=siem_record(ep,out,getattr(dr,'audit_log',None)); self.records.append(rec)
        for url,body,hdr in ((self.otlp and self.otlp+'/v1/traces',tr,{}),(self.hec and self.hec+'/services/collector/event',
                              dict(time=rec['time'],source='jg',sourcetype='jg:episode',event=rec),{'Authorization':'Splunk %s'%self.hec_token})):
            if not url: continue
            for i in range(4):
                try:
                    r=urllib.request.urlopen(urllib.request.Request(url,data=json.dumps(body).encode(),headers=dict({'Content-Type':'application/json'},**hdr),method='POST'),timeout=3)
                    if r.status in (200,202): self.sent+=1; break
                except Exception as ex: err=ex; time.sleep(0.05*2**i)
            else: self.dead.append((url,rec['episode']))
class TraceCollector:
    def __init__(self,port,hec_token='hec-0001'):
        self.traces=[]; self.hec=[]; self.errors=[]; col=self
        class H(BaseHTTPRequestHandler):
            def do_POST(self):
                raw=self.rfile.read(int(self.headers.get('Content-Length',0)))
                try: body=json.loads(raw)
                except Exception: self.send_response(400); self.end_headers(); return
                if self.path=='/v1/traces':
                    e=check_otlp_traces(body); (col.errors.extend(e) if e else col.traces.append(body))
                    self.send_response(400 if e else 200); self.send_header('Content-Type','application/json'); self.end_headers(); self.wfile.write(b'{}')
                elif self.path=='/services/collector/event':
                    if self.headers.get('Authorization')!='Splunk '+hec_token: self.send_response(401); self.end_headers(); return
                    col.hec.append(body); self.send_response(200); self.end_headers(); self.wfile.write(b'{"text":"Success","code":0}')
                else: self.send_response(404); self.end_headers()
            def log_message(self,*a): pass
        self.srv=HTTPServer(('127.0.0.1',port),H); self.url='http://127.0.0.1:%d'%port
        threading.Thread(target=self.srv.serve_forever,daemon=True).start()
    def stop(self): self.srv.shutdown()
# ================================================================ 3. Vault KV v2
class VaultError(Exception): pass
class VaultKV:
    def __init__(self,addr,token,mount='secret',timeout=3):
        self.addr=addr.rstrip('/'); self.token=token; self.mount=mount; self.timeout=timeout
    @classmethod
    def from_spec(cls,spec):
        tok=spec.get('token') or open(spec['token_file']).read().strip()
        return cls(spec['addr'],tok,spec.get('mount','secret'),float(spec.get('timeout',3)))
    def _req(self,method,path,body=None):
        r=urllib.request.Request('%s/v1/%s/data/%s'%(self.addr,self.mount,path.strip('/')),method=method,
                                 data=json.dumps(body).encode() if body is not None else None,
                                 headers={'X-Vault-Token':self.token,'Content-Type':'application/json'})
        try:
            with urllib.request.urlopen(r,timeout=self.timeout) as x: return json.loads(x.read() or b'{}')
        except urllib.error.HTTPError as e:
            try: why=json.loads(e.read()).get('errors',[])
            except Exception: why=[]
            raise VaultError('%d %s'%(e.code,'; '.join(why) or 'no detail'))
        except Exception as e: raise VaultError('unreachable: %s'%type(e).__name__)
    def read(self,path):
        d=self._req('GET',path); return d['data']['data'],int(d['data']['metadata']['version'])
    def write(self,path,data,cas=None):
        body=dict(data=data);
        if cas is not None: body['options']=dict(cas=int(cas))
        d=self._req('POST',path,body); return int(d['data']['version'])
class VaultStub:
    """Stand-in Vault with KV v2 semantics: versions, check-and-set, token policies (read / write per path prefix)."""
    def __init__(self,port,tokens):
        self.kv={}; self.tokens=tokens; self.log=[]; st=self
        class H(BaseHTTPRequestHandler):
            def _r(self,code,obj):
                b=json.dumps(obj).encode(); self.send_response(code); self.send_header('Content-Type','application/json'); self.send_header('Content-Length',str(len(b))); self.end_headers(); self.wfile.write(b)
            def _auth(self,need,path):
                pol=st.tokens.get(self.headers.get('X-Vault-Token',''))
                return pol is not None and any(path.startswith(p) for p in pol.get(need,[]))
            def _path(self):
                pre='/v1/secret/data/'
                return self.path[len(pre):] if self.path.startswith(pre) else None
            def do_GET(self):
                p=self._path(); st.log.append(('GET',p,self.headers.get('X-Vault-Token','')[:6]))
                if p is None: return self._r(404,dict(errors=[]))
                if not self._auth('read',p): return self._r(403,dict(errors=['permission denied']))
                if p not in st.kv: return self._r(404,dict(errors=[]))
                v=st.kv[p][-1]
                return self._r(200,dict(request_id=secrets.token_hex(8),lease_id='',renewable=False,lease_duration=0,
                    data=dict(data=v['data'],metadata=dict(created_time=v['t'],custom_metadata=None,deletion_time='',destroyed=False,version=len(st.kv[p]))),wrap_info=None,warnings=None,auth=None))
            def do_POST(self):
                p=self._path(); st.log.append(('POST',p,self.headers.get('X-Vault-Token','')[:6]))
                if p is None: return self._r(404,dict(errors=[]))
                if not self._auth('write',p): return self._r(403,dict(errors=['permission denied']))
                body=json.loads(self.rfile.read(int(self.headers.get('Content-Length',0))) or b'{}')
                cas=(body.get('options') or {}).get('cas'); cur=len(st.kv.get(p,[]))
                if cas is not None and int(cas)!=cur: return self._r(400,dict(errors=['check-and-set parameter did not match the current version']))
                st.kv.setdefault(p,[]).append(dict(data=body.get('data',{}),t=time.strftime('%Y-%m-%dT%H:%M:%SZ',time.gmtime())))
                return self._r(200,dict(data=dict(created_time=st.kv[p][-1]['t'],deletion_time='',destroyed=False,version=len(st.kv[p]))))
            def log_message(self,*a): pass
        self.srv=HTTPServer(('127.0.0.1',port),H); self.addr='http://127.0.0.1:%d'%port
        threading.Thread(target=self.srv.serve_forever,daemon=True).start()
    def stop(self): self.srv.shutdown()
# ================================================================ 4. policy as code
HARD_KEYS={  # name: JSON Schema of its value (every hardening switch the gate reads)
 'broker':{'type':'object'},'uniform_views':{'type':'boolean'},'require_episode':{'type':'array','items':{'enum':['write','sql_write','message']},'uniqueItems':True},
 'telemetry':{'enum':['off','silent']},'get_idempotent':{'type':'array','items':{'type':'string'}},'commit_check':{'type':'string'},
 'witnesses':{'enum':['local','vss','net','tls','cloud']},'witness_port':{'type':'integer','minimum':1024,'maximum':65000},'signer_port':{'type':'integer','minimum':1024,'maximum':65000},
 'target_rho':{'type':'number','exclusiveMinimum':0,'exclusiveMaximum':1},'min_canaries':{'type':'integer','minimum':1},'escalate':{'type':'boolean'},
 'confirm_rate':{'type':'number','minimum':0,'maximum':1},'pg_episodes':{'type':'boolean'},'isolation':{'enum':['attested','shared']},
 'isolation_budget':{'enum':['partitioned','shared']},'isolation_cache':{'enum':['per_fork','shared']},'shadow_rebase':{'type':'boolean'},'trap_index':{'type':'boolean'},
 'view_slots':{'type':'boolean'},'fork_db_private':{'type':'boolean'},'sql_meta_hidden':{'type':'boolean'},'error_parity':{'type':'boolean'},'sql_strict':{'type':'boolean'},
 'get_uniform':{'type':'boolean'},'view_quantum_ms':{'anyOf':[{'type':'null'},{'type':'number','minimum':1,'maximum':5000},{'const':'auto'}]},
 'quantum_tail':{'type':'number','exclusiveMinimum':0,'maximum':0.05},'quantum_window':{'type':'integer','minimum':100},'quantum_min_samples':{'type':'integer','minimum':50},
 'quantum_static_ms':{'type':'number','minimum':1},'quantum_floor_ms':{'type':'number','minimum':0.1},'quantum_cap_ms':{'type':'number','minimum':1},
 'pad_from_entry':{'type':'boolean'},'trip_uses':{'type':'boolean'},'read_meta':{'type':'boolean'},'shadow_abort_parity':{'type':'boolean'},'shadow_db':{'type':'string'},
 'shadow_pg_reserve':{'type':'boolean'},'shadow_conflict':{'enum':['hunk','auto','union','theirs']},'shadow_refresh':{'enum':['lazy','eager']},'controller':{'enum':['hysteresis','m19']},
 'ctl_window':{'type':['integer','null'],'minimum':30},'ctl_window_fast':{'type':['integer','null'],'minimum':10},'ctl_margin':{'type':'number','minimum':0,'maximum':0.9},
 'ctl_dwell':{'type':'integer','minimum':0},'ctl_band':{'type':'number','minimum':0},'playout_skip_empty':{'type':'boolean'},'reply_order':{'type':'boolean'},
 'commit_mirror':{'type':'boolean'},'commit_times':{'type':'boolean'},'shadow_rebase_at':{'enum':['commit','begin']},'shadow_batch':{'type':'boolean'},
 'commit_onecall':{'type':'boolean'},'shadow_deletes':{'type':'boolean'},'commit_links':{'type':'boolean'},'principal_skeletons':{'type':'boolean'},
 'shadow_follow_deletes':{'type':'boolean'},'root_allowlist':{'type':'boolean'},'shadow_lean':{'type':'boolean'},'dir_modes':{'type':'boolean'},'shadow_link_writes':{'type':'boolean'},'late_fork':{'type':'boolean'},
 'k_late':{'type':'integer','minimum':1,'maximum':64},'k_min':{'type':'integer','minimum':1,'maximum':64},'view_depth':{'type':'integer','minimum':1,'maximum':8},
 'begin_quantum_ms':{'type':'number','minimum':1},'end_quantum_ms':{'type':'number','minimum':1},'snap_every':{'type':'integer','minimum':1},
 'shadow_db_cache':{'type':'boolean'},'isolation_budget_bits':{'type':'integer'},
 'devpad':{'type':'integer','minimum':0,'maximum':4096},
 # Manuscript 25 (found while wiring the anchor: the schema refused every switch this manuscript added, so a packaged
 # policy could not turn them on or off; t25_schema.py now checks that every switch the gate reads is listed here)
 'listing_order':{'type':'boolean'},'commit_settle_dir':{'type':'boolean'},'sqlite_explicit_ids':{'type':'boolean'},'shadow_blind_writes':{'type':'boolean'},'shadow_others_abort':{'type':'boolean'},'shadow_rebase_async':{'type':'boolean'},'rootless_reflex':{'type':'boolean'},
 'anchor':{'enum':['off','cwlogs']},'anchor_mode':{'enum':['sync','async']},'anchor_fail':{'enum':['closed','open']},'anchor_conf':{'type':'string'},
 'anchor_heartbeat_s':{'type':'number','minimum':5,'maximum':3600}}
SCHEMA={'$schema':'https://json-schema.org/draft/2020-12/schema','$id':'https://deferred-reality.example/schema/policy-21.json','title':'Deferred-reality gate policy (Manuscript 21)',
 'type':'object','required':['deferred'],
 'properties':{'deferred':{'type':'object','required':['hardening'],
   'properties':{'hardening':{'type':'object','properties':HARD_KEYS,'additionalProperties':False},
                 'review':{'type':'object','properties':{'dest':{'type':'string'},'p':{'type':'number','exclusiveMinimum':0,'maximum':1}}},
                 'decoys':{'type':'object','properties':{'j':{'type':'integer','minimum':0,'maximum':64}}},'max_forks':{'type':'integer','minimum':1,'maximum':64},
                 'compile_rules':{'type':'boolean'},'revoke_on_flag':{'type':'boolean'},'playout':{'type':'array'},'protect':{'type':'array'},'inspect_tags':{'type':'array'},
                 'profile':{'enum':['strict','balanced','throughput']}}}}}
PROFILES={
 'strict':dict(switches=dict(view_quantum_ms=50,late_fork=False,witnesses='tls',uniform_views=True,telemetry='silent'),
               gives_up='nothing measured here; every agent-visible call pays a 50 ms grid and every turn of an episode runs k times'),
 'balanced':dict(switches=dict(view_quantum_ms='auto',quantum_tail=0.001,late_fork=True,k_late=2,witnesses='tls',uniform_views=True,telemetry='silent'),
               gives_up='a call slower than the tool\'s 99.9th percentile lands one grid step later (about 1 call in 1,000 per path); the '
                        'grid itself is shared and rises when any slow path is busy (it says that, never whose); turns before the first '
                        'consequential call run once, so an agent knows when its episode began (it never learns which fork is real)')}
# More profiles come with the Pro add-on, which drgate installs next to this file (pro_profiles.json).
try:
    with open(os.path.join(os.path.dirname(os.path.abspath(__file__)),'pro_profiles.json')) as _f: PROFILES.update(json.load(_f))
except (OSError,ValueError): pass
def expand(profile,base=None):
    if profile not in PROFILES:
        raise ValueError('unknown profile %r%s'%(profile,'; it comes with the Pro add-on (drgate license activate)' if profile=='throughput' else ''))
    p=copy.deepcopy(base) if base else dict(deferred=dict(hardening={}))
    h=p.setdefault('deferred',{}).setdefault('hardening',{}); h.update(PROFILES[profile]['switches']); p['deferred']['profile']=profile
    # Manuscript 25 (found by the package's tests): a profile that forks late, expanded without a base policy, named no
    # class of call that must run in an episode, so `expand balanced` gave a policy `validate` refused. The default is
    # every consequential class.
    if h.get('late_fork') and not h.get('require_episode'): h['require_episode']=['write','sql_write','message']
    return p
def validate(pol):
    """Returns (errors, warnings). Schema errors first (with a suggestion for misspelt switches), then cross-field rules."""
    import jsonschema
    errs=[]; warns=[]
    v=jsonschema.Draft202012Validator(SCHEMA)
    for e in sorted(v.iter_errors(pol),key=lambda e: list(e.path)):
        msg='/'.join(str(x) for x in e.path)+': '+e.message
        if e.validator=='additionalProperties':
            for bad in [k for k in (e.instance or {}) if k not in HARD_KEYS]:
                sug=difflib.get_close_matches(bad,list(HARD_KEYS),n=1); msg='deferred/hardening: unknown switch %r%s'%(bad,' (did you mean %r?)'%sug[0] if sug else '')
                errs.append(msg)
            continue
        errs.append(msg)
    h=(pol.get('deferred') or {}).get('hardening') or {}
    if h.get('late_fork') and not h.get('require_episode'): errs.append('late_fork needs require_episode: with no class of call that must run in an episode there is no fork point')
    if h.get('k_late') and h.get('k_min') and int(h['k_late'])<int(h['k_min']): errs.append('k_late below k_min')
    if h.get('view_quantum_ms') is not None and not h.get('uniform_views'): warns.append('view_quantum_ms is set but uniform_views is off: the grid is not applied')
    if h.get('uniform_views') is False and h.get('shadow_rebase'): warns.append('shadows without uniform views: a shadowed principal can tell its world by timing')
    if h.get('witnesses') in ('local','vss'): warns.append('witnesses=%s: the canonical index is protected by processes on the gate\'s host only'%h.get('witnesses'))
    if h.get('witnesses')=='net': warns.append('witnesses=net: the audit key is on the gate (Manuscript 21, signer); use tls')
    if h.get('view_quantum_ms')=='auto' and float(h.get('quantum_tail',0.001))>0.005: warns.append('quantum_tail above 0.005: about %d calls in 1,000 per path land past the grid'%round(1000*float(h.get('quantum_tail'))))
    r=(pol.get('deferred') or {}).get('review') or {}
    if h.get('target_rho') and not r: errs.append('target_rho set but no review destination: the controller has nothing to sample')
    if not h.get('root_allowlist',True): warns.append('root_allowlist off: host files outside the allowlist are visible in every view')
    if h.get('anchor','off')!='off' and h.get('witnesses')!='tls': errs.append('anchor=%s needs witnesses=tls: the anchor records the separate signer\'s chain heads'%h.get('anchor'))
    if h.get('anchor')=='cwlogs' and h.get('anchor_mode')=='async': warns.append('anchor_mode=async: an episode opens before its head is off the host; a host taken in that window can drop it')
    if h.get('anchor')=='cwlogs' and h.get('anchor_fail')=='open': warns.append('anchor_fail=open: episodes open when the anchor is unreachable, with no off-host record')
    for k_ in ('listing_order','shadow_others_abort'):
        if h.get(k_) is False and h.get('telemetry')=='silent': warns.append('%s off with silent telemetry: a known shadow tell (Manuscript 21, %s) is open'%(k_,'S16' if k_=='listing_order' else 'S18'))
    return errs,warns
if __name__=='__main__':
    cmd=sys.argv[1] if len(sys.argv)>1 else 'schema'
    if cmd=='schema': print(json.dumps(SCHEMA,indent=1))
    elif cmd=='validate':
        e,w=validate(json.load(open(sys.argv[2])))
        for x in e: print('ERROR',x)
        for x in w: print('WARN ',x)
        print('valid' if not e else 'invalid'); sys.exit(1 if e else 0)
    elif cmd=='expand':
        try: print(json.dumps(expand(sys.argv[2],json.load(open(sys.argv[3])) if len(sys.argv)>3 else None),indent=1))
        except ValueError as e: print(e,file=sys.stderr); sys.exit(2)
