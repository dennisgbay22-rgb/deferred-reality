"""Manuscript 25: the gate's audit anchor, outside its host, in Amazon CloudWatch Logs.

The append-only signer (hardening21) keeps the episode audit chain on the gate's host. Whoever owns that host can
replace the signer, its log and the witnesses' copies together. The anchor puts each new head of the chain where the
host cannot reach it afterwards: a log group in the operator's AWS account, appended to under role jg25-gate, which may
create streams and append, and nothing else. The gate holds no AWS secret: it signs a five-minute OpenID Connect token
with its own key (oidc.py) and exchanges it for one-hour credentials of that role.

  Anchor(conf)          genesis(pub) once per signer key; head(entry, episode) for every audit before its opening;
                        a heartbeat every `heartbeat` seconds (the CloudWatch alarm watches for its silence)
  Reader(conf)          every anchored event, with the ingestion time AWS assigned (role jg25-reader)
  verify(...)           the anchored record against a signer chain: signatures, coverage, equivocation, rewritten
                        history, backdated events, silences

What the anchor does not do: stop an owner of the host from appending a false head from now on (it can sign nothing
the signer would not, but it can replace the signer); stop the account's administrator from deleting the log group.
What it does: nothing anchored can be changed or removed by the gate's host, AWS stamps when each head arrived, and a
host that goes quiet raises the alarm with no machine of the operator's watching."""
import os, sys, json, time, socket, struct, hashlib, base64, threading, collections
HERE=os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0,HERE)
import cloud as CL, oidc
CONF=os.environ.get('JG_ANCHOR_CONF',os.path.join(os.environ.get('JG_STATE','/var/lib/jg25'),'anchor.json'))
def load_conf(path=None): return json.load(open(path or CONF))
class AnchorError(RuntimeError):
    def __init__(self,op,status,body):
        self.op=op; self.status=status; self.body=body[:400] if isinstance(body,(bytes,str)) else body
        try: self.code=json.loads(body).get('__type','').split('#')[-1]
        except Exception: self.code=''
        super().__init__('%s: HTTP %s %s'%(op,status,self.code or (self.body[:160] if self.body else '')))
class Logs:
    """CloudWatch Logs' JSON API, signed (SigV4) with credentials the role's OIDC session buys."""
    def __init__(self,conf,sub='jg25-gate',role_key='role_arn',timeout=10):
        self.region=conf['region']; self.url='https://logs.%s.amazonaws.com/'%self.region; self.timeout=timeout
        self.sess=oidc.Session(dict(oidc_dir=conf['oidc_dir'],issuer=conf['issuer'],role_arn=conf[role_key],sub=sub,duration=3600))
    def call(self,op,body):
        creds=self.sess.get(); data=json.dumps(body).encode()
        h=CL.sigv4('POST',self.url,self.region,'logs',creds,data,{'Content-Type':'application/x-amz-json-1.1','X-Amz-Target':'Logs_20140328.'+op})
        st,_,out=CL.http('POST',self.url,h,data,timeout=self.timeout)
        if st!=200: raise AnchorError(op,st,out)
        return json.loads(out) if out else {}
def _msg(d): return json.dumps(d,sort_keys=True,separators=(',',':'))
class Anchor:
    """The gate's side. head() is synchronous: it returns only once AWS has accepted the event (the episode's opening
    waits for it). Thread-safe; one stream per gate process."""
    def __init__(self,conf=None,stream=None,heartbeat=60.0):
        self.conf=conf or load_conf(); self.logs=Logs(self.conf); self.group=self.conf['group']
        self.stream=stream or 'gate-%s-%d-%d'%(socket.gethostname(),os.getpid(),int(time.time()))
        try: self.logs.call('CreateLogStream',dict(logGroupName=self.group,logStreamName=self.stream))
        except AnchorError as e:
            if e.code!='ResourceAlreadyExistsException': raise
        self.lock=threading.Lock(); self.lat_ms=[]; self.sent=0; self.last=None; self.stop_ev=threading.Event(); self.hb_thread=None
        if heartbeat: self.start_heartbeat(heartbeat)
    def put(self,events):
        now=int(time.time()*1000); evs=[dict(timestamp=now,message=_msg(e)) for e in events]
        with self.lock:
            t0=time.perf_counter(); r=self.logs.call('PutLogEvents',dict(logGroupName=self.group,logStreamName=self.stream,logEvents=evs))
            dt=(time.perf_counter()-t0)*1000; self.lat_ms.append(dt); self.sent+=len(evs)
        rej=r.get('rejectedLogEventsInfo')
        if rej: raise AnchorError('PutLogEvents',200,json.dumps(rej))
        return dt
    def genesis(self,pub_hex,signer='hardening21'):
        return self.put([dict(kind='genesis',pub=pub_hex,signer=signer,host=socket.gethostname(),t=round(time.time(),3))])
    def head(self,entry,episode=None,pub_hex=None):
        e=dict(kind='head',seq=entry['seq'],hash=entry['hash'],prev=entry['prev'],sig=entry['sig'],episode=episode,t=round(time.time(),3))
        if pub_hex: e['pub']=pub_hex
        dt=self.put([e]); self.last=(entry['seq'],entry['hash'],pub_hex); return dt
    def beat(self):
        s,h,p=self.last if self.last else (None,None,None)
        return self.put([dict(kind='heartbeat',seq=s,hash=h,pub=p,t=round(time.time(),3))])
    def start_heartbeat(self,every):
        def loop():
            while not self.stop_ev.wait(every):
                try: self.beat()
                except Exception: pass                          # a missed beat is what the alarm is for
        self.hb_thread=threading.Thread(target=loop,daemon=True,name='jg-anchor-heartbeat'); self.hb_thread.start()
    def close(self): self.stop_ev.set()
class Reader:
    """The auditor's side (role jg25-reader): every event of the group, with AWS's ingestion time."""
    def __init__(self,conf=None): self.conf=conf or load_conf(); self.logs=Logs(self.conf,sub='jg25-reader',role_key='reader_role_arn')
    def events(self,stream=None,start_ms=None):
        out=[]; tok=None
        while True:
            b=dict(logGroupName=self.conf['group'],limit=10000)
            if stream: b['logStreamNames']=[stream]
            if start_ms: b['startTime']=int(start_ms)
            if tok: b['nextToken']=tok
            r=self.logs.call('FilterLogEvents',b)
            for e in r.get('events',[]):
                try: m=json.loads(e['message'])
                except ValueError: m=dict(kind='unparsable',raw=e['message'][:200])
                out.append(dict(stream=e['logStreamName'],timestamp=e['timestamp'],ingestion=e['ingestionTime'],id=e.get('eventId'),**{'m':m}))
            tok=r.get('nextToken')
            if not tok: break
        out.sort(key=lambda x:(x['ingestion'],x['id'] or ''))
        return out
_ub=lambda s: base64.b64decode(s)
def head_signature_ok(pub_hex,ev):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(pub_hex)).verify(_ub(ev['sig']),struct.pack('>I',int(ev['seq']))+_ub(ev['hash'])); return True
    except Exception: return False
def verify(pub_hex,entries,events,stream=None,max_skew_ms=120000,heartbeat_s=None,until_ms=None):
    """The anchored record (events, from Reader) against a signer's chain (entries, as the gate or the signer holds it).
    Returns a report; report['ok'] is True only if every check passed.
      signatures   every anchored head verifies under the signer's key (an anchor cannot carry a head the signer never made)
      equivocation two anchored heads with one sequence number and different hashes
      rewritten    an anchored head that the chain no longer holds at its sequence number (history changed after anchoring)
      unanchored   an episode audit in the chain with no anchored head (it was opened without the off-host record)
      backdated    an event whose own timestamp is far from when AWS received it (the order checks use AWS's time)
      silences     gaps between successive events longer than three heartbeats"""
    import hardening20 as H20
    ev=[e for e in events if (stream is None or e['stream']==stream)]
    rep=dict(events=len(ev),heads=0,signatures_bad=[],equivocation=[],rewritten=[],unanchored=[],backdated=[],silences=[],chain_ok=None,ok=False)
    try: H20.verify_chain(bytes.fromhex(pub_hex),entries); rep['chain_ok']=True
    except Exception as x: rep['chain_ok']=False; rep['chain_error']=str(x)[:120]
    by_seq={}
    for e in ev:
        m=e['m']
        if abs(e['timestamp']-e['ingestion'])>max_skew_ms: rep['backdated'].append(dict(seq=m.get('seq'),kind=m.get('kind'),skew_ms=e['ingestion']-e['timestamp']))
        if m.get('kind')!='head' or (m.get('pub') and m['pub']!=pub_hex): continue
        rep['heads']+=1
        if not head_signature_ok(pub_hex,m): rep['signatures_bad'].append(m.get('seq')); continue
        by_seq.setdefault(int(m['seq']),set()).add(m['hash'])
    for s,hs in sorted(by_seq.items()):
        if len(hs)>1: rep['equivocation'].append(dict(seq=s,hashes=sorted(hs)))
        if s>=len(entries) or entries[s]['hash'] not in hs: rep['rewritten'].append(s)
    for x in entries:
        if x['payload'].get('kind')=='episode-audit' and x['seq'] not in by_seq: rep['unanchored'].append(dict(seq=x['seq'],episode=x['payload'].get('episode')))
    if heartbeat_s and ev:
        t=[e['ingestion'] for e in ev]+([until_ms] if until_ms else [])
        for a,b in zip(t,t[1:]):
            if b-a>3*heartbeat_s*1000: rep['silences'].append(dict(from_ms=a,to_ms=b,s=round((b-a)/1000,1)))
    rep['ok']=bool(rep['chain_ok']) and not (rep['signatures_bad'] or rep['equivocation'] or rep['rewritten'] or rep['unanchored'] or rep['backdated'] or rep['silences'])
    return rep

def verify_record(events):
    """The anchored record alone, with no chain from the host (the host lost it, or is not trusted): per stream, every
    head verifies under the key its stream's genesis named, sequence numbers have no gaps or repeats, and each head's prev
    is the hash of the head before it. Returns {stream: report}; report['ok'] when all hold."""
    by=collections.OrderedDict()
    for e in sorted(events,key=lambda x:(x['ingestion'],x['id'] or '')): by.setdefault(e['stream'],[]).append(e)
    out={}
    for st,evs in by.items():
        g=[e['m'] for e in evs if e['m'].get('kind')=='genesis']; pub=g[0]['pub'] if g else None
        heads=[e['m'] for e in evs if e['m'].get('kind')=='head']
        rep=dict(genesis=bool(g),heads=len(heads),bad_signature=[],gaps=[],repeats=[],broken_links=[],first_ms=evs[0]['ingestion'],last_ms=evs[-1]['ingestion'])
        seen={}
        for h in heads:
            if not pub or not head_signature_ok(h.get('pub') or pub,h): rep['bad_signature'].append(h.get('seq'))
            s=int(h['seq'])
            if s in seen and seen[s]!=h['hash']: rep['repeats'].append(s)
            seen[s]=h['hash']
        seqs=sorted(seen)
        if seqs: rep['gaps']=[x for x in range(seqs[0],seqs[-1]+1) if x not in seen]; rep['first_seq']=seqs[0]; rep['last_seq']=seqs[-1]
        for h in heads:
            s=int(h['seq'])
            if s-1 in seen and h.get('prev')!=seen[s-1]: rep['broken_links'].append(s)
            if s==0 and h.get('prev')!=base64.b64encode(bytes(32)).decode(): rep['broken_links'].append(0)
        rep['ok']=rep['genesis'] and not (rep['bad_signature'] or rep['gaps'] or rep['repeats'] or rep['broken_links'])
        out[st]=rep
    return out
