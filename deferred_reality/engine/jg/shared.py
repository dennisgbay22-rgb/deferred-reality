"""Shared session state for a fleet of gateways (Manuscript 15, hardened edition, Section on scale).
A data-flow session may send one call to gateway A and the next to gateway B. If each gateway kept its own session
labels, an agent could read a secret through A and send it through B. Session labels, sent-history, data references,
declassifications and derived file labels therefore live in Redis (a real redis-server here), behind a minimal RESP
client written for this module. Labels are grow-only sets (a CRDT); the guarantee needs more than eventual consistency:
a gateway adds the label (SADD) before it returns the result to the agent, and every egress check reads the label from
the store (SMEMBERS) - Theorem S1 shows that this makes noninterference hold across gateways."""
import socket, threading, json
class Redis:
    def __init__(self,host='127.0.0.1',port=6379):
        self.addr=(host,port); self.local=threading.local()
    def _conn(self):
        c=getattr(self.local,'c',None)
        if c is None:
            s=socket.create_connection(self.addr,timeout=5); s.setsockopt(socket.IPPROTO_TCP,socket.TCP_NODELAY,1)
            c=self.local.c=(s,s.makefile('rb'))
        return c
    def cmd(self,*args):
        s,f=self._conn()
        out=b'*%d\r\n'%len(args)+b''.join(b'$%d\r\n%s\r\n'%(len(a),a) for a in (x if isinstance(x,bytes) else str(x).encode() for x in args))
        s.sendall(out); return self._read(f)
    def _read(self,f):
        line=f.readline()
        if not line: raise ConnectionError('redis closed')
        t,rest=line[:1],line[1:-2]
        if t==b'+': return rest.decode()
        if t==b'-': raise RuntimeError(rest.decode())
        if t==b':': return int(rest)
        if t==b'$':
            n=int(rest)
            if n<0: return None
            d=f.read(n+2)[:-2]; return d.decode()
        if t==b'*':
            n=int(rest); return None if n<0 else [self._read(f) for _ in range(n)]
        raise RuntimeError('bad reply %r'%line)
class SentMap:
    def __init__(self,r,k): self.r=r; self.k=k
    def get(self,dest,default=''): v=self.r.cmd('GET',self.k+dest); return v if v is not None else default
    def append(self,dest,text): self.r.cmd('APPEND',self.k+dest,text)
class RefMap:
    def __init__(self,r,k): self.r=r; self.k=k
    def get(self,ref):
        v=self.r.cmd('HGET',self.k,ref)
        if v is None: return None
        t,l=json.loads(v); return t,frozenset(l)
    def __setitem__(self,ref,val): self.r.cmd('HSET',self.k,ref,json.dumps([val[0],sorted(val[1])]))
    def __len__(self): return int(self.r.cmd('HLEN',self.k))
class DeclassSet:
    def __init__(self,r,k): self.r=r; self.k=k
    @staticmethod
    def enc(x): return json.dumps([x[0],x[1],sorted(x[2])])
    def __contains__(self,x): return bool(self.r.cmd('SISMEMBER',self.k,self.enc(x)))
    def add(self,x): self.r.cmd('SADD',self.k,self.enc(x))
class SharedSession:
    """Same interface as taint.Session; every read goes to the store."""
    def __init__(self,r,sid,principal=None,ceiling=None):
        self.r=r; self.sid=sid; self.principal=principal; k='jg:s:%s:'%sid; self.k=k
        self.ceiling=frozenset(ceiling) if ceiling is not None else None
        self.sent=SentMap(r,k+'sent:'); self.refs=RefMap(r,k+'refs'); self.declass=DeclassSet(r,k+'declass')
    _cache=None
    def begin_call(self): self._cache=None
    @property
    def label(self):
        # Manuscript 16 (second pass): read once per call. A call's payload can only depend on values returned before
        # the call began, and their labels were in the store before they were returned (label first), so one read at
        # the first use is as good as a read at every use; labels this call adds update the copy.
        if self._cache is None: self._cache=frozenset(self.r.cmd('SMEMBERS',self.k+'label') or [])
        return self._cache
    @label.setter
    def label(self,value):
        new=frozenset(value)-(self._cache or frozenset())
        if new or self._cache is None:
            if value: self.r.cmd('SADD',self.k+'label',*sorted(value))
        self._cache=(self._cache or frozenset())|frozenset(value)
class SharedDerived:
    """Derived file labels (propagation) shared by the fleet: path -> tags."""
    def __init__(self,r): self.r=r
    def get(self,p,default=frozenset()):
        v=self.r.cmd('HGET','jg:derived',p); return frozenset(json.loads(v)) if v else default
    def __setitem__(self,p,tags): self.r.cmd('HSET','jg:derived',p,json.dumps(sorted(tags)))
    def items(self): return []

class ShardedRedis:
    """Manuscript 16: label state spread over several Redis primaries by key (each scope's labels live on one shard, so
    per-key linearizability, all Theorem S1 needs, is kept). Each shard is 'host:port' or 'host:port|host:port' (primary
    and a replica that may be promoted). With wait_replicas=n, every write waits until n replicas acknowledge it (WAIT);
    if they do not, the write raises and the call fails closed, so a failover cannot lose a label the agent was shown."""
    WRITES={'SADD','HSET','APPEND','SET','DEL'}
    def __init__(self,shards,wait_replicas=0,wait_ms=200):
        self.shards=[[Redis(h,int(p)) for h,p in (x.split(':') for x in spec.split('|'))] for spec in shards]
        self.cur=[0]*len(self.shards); self.wait=wait_replicas; self.wait_ms=wait_ms
    def _shard(self,key):
        import zlib; return zlib.crc32(str(key).encode())%len(self.shards)
    def _call(self,i,*args):
        last=None
        for k in range(len(self.shards[i])):
            j=(self.cur[i]+k)%len(self.shards[i]); r=self.shards[i][j]
            try:
                if k:                                    # a candidate after a failure must be a primary now
                    role=r.cmd('ROLE')
                    if not role or role[0]!='master': continue
                out=r.cmd(*args); self.cur[i]=j
                if self.wait and args[0].upper() in self.WRITES:
                    acked=r.cmd('WAIT',self.wait,self.wait_ms)
                    if int(acked)<self.wait: raise ConnectionError('label write not replicated (%s of %d): failing closed'%(acked,self.wait))
                return out
            except (OSError,ConnectionError,RuntimeError) as e:
                if isinstance(e,RuntimeError) and 'READONLY' not in str(e): raise
                last=e; r.local.c=None
                if 'not replicated' in str(e): raise
        raise ConnectionError('label store shard %d unavailable: failing closed (%s)'%(i,last))
    def cmd(self,*args):
        if args[0].upper() in ('FLUSHALL','PING'):
            return [self._call(i,*args) for i in range(len(self.shards))][0]
        return self._call(self._shard(args[1]),*args)
