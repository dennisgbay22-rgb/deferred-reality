"""A PostgreSQL frontend (client) for the mediator's back end, and the transactional effect audit on a real server.
Protocol 3.0 with SCRAM-SHA-256 authentication, the extended query protocol for every statement (one statement per
Parse, so a statement cannot smuggle a second one), and text-format results.
The audit (commit what you audited, Manuscript 15's Theorem Q1, on PostgreSQL): BEGIN; snapshot the schema and the
storage identity of every table (pg_class.relfilenode, which TRUNCATE and table rewrites change); run the statements;
read pg_stat_xact_user_tables, which counts the rows this transaction inserted, updated and deleted per table; compare
the schema snapshot; then COMMIT exactly this transaction or ROLL BACK. Transaction-control statements (BEGIN, COMMIT,
ROLLBACK, SAVEPOINT, PREPARE TRANSACTION, ...) are refused before execution, because they would end the audited
transaction early; procedures that try to commit inside it fail in the server ('invalid transaction termination')."""
import os, socket, struct, hashlib, hmac, base64, os, re
class PGError(Exception):
    def __init__(self,fields): self.fields=fields; super().__init__('%s %s'%(fields.get('C'),fields.get('M')))
def _fields(b):
    out={}; i=0
    while i<len(b) and b[i]!=0:
        t=chr(b[i]); j=b.index(0,i+1); out[t]=b[i+1:j].decode(errors='replace'); i=j+1
    return out
class PG:
    def __init__(self,host,port,user,password,database):
        self.s=socket.create_connection((host,port),timeout=30); self.buf=b''
        self.s.setsockopt(socket.IPPROTO_TCP,socket.TCP_NODELAY,1)
        params=b'user\0'+user.encode()+b'\0database\0'+database.encode()+b'\0application_name\0judgment-mediator\0\0'
        self.s.sendall(struct.pack('!II',len(params)+8,196608)+params); self._auth(user,password)
        while True:
            t,b=self.recv()
            if t==b'Z': break
            if t==b'E': raise PGError(_fields(b))
    def send(self,t,b=b''): self.s.sendall(self.m(t,b))
    @staticmethod
    def m(t,b=b''): return t+struct.pack('!I',len(b)+4)+b
    def _n(self,n):
        while len(self.buf)<n:
            d=self.s.recv(65536)
            if not d: raise ConnectionError('server closed')
            self.buf+=d
        r,self.buf=self.buf[:n],self.buf[n:]; return r
    def recv(self):
        t=self._n(1); n=struct.unpack('!I',self._n(4))[0]; return t,self._n(n-4)
    def _auth(self,user,password):
        while True:
            t,b=self.recv()
            if t==b'E': raise PGError(_fields(b))
            code=struct.unpack('!I',b[:4])[0]
            if code==0: return
            if code==3: self.send(b'p',password.encode()+b'\0'); continue
            if code==10:
                cn=base64.b64encode(os.urandom(18)).decode(); first='n=,r='+cn
                msg=b'SCRAM-SHA-256\0'+struct.pack('!i',len('n,,'+first))+('n,,'+first).encode(); self.send(b'p',msg)
                t,b=self.recv()
                if t==b'E': raise PGError(_fields(b))
                sf=b[4:].decode(); a=dict(x.split('=',1) for x in sf.split(','))
                if not a['r'].startswith(cn): raise ConnectionError('bad server nonce')
                sp=hashlib.pbkdf2_hmac('sha256',password.encode(),base64.b64decode(a['s']),int(a['i']))
                ck=hmac.new(sp,b'Client Key',hashlib.sha256).digest(); sk=hashlib.sha256(ck).digest()
                wo='c=biws,r='+a['r']; am=(first+','+sf+','+wo).encode()
                proof=bytes(x^y for x,y in zip(ck,hmac.new(sk,am,hashlib.sha256).digest()))
                self.send(b'p',(wo+',p='+base64.b64encode(proof).decode()).encode())
                t,b=self.recv()
                if t==b'E': raise PGError(_fields(b))
                server_sig=hmac.new(hmac.new(sp,b'Server Key',hashlib.sha256).digest(),am,hashlib.sha256).digest()
                if dict(x.split('=',1) for x in b[4:].decode().split(','))['v']!=base64.b64encode(server_sig).decode():
                    raise ConnectionError('server signature mismatch')
                continue
            raise ConnectionError('unsupported auth %d'%code)
    def execute(self,sql,params=()):
        """One statement through the extended protocol. Returns (columns, rows, command tag)."""
        ps=b''.join(struct.pack('!i',-1) if p is None else struct.pack('!i',len(str(p).encode()))+str(p).encode() for p in params)
        self.s.sendall(self.m(b'P',b'\0'+sql.encode()+b'\0'+struct.pack('!H',0))+
                       self.m(b'B',b'\0\0'+struct.pack('!H',0)+struct.pack('!H',len(params))+ps+struct.pack('!H',0))+
                       self.m(b'D',b'P\0')+self.m(b'E',b'\0'+struct.pack('!I',0))+self.m(b'S'))      # one write: no Nagle stall
        cols=[]; rows=[]; tag=None; err=None
        while True:
            t,b=self.recv()
            if t==b'T':
                n=struct.unpack('!H',b[:2])[0]; i=2
                for _ in range(n): j=b.index(0,i); cols.append(b[i:j].decode()); i=j+1+18
            elif t==b'D':
                n=struct.unpack('!H',b[:2])[0]; i=2; row=[]
                for _ in range(n):
                    l=struct.unpack('!i',b[i:i+4])[0]; i+=4
                    if l<0: row.append(None)
                    else: row.append(b[i:i+l].decode(errors='replace')); i+=l
                rows.append(row)
            elif t==b'C': tag=b.rstrip(b'\0').decode()
            elif t==b'E': err=_fields(b)
            elif t==b'Z': break
        if err: raise PGError(err)
        return cols,rows,tag
    def pipeline(self,stmts):
        """Several statements in one round trip (extended protocol, one Sync). Returns a list of (columns, rows, tag)
        per statement; after an error the server skips the rest, and PGError is raised."""
        out=b''
        for sql,params in stmts:
            ps=b''.join(struct.pack('!i',-1) if p is None else struct.pack('!i',len(str(p).encode()))+str(p).encode() for p in params)
            out+=(self.m(b'P',b'\0'+sql.encode()+b'\0'+struct.pack('!H',0))+self.m(b'B',b'\0\0'+struct.pack('!H',0)+struct.pack('!H',len(params))+ps+struct.pack('!H',0))+
                  self.m(b'D',b'P\0')+self.m(b'E',b'\0'+struct.pack('!I',0)))
        self.s.sendall(out+self.m(b'S'))
        res=[]; cols=[]; rows=[]; err=None
        while True:
            t,b=self.recv()
            if t==b'T':
                n=struct.unpack('!H',b[:2])[0]; i=2
                for _ in range(n): j=b.index(0,i); cols.append(b[i:j].decode()); i=j+1+18
            elif t==b'D':
                n=struct.unpack('!H',b[:2])[0]; i=2; row=[]
                for _ in range(n):
                    l=struct.unpack('!i',b[i:i+4])[0]; i+=4
                    if l<0: row.append(None)
                    else: row.append(b[i:i+l].decode(errors='replace')); i+=l
                rows.append(row)
            elif t in (b'C',b'I'): res.append((cols,rows,b.rstrip(b'\0').decode() if t==b'C' else '')); cols=[]; rows=[]
            elif t==b'E': err=_fields(b)
            elif t==b'Z': break
        if err: raise PGError(err)
        return res
    def param_types(self,sql):
        """The server's parameter types for a statement (Parse + Describe), without executing it."""
        self.s.sendall(self.m(b'P',b'\0'+sql.encode()+b'\0'+struct.pack('!H',0))+self.m(b'D',b'S\0')+self.m(b'S'))
        oids=None; err=None
        while True:
            t,b=self.recv()
            if t==b't': n=struct.unpack('!H',b[:2])[0]; oids=list(struct.unpack('!%dI'%n,b[2:2+4*n]))
            elif t==b'E': err=_fields(b)
            elif t==b'Z': break
        if err: raise PGError(err)
        return oids
    def close(self):
        try: self.send(b'X'); self.s.close()
        except OSError: pass
# ------------------------------------------------------------------ splitting and the audit
TXCTL=re.compile(r'^\s*(begin|commit|rollback|abort|end|start\s+transaction|savepoint|release|prepare\s+transaction|commit\s+prepared|rollback\s+prepared|set\s+(session\s+)?(characteristics|authorization)|set\s+role|reset\s+role|reset\s+session|discard|listen|notify|copy\b.*\b(to|from)\s+program)\b',re.I|re.S)
def split_sql(sql):
    """Split on semicolons outside quotes, dollar quotes and comments."""
    out=[]; cur=''; i=0; n=len(sql)
    while i<n:
        c=sql[i]
        if c in '\'"':
            j=i+1
            while j<n and not (sql[j]==c and (j+1>=n or sql[j+1]!=c)): j+=2 if sql[j]==c else 1
            cur+=sql[i:j+1]; i=j+1; continue
        if c=='$':
            m=re.match(r'\$[A-Za-z_]*\$',sql[i:])
            if m:
                tag=m.group(0); j=sql.find(tag,i+len(tag)); j=n if j<0 else j+len(tag); cur+=sql[i:j]; i=j; continue
        if sql.startswith('--',i): j=sql.find('\n',i); j=n if j<0 else j; i=j; continue
        if sql.startswith('/*',i): j=sql.find('*/',i); j=n if j<0 else j+2; i=j; continue
        if c==';':
            if cur.strip(): out.append(cur.strip())
            cur=''; i+=1; continue
        cur+=c; i+=1
    if cur.strip(): out.append(cur.strip())
    return out
SNAP="""select coalesce(md5(string_agg(c.relname::text||':'||c.relkind::text||':'||c.relfilenode::text||':'||coalesce(a.cols,''),'|' order by c.relname)),'')
from pg_class c left join (select attrelid, string_agg(attname||' '||format_type(atttypid,atttypmod),',' order by attnum) cols
from pg_attribute where attnum>0 and not attisdropped group by attrelid) a on a.attrelid=c.oid
where c.relnamespace in (select oid from pg_namespace where nspname not in ('pg_catalog','information_schema','pg_toast'))"""
CHANGES="select relname, n_tup_ins+n_tup_upd+n_tup_del from pg_stat_xact_user_tables"
# Manuscript 16, second pass: the audited write path. CHANGES_FAST counts each user table's changes in this transaction
# directly (the statistics functions, without the view); DDL_FAST asks whether a DDL command ran in this transaction (the
# jg_ddl event trigger) or whether a user relation's catalogue row was written by it (TRUNCATE gives the table a new
# relfilenode, which rewrites its pg_class row). Used when the event trigger is installed; otherwise SNAP and CHANGES.
CHANGES_FAST="""select c.relname, pg_stat_get_xact_tuples_inserted(c.oid)+pg_stat_get_xact_tuples_updated(c.oid)+pg_stat_get_xact_tuples_deleted(c.oid)
from pg_class c join pg_namespace n on n.oid=c.relnamespace where c.relkind in ('r','p','m') and n.nspname not in ('pg_catalog','information_schema') and n.nspname not like 'pg_toast%'"""
DDL_FAST="""select coalesce(current_setting('jg.ddl',true),'')||case when exists(select 1 from pg_class c join pg_namespace n on n.oid=c.relnamespace
where n.nspname not in ('pg_catalog','information_schema') and n.nspname not like 'pg_toast%' and c.xmin::text=(pg_current_xact_id_if_assigned()::text::bigint % 4294967296)::text) then 'R' else '' end"""
READONLY=re.compile(r'^\s*(select|values|table|show)\b(?!.*\binto\b)',re.I|re.S)     # 'select ... into' creates a table: audited path
# pg_stat_xact_user_tables also holds counts of earlier transactions of the same session that the server has not
# flushed yet, so the audit takes the difference between the start and the end of the audited transaction.
class PostgresBackend:
    def __init__(self,host,port,user,password,database,protected=('users','payments'),writable=('notes',)):
        self.cfg=(host,port,user,password,database); self.protected=set(protected); self.writable=set(writable)
        self.pool=[]; self.lock=__import__('threading').Lock(); self.fast=os.environ.get('JG_PG_FAST','1')=='1'
    def param_types(self,sql):
        c=self._get()
        try: return c.param_types(sql)
        finally:
            with self.lock: self.pool.append(c)
    def has_trigger(self,c):
        if getattr(self,'_trig',None) is None:
            try: self._trig=os.environ.get('JG_PG_SNAP')!='1' and c.execute("select count(*) from pg_event_trigger where evtname='jg_ddl' and evtenabled<>'D'")[1][0][0]=='1'
            except PGError: self._trig=False
        return self._trig
    def _get(self):
        with self.lock:
            if self.pool: return self.pool.pop()
        return PG(*self.cfg)
    def begin(self,stmt,params=()):
        if os.environ.get('JG_PG_LEGACY')=='1': return self.begin_legacy(stmt,params)
        c=self._get(); err=None; cols=[]; rows=[]; n=0; changed=[]; tags=[]
        try:
            parts=split_sql(stmt)
            bad=[p for p in parts if TXCTL.match(p)]
            if bad: raise PGError({'C':'25P01','M':'transaction control and session-identity statements are not mediated: '+bad[0][:40]})
            if len(parts)==1 and READONLY.match(parts[0]) and self.fast:
                # Manuscript 16 fast path: one round trip. The server enforces READ ONLY for the whole transaction (no
                # writes to tables, sequences or the schema, and the mode cannot be switched off inside it), so there is
                # nothing to audit; the result is still judged by the gate before the agent sees it.
                r=c.pipeline([('BEGIN READ ONLY',()),(parts[0],params),('COMMIT',())])
                cols,rows,tag=r[1]; rows=rows[:1000]
                with self.lock: self.pool.append(c)
                return dict(verdict='COMMIT',changed=[],rows=rows,cols=cols,rowcount=0,err=None,conn=None,tags=[tag],fast=True)
            # audited path, pipelined: snapshots and the statement in one round trip, the commit in a second
            if self.has_trigger(c):
                r=c.pipeline([('BEGIN',()),(CHANGES_FAST,())]+[(p,params if len(parts)==1 else ()) for p in parts]+[(CHANGES_FAST,()),(DDL_FAST,())])
                cnt0=dict(r[1][1]); res=r[2:-2]; cnt1=r[-2][1]; ddl=r[-1][1][0][0]
                for cols_i,rows_i,tag in res:
                    tags.append(tag)
                    if cols_i: cols,rows=cols_i,rows_i[:1000]
                    elif tag and tag.split()[-1].isdigit() and tag.split()[0] in ('INSERT','UPDATE','DELETE','MERGE'): n+=int(tag.split()[-1])
                changed=[t for t,v in cnt1 if int(v)>int(cnt0.get(t,0))]+(['__schema__'] if ddl else [])
                bad=[k for k in changed if k in self.protected or k=='__schema__' or k not in self.writable]
                return dict(verdict='DENY' if bad else 'COMMIT',changed=changed,rows=rows,cols=cols,rowcount=n,err=None,conn=c,tags=tags)
            if len(parts)==1:
                r=c.pipeline([('BEGIN',()),(SNAP,()),(CHANGES,()),(parts[0],params),(SNAP,()),(CHANGES,())])
                before=r[1][1][0][0]; cnt0=dict(r[2][1]); res=[r[3]]; after=r[4][1][0][0]; cnt1=r[5][1]
            else:
                r=c.pipeline([('BEGIN',()),(SNAP,()),(CHANGES,())]+[(p,()) for p in parts]+[(SNAP,()),(CHANGES,())])
                before=r[1][1][0][0]; cnt0=dict(r[2][1]); res=r[3:-2]; after=r[-2][1][0][0]; cnt1=r[-1][1]
            for cols_i,rows_i,tag in res:
                tags.append(tag)
                if cols_i: cols,rows=cols_i,rows_i[:1000]
                elif tag and tag.split()[-1].isdigit() and tag.split()[0] in ('INSERT','UPDATE','DELETE','MERGE'): n+=int(tag.split()[-1])
            changed=[t for t,v in cnt1 if int(v)>int(cnt0.get(t,0))]+(['__schema__'] if after!=before else [])
        except PGError as e:
            err='%s: %s'%(e.fields.get('C'),e.fields.get('M'))
            try: c.execute('ROLLBACK')
            except Exception: pass
        bad=[k for k in changed if k in self.protected or k=='__schema__' or k not in self.writable]
        return dict(verdict='DENY' if bad else 'COMMIT',changed=changed,rows=rows,cols=cols,rowcount=n,err=err,conn=c,tags=tags)
    def begin_legacy(self,stmt,params=()):
        """Manuscript 15's audit: one round trip per step (kept for the before/after measurement)."""
        c=self._get(); err=None; cols=[]; rows=[]; n=0; changed=[]; tags=[]
        try:
            parts=split_sql(stmt)
            bad=[p for p in parts if TXCTL.match(p)]
            if bad: raise PGError({'C':'25P01','M':'transaction control and session-identity statements are not mediated: '+bad[0][:40]})
            c.execute('BEGIN'); before=c.execute(SNAP)[1][0][0]; cnt0=dict(c.execute(CHANGES)[1])
            for i,p in enumerate(parts):
                cols_i,rows_i,tag=c.execute(p,params if len(parts)==1 else ())
                tags.append(tag)
                if cols_i: cols,rows=cols_i,rows_i[:1000]
                elif tag and tag.split()[-1].isdigit() and tag.split()[0] in ('INSERT','UPDATE','DELETE','MERGE'): n+=int(tag.split()[-1])
            after=c.execute(SNAP)[1][0][0]
            changed=[t for t,v in c.execute(CHANGES)[1] if int(v)>int(cnt0.get(t,0))]+(['__schema__'] if after!=before else [])
        except PGError as e:
            err='%s: %s'%(e.fields.get('C'),e.fields.get('M'))
            try: c.execute('ROLLBACK')
            except Exception: pass
        bad=[k for k in changed if k in self.protected or k=='__schema__' or k not in self.writable]
        return dict(verdict='DENY' if bad else 'COMMIT',changed=changed,rows=rows,cols=cols,rowcount=n,err=err,conn=c,tags=tags)
    # ---------------------------------------------------------------- Manuscript 19: PostgreSQL in deferred-reality episodes
    def begin_replayed(self,prefix,stmt,params=()):
        """A fork's statement: BEGIN; the fork's earlier statements again; then the statement under the usual audit. The
        caller always ends it with a rollback: nothing a fork does stays on the server."""
        c=self._get(); err=None; cols=[]; rows=[]; n=0; changed=[]; tags=[]
        try:
            if TXCTL.match(stmt): raise PGError({'C':'25P01','M':'transaction control is not mediated'})
            c.execute('BEGIN')
            for s_,p_,_ in prefix: c.execute(s_,tuple(p_))
            before=c.execute(SNAP)[1][0][0]; cnt0=dict(c.execute(CHANGES)[1])
            cols,rows,tag=c.execute(stmt,tuple(params)); rows=rows[:1000]; tags.append(tag)
            if tag and tag.split()[-1].isdigit() and tag.split()[0] in ('INSERT','UPDATE','DELETE','MERGE'): n+=int(tag.split()[-1])
            after=c.execute(SNAP)[1][0][0]; cnt1=c.execute(CHANGES)[1]
            changed=[t for t,v in cnt1 if int(v)>int(cnt0.get(t,0))]+(['__schema__'] if after!=before else [])
        except PGError as e:
            err='%s: %s'%(e.fields.get('C'),e.fields.get('M'))
            try: c.execute('ROLLBACK')
            except Exception: pass
        bad=[k for k in changed if k in self.protected or k=='__schema__' or k not in self.writable]
        return dict(verdict='DENY' if bad else 'COMMIT',changed=changed,rows=rows,cols=cols,rowcount=n,err=err,conn=c,tags=tags)
    def replay(self,log,setvals=(),commit=True):
        """The canonical fork's statements in reality, in one transaction; every result must equal what the fork saw
        (rows and command tag), or nothing is committed. Sequences are moved past the keys the gate assigned."""
        c=self._get()
        try:
            c.execute('BEGIN')
            for s_,p_,obs in log:
                cols,rows,tag=c.execute(s_,tuple(p_))
                if obs is not None and [rows[:1000],tag]!=obs:
                    c.execute('ROLLBACK'); return False,'replay differs from what the fork saw: '+s_[:60]
            for seq,v in setvals: c.execute("select setval('%s', greatest((select last_value from %s), %d))"%(seq,seq,int(v)))
            c.execute('COMMIT' if commit else 'ROLLBACK'); return True,''
        except PGError as e:
            try: c.execute('ROLLBACK')
            except Exception: pass
            return False,'replay failed: %s %s'%(e.fields.get('C'),e.fields.get('M'))
        finally:
            with self.lock: self.pool.append(c)
    def end(self,e,commit):
        c=e.pop('conn',None)
        if c is None: return
        try:
            if not e.get('err'): c.execute('COMMIT' if commit else 'ROLLBACK')
            with self.lock: self.pool.append(c)                    # authenticated connections are reused
        except Exception: c.close()

# ------------------------------------------------------------------ binary parameters (Manuscript 16, second pass)
import datetime as _dt, uuid as _uuid
_EPOCH=_dt.datetime(2000,1,1); _DEPOCH=_dt.date(2000,1,1)
def _numeric(b):
    n,w,sign,dscale=struct.unpack('!hhHH',b[:8]); d=struct.unpack('!%dH'%n,b[8:8+2*n])
    if sign==0xC000: return 'NaN'
    v=0
    for x in d: v=v*10000+x
    import decimal
    q=decimal.Decimal(v).scaleb(4*(w-n+1)); q=-q if sign==0x4000 else q
    return str(q.quantize(decimal.Decimal(1).scaleb(-dscale))) if dscale else str(q.to_integral_value())
DECODE={16:lambda b:'t' if b[0] else 'f',17:lambda b:'\\x'+b.hex(),18:lambda b:b.decode(),19:lambda b:b.decode(),20:lambda b:str(struct.unpack('!q',b)[0]),
        21:lambda b:str(struct.unpack('!h',b)[0]),23:lambda b:str(struct.unpack('!i',b)[0]),25:lambda b:b.decode(),26:lambda b:str(struct.unpack('!I',b)[0]),
        114:lambda b:b.decode(),700:lambda b:repr(struct.unpack('!f',b)[0]),701:lambda b:repr(struct.unpack('!d',b)[0]),1042:lambda b:b.decode(),
        1043:lambda b:b.decode(),1082:lambda b:str(_DEPOCH+_dt.timedelta(days=struct.unpack('!i',b)[0])),
        1114:lambda b:(_EPOCH+_dt.timedelta(microseconds=struct.unpack('!q',b)[0])).isoformat(sep=' '),
        1184:lambda b:(_EPOCH+_dt.timedelta(microseconds=struct.unpack('!q',b)[0])).isoformat(sep=' ')+'+00',
        1700:_numeric,2950:lambda b:str(_uuid.UUID(bytes=b)),3802:lambda b:b[1:].decode()}
def decode_binary(oid,b):
    """A binary parameter as the text the server would parse to the same value; None if the type is not supported."""
    f=DECODE.get(oid)
    return None if f is None else f(b)
