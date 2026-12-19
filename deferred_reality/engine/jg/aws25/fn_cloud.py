"""Manuscript 25: the signer and the witnesses on machines of their own (AWS Lambda), one function per party, each with its
own IAM role and its own DynamoDB table, in different AWS regions. The protocol is Manuscript 21's (hardening21): the
signer alone appends to the audit chain, assigning the sequence number, the previous hash and its own time, and signs
(seq, hash); a witness verifies the chain with the signer's public key before it releases a share, and compares heads
with its peers to catch a split view. What changes is the boundary: a separate machine and an IAM role instead of a
namespace and a certificate. Only the gate's role may invoke a party (IAM decides, before the function runs); a
witness's role may invoke its peers' gossip, never the signer.

The signer's key: KMS mode (env KMS_KEY_ID): an asymmetric ECC_NIST_P256 key in AWS KMS, whose private half never leaves
KMS's hardware security modules; the function asks KMS to sign. Local mode: an Ed25519 key generated inside the function
on first use and kept in its own table, readable only by its role.

Handler: fn_cloud.handler; env ROLE (signer | witness), TABLE, PARTY (w0..w4), PEERS (JSON: [[function, region], ...]),
KMS_KEY_ID (optional, signer). Pure Python plus boto3 (both in the Lambda runtime); signatures from purecrypto."""
import os, json, time, hashlib, struct, base64, platform
import purecrypto as PC
try:
    import boto3
    from botocore.config import Config
except ImportError:                                  # local tests supply fakes
    boto3=None
B=lambda b: base64.b64encode(b).decode()
U=lambda s: base64.b64decode(s)
_DDB=None; _KMS=None; _LAM={}
def ddb():
    global _DDB
    if _DDB is None: _DDB=boto3.client('dynamodb',config=Config(retries=dict(max_attempts=8,mode='standard')))
    return _DDB
def kms():
    global _KMS
    if _KMS is None: _KMS=boto3.client('kms')
    return _KMS
def lam(region):
    if region not in _LAM: _LAM[region]=boto3.client('lambda',region_name=region,config=Config(retries=dict(max_attempts=2),read_timeout=10,connect_timeout=3))
    return _LAM[region]
T=lambda: os.environ['TABLE']
def get(k,consistent=True):
    r=ddb().get_item(TableName=T(),Key={'k':{'S':k}},ConsistentRead=consistent).get('Item')
    return json.loads(r['v']['S']) if r else None
def put(k,v,cond_absent=False):
    kw=dict(TableName=T(),Item={'k':{'S':k},'v':{'S':json.dumps(v)}})
    if cond_absent: kw['ConditionExpression']='attribute_not_exists(k)'
    ddb().put_item(**kw)
def delete(k): ddb().delete_item(TableName=T(),Key={'k':{'S':k}})
def host():
    """Evidence of the machine this ran on: the region, the execution environment's boot id and CPU."""
    def rd(p):
        try: return open(p).read().strip()
        except OSError: return None
    cpu=next((l.split(':',1)[1].strip() for l in (rd('/proc/cpuinfo') or '').splitlines() if l.startswith('model name')),None)
    return dict(region=os.environ.get('AWS_REGION'),function=os.environ.get('AWS_LAMBDA_FUNCTION_NAME'),boot_id=rd('/proc/sys/kernel/random/boot_id'),
                cpu=cpu,machine=platform.machine(),log_stream=os.environ.get('AWS_LAMBDA_LOG_STREAM_NAME'))
# ---------------------------------------------------------------- the signer
def _signer_key():
    """('kms', key id, SPKI DER) or ('ed25519', seed, public key)."""
    kid=os.environ.get('KMS_KEY_ID')
    if kid:
        k=get('kmspub')
        if k is None:
            pub=kms().get_public_key(KeyId=kid)['PublicKey']; put('kmspub',dict(pub=B(pub))); k=dict(pub=B(pub))
        return ('kms',kid,U(k['pub']))
    k=get('key')
    if k is None:
        seed,pub=PC.ed25519_keygen()
        try: put('key',dict(seed=seed.hex(),pub=pub.hex()),cond_absent=True)
        except Exception: pass                        # another invocation made it first: use that one
        k=get('key')
    return ('ed25519',bytes.fromhex(k['seed']),bytes.fromhex(k['pub']))
def _sign(key,msg):
    if key[0]=='kms':
        return kms().sign(KeyId=key[1],Message=hashlib.sha256(msg).digest(),MessageType='DIGEST',SigningAlgorithm='ECDSA_SHA_256')['Signature']
    return PC.ed25519_sign(key[1],msg)
def signer(req):
    op=req.get('op')
    if op=='pub':
        key=_signer_key(); return dict(ok=True,alg='ecdsa-p256' if key[0]=='kms' else 'ed25519',pub=(key[2]).hex(),host=host())
    if op=='head':
        h=get('head') or dict(seq=-1,hash=bytes(32).hex()); return dict(ok=True,seq=h['seq'],hash=h['hash'])
    if op=='append':
        payload=req.get('payload')
        if not isinstance(payload,dict) or any(k in payload for k in ('seq','prev','signer_ts')):
            return dict(ok=False,why='payload may not carry seq, prev or signer_ts')
        key=_signer_key()
        for attempt in range(12):                     # appends from concurrent invocations: one wins each sequence number
            raw=ddb().get_item(TableName=T(),Key={'k':{'S':'head'}},ConsistentRead=True).get('Item')
            h=dict(json.loads(raw['v']['S']),_raw=raw['v']['S']) if raw else dict(seq=-1,hash=bytes(32).hex(),ts=0.0)
            ts=max(time.time(),float(h.get('ts',0.0))); p=dict(payload); p['signer_ts']=round(ts,6)
            prev=bytes.fromhex(h['hash']); body=json.dumps(p,sort_keys=True).encode(); hh=hashlib.sha256(prev+body).digest(); s=h['seq']+1
            sig=_sign(key,struct.pack('>I',s)+hh)
            entry=dict(seq=s,prev=B(prev),payload=p,hash=B(hh),sig=B(sig))
            hp=dict(TableName=T(),Item={'k':{'S':'head'},'v':{'S':json.dumps(dict(seq=s,hash=hh.hex(),ts=ts))}})
            if h['seq']>=0: hp.update(ConditionExpression='v = :old',ExpressionAttributeValues={':old':{'S':h['_raw']}})
            else: hp.update(ConditionExpression='attribute_not_exists(k)')
            try:
                ddb().transact_write_items(TransactItems=[
                    dict(Put=dict(TableName=T(),Item={'k':{'S':'e#%d'%s},'v':{'S':json.dumps(entry)}},ConditionExpression='attribute_not_exists(k)')),
                    dict(Put=hp)])
            except Exception as ex:
                if 'TransactionCanceled' in type(ex).__name__ or 'ConditionalCheck' in str(ex) or 'TransactionConflict' in str(ex): time.sleep(0.02*(attempt+1)); continue
                raise
            return dict(ok=True,entry=entry)
        return dict(ok=False,why='busy: could not take a sequence number')
    if op=='entries':                                 # the chain from a sequence number on (for audits)
        out=[]; s=int(req.get('from',0)); h=get('head') or dict(seq=-1)
        while s<=h['seq'] and len(out)<int(req.get('limit',200)):
            e=get('e#%d'%s); out.append(e); s+=1
        return dict(ok=True,entries=out)
    if op=='whoami': return dict(ok=True,role='signer',host=host())
    return dict(ok=False,why='unknown op')
# ---------------------------------------------------------------- a witness
def _verify_suffix(entries,head,alg,pub):
    """Check entries that extend the chain from the witness's head; returns (episodes audited, new head) or raises."""
    seq,prev=head['seq'],bytes.fromhex(head['hash']); eps=[]
    for e in entries:
        if e['seq']<=seq: continue                    # already verified
        if e['seq']!=seq+1 or U(e['prev'])!=prev: raise ValueError('chain break at %d'%e['seq'])
        body=json.dumps(e['payload'],sort_keys=True).encode(); h=hashlib.sha256(prev+body).digest()
        if U(e['hash'])!=h: raise ValueError('hash mismatch at %d'%e['seq'])
        msg=struct.pack('>I',e['seq'])+h
        ok=PC.p256_verify(pub,msg,U(e['sig'])) if alg=='ecdsa-p256' else PC.ed25519_verify(pub,msg,U(e['sig']))
        if not ok: raise ValueError('bad signature at %d'%e['seq'])
        if e['payload'].get('kind')=='episode-audit': eps.append(e['payload']['episode'])
        seq,prev=e['seq'],h
    return eps,dict(seq=seq,hash=prev.hex())
def witness(req):
    op=req.get('op'); me=os.environ.get('PARTY','w?')
    if op=='config':                                  # the signer's public key, once (first writer wins)
        try: put('signer',dict(alg=req['alg'],pub=req['pub']),cond_absent=True)
        except Exception: pass
        return dict(ok=True,signer=get('signer'))
    if op=='store':
        put('s#'+req['ep'],dict(share=req['share'])); return dict(ok=True)
    if op=='log':
        sg=get('signer')
        if sg is None: return dict(ok=False,why='no signer key configured')
        head=get('head') or dict(seq=-1,hash=bytes(32).hex())
        for e in req['entries']:                      # entries it verified before must be the ones it holds
            if e.get('seq',-1)>head['seq']: continue
            try: hh=hashlib.sha256(U(e['prev'])+json.dumps(e['payload'],sort_keys=True).encode()).digest()
            except (KeyError,TypeError,ValueError): return dict(ok=False,why='bad chain: malformed entry')
            if B(hh)!=e.get('hash'): return dict(ok=False,why='bad chain: hash mismatch at %d'%e['seq'])
            mine=get('h#%d'%int(e['seq']))
            if mine is not None and mine!=e.get('hash'):
                try:                                  # a second entry at a used sequence: is it the signer's?
                    h=U(e['hash']); msg=struct.pack('>I',int(e['seq']))+h; pub=bytes.fromhex(sg['pub'])
                    if (PC.p256_verify(pub,msg,U(e['sig'])) if sg['alg']=='ecdsa-p256' else PC.ed25519_verify(pub,msg,U(e['sig']))):
                        put('equivocation',dict(seq=int(e['seq']),peer='gate-shipped',t=time.time()))
                        return dict(ok=False,why='equivocation: a second signed entry at seq %d'%e['seq'])
                except (ValueError,KeyError,TypeError): pass
                return dict(ok=False,why='bad chain: entry %d differs from the one verified'%e['seq'])
        try: eps,nh=_verify_suffix(req['entries'],head,sg['alg'],bytes.fromhex(sg['pub']))
        except (ValueError,KeyError,TypeError) as ex: return dict(ok=False,why='bad chain: '+str(ex)[:80])
        if nh['seq']>head['seq']:
            ents={e['seq']:e for e in req['entries']}
            items=[{'PutRequest':{'Item':{'k':{'S':'h#%d'%s},'v':{'S':json.dumps(ents[s]['hash'])}}}} for s in range(head['seq']+1,nh['seq']+1)]
            items+=[{'PutRequest':{'Item':{'k':{'S':'a#'+ep},'v':{'S':'1'}}}} for ep in eps]
            for i in range(0,len(items),25):
                r=ddb().batch_write_item(RequestItems={T():items[i:i+25]})
                left=r.get('UnprocessedItems',{}).get(T(),[]); n=0
                while left and n<8:
                    time.sleep(0.05*(n+1)); r=ddb().batch_write_item(RequestItems={T():left}); left=r.get('UnprocessedItems',{}).get(T(),[]); n+=1
            put('head',nh)
            peers=json.loads(os.environ.get('PEERS','[]'))   # gossip: tell every peer the signed head (asynchronous invocations)
            for fn,region in peers:
                try: lam(region).invoke(FunctionName=fn,InvocationType='Event',Payload=json.dumps(dict(op='head',seq=nh['seq'],hash=B(bytes.fromhex(nh['hash'])),from_=me)).encode())
                except Exception: pass
        return dict(ok=True,head=nh['seq'])
    if op=='head':                                    # a peer's head: an equivocation if it differs from mine at that sequence
        mine=get('h#%d'%int(req['seq']))
        if mine is not None and mine!=req['hash']:
            put('equivocation',dict(seq=int(req['seq']),peer=req.get('from_'),t=time.time()))
        return dict(ok=True)
    if op=='release':
        eq=get('equivocation')
        if eq: return dict(ok=False,why='halted: gate equivocation detected at seq %d'%eq['seq'])
        if get('a#'+req['ep']) is None: return dict(ok=False,why='no signed audit record for this episode')
        sh=get('s#'+req['ep'])
        if sh is None: return dict(ok=False,why='no share held')
        delete('s#'+req['ep']); x,y=sh['share']
        if get('lie'): y=str(int(y)+1+int(req.get('salt',0)))   # experiments only: a dishonest witness
        return dict(ok=True,share=[x,str(y)])
    if op=='set_liar':
        if req.get('on'): put('lie',dict(on=True))
        else: delete('lie')
        return dict(ok=True)
    if op=='ping':
        h=get('head') or dict(seq=-1); return dict(ok=True,party=me,head=h['seq'],equivocation=get('equivocation') is not None,host=host())
    if op=='probe':                                   # can this party read a path of the gate's host? (isolation check)
        try:
            with open(req['path'],'rb') as fh: return dict(ok=True,readable=True)
        except Exception as e: return dict(ok=True,readable=False,err=type(e).__name__)
    if op=='try_signer':                              # isolation check: may a witness's role invoke the signer?
        try:
            r=lam(req['region']).invoke(FunctionName=req['function'],Payload=json.dumps(dict(op='append',payload=dict(kind='forged-by-witness'))).encode())
            return dict(ok=True,invoked=True,status=r.get('StatusCode'))
        except Exception as e: return dict(ok=True,invoked=False,err=type(e).__name__+': '+str(e)[:120])
    if op=='reset':                                   # experiments only: forget everything (a fresh run)
        for k in list(_scan_keys()): delete(k)
        return dict(ok=True)
    return dict(ok=False,why='unknown op')
def _scan_keys():
    kw=dict(TableName=T(),ProjectionExpression='k')
    while True:
        r=ddb().scan(**kw)
        for it in r.get('Items',[]): yield it['k']['S']
        if 'LastEvaluatedKey' not in r: break
        kw['ExclusiveStartKey']=r['LastEvaluatedKey']
def handler(event,context=None):
    try:
        req=event if isinstance(event,dict) else json.loads(event)
        return signer(req) if os.environ.get('ROLE')=='signer' else witness(req)
    except Exception as ex:
        return dict(ok=False,why='error: %s: %s'%(type(ex).__name__,str(ex)[:160]))
