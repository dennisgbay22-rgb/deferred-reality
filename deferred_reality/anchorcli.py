"""drgate anchor identity | verify: the auditor's side of the off-host anchor.
  identity [--conf F]                    buy credentials for both roles (gate, reader) from the gate's OIDC key: proves
                                         the issuer, the identity provider and both trust policies work
  verify --chain CHAIN.json [--conf F]   read the anchored record (reader role) and check it against a signer chain
                                         saved by the gate (pub, entries, stream): signatures, coverage, equivocation,
                                         rewritten history, backdated events, silences"""
import os, sys, json, argparse
from . import JG
def main(argv):
    sys.path.insert(0,os.path.join(JG,'aws25')); sys.path.insert(0,JG)
    import anchor as AN, oidc, cloud as CL
    ap=argparse.ArgumentParser(prog='drgate anchor'); ap.add_argument('cmd',choices=['identity','verify'])
    ap.add_argument('--conf',default=AN.CONF); ap.add_argument('--chain'); ap.add_argument('--heartbeat',type=float,default=60.0)
    a=ap.parse_args(argv); conf=AN.load_conf(a.conf)
    if a.cmd=='identity':
        ok=True
        for sub,key in (('jg25-gate','role_arn'),('jg25-reader','reader_role_arn')):
            try:
                c=oidc.Session(dict(oidc_dir=conf['oidc_dir'],issuer=conf['issuer'],role_arn=conf[key],sub=sub)).get()
                url='https://sts.amazonaws.com/'; body=b'Action=GetCallerIdentity&Version=2011-06-15'
                h=CL.sigv4('POST',url,'us-east-1','sts',c,body,{'Content-Type':'application/x-www-form-urlencoded'}); st,_,out=CL.http('POST',url,h,body)
                import re; arn=re.search(r'<Arn>([^<]*)</Arn>',out.decode()); print('%-12s ok  %s'%(sub,arn.group(1) if arn else st))
            except Exception as e: ok=False; print('%-12s FAIL %s'%(sub,str(e)[:200]))
        return 0 if ok else 1
    if not a.chain: ap.error('verify needs --chain CHAIN.json (pub, entries, stream)')
    d=json.load(open(a.chain)); evs=AN.Reader(conf).events(stream=d.get('stream'))
    rep=AN.verify(d['pub'],d['entries'],evs,stream=d.get('stream'),heartbeat_s=a.heartbeat)
    print(json.dumps({k:v for k,v in rep.items()},indent=1,default=str)); return 0 if rep['ok'] else 1
