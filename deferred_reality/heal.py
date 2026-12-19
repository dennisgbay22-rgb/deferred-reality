"""drgate heal: the self-repair loop (Manuscripts 19 to 25) on the gate's scratch copy. Every probe in the catalogue runs
against the policy; each failing probe's fix is applied and kept only if the probe then passes; up to --rounds rounds.
The default starting policy is the one Manuscript 25's loop ended with for the chosen database (data/final_<db>.json)."""
import os, sys, json, copy, time, argparse
from . import JG
def main(argv):
    ap=argparse.ArgumentParser(prog='drgate heal',description=__doc__.split('\n')[0])
    ap.add_argument('--db',choices=['sqlite','pg'],default='sqlite')
    ap.add_argument('--policy',help='JSON file: a policy, or its deferred section, to start from')
    ap.add_argument('--pg',help='host:port:user:password:database (with --db pg)')
    ap.add_argument('--rounds',type=int,default=2); ap.add_argument('--out',help='report file (JSON)')
    a=ap.parse_args(argv)
    sys.path.insert(0,JG); os.chdir(JG)
    import selfheal as S, selfheal25 as S25, drprod as D
    S.CATALOG[:]=S25.CATALOG; env=S.Env()
    pol=D.policy(S.SCRATCH_WS,j=1,review=dict(dest=r'https://payments\.example/.*',p=0.5),compile_rules=False)
    pol['bit_budget']=dict(default=16,max_bits=16)
    src=a.policy or os.path.join(os.path.dirname(os.path.abspath(__file__)),'data','final_%s.json'%a.db)
    base=json.load(open(src)); pol['deferred']=copy.deepcopy(base.get('deferred',base))
    if a.db=='pg':
        if not a.pg: ap.error('--db pg needs --pg host:port:user:password:database')
        h,p,u,pw,dbn=a.pg.split(':',4); pol['database']=dict(kind='postgres',host=h,port=int(p),user=u,password=pw,database=dbn)
    t0=time.time(); final,hist=S.harden(pol,env,rounds=a.rounds,log=lambda m:print(m,flush=True))
    out=dict(db=a.db,probes=len(S.CATALOG),seconds=round(time.time()-t0),start=pol['deferred'],final=final['deferred'],
             history=[dict(round=h['round'],failed=[k for k,v in h['results'].items() if v.get('failed')],actions=h['actions']) for h in hist])
    dst=a.out or os.path.join(os.environ.get('DRGATE_STATE','/var/lib/drgate' if os.geteuid()==0 else os.path.expanduser('~/.drgate')),'heal_%s.json'%a.db)
    os.makedirs(os.path.dirname(dst),exist_ok=True); json.dump(out,open(dst,'w'),indent=1,default=str)
    last=out['history'][-1]['failed'] if out['history'] else []
    print('report:',dst,'| still failing:',last or 'none'); return 1 if last else 0
