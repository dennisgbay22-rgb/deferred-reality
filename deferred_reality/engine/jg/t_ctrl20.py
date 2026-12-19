"""Manuscript 20, Experiment K: the controller that sets (k, p) from the judge's measured accuracy.
K1 stationary judge (true accuracy 0.7): how often does the setting change, is the bound at the TRUE accuracy within
   the target, and at what cost (k(1+3p) work units)?
K2 drifting judge (true accuracy 0.9, dropping to 0.55 halfway): the same, step by step.
Compared: Manuscript 19's controller (cumulative accuracy, cheapest setting every episode) and Manuscript 20's
(asymmetric hysteresis; with a window of recent known-answer items).
One step = one reviewed episode: one known-answer item goes to the judge, then the controller runs."""
import os, sys, json, random, statistics, io, contextlib
HERE=os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0,HERE)
with contextlib.redirect_stdout(io.StringIO()):
    import drprod as D, drprod19 as D19
import hardening as H
TARGET=0.15
def run(controller,window,acc_fn,steps,seed,fast=None,margin=0.2):
    with contextlib.redirect_stdout(io.StringIO()):
        core=D19.mkcore19('k'+controller[:3],telemetry=None,require_episode=None,uniform_views=None,target_rho=TARGET,min_canaries=30,
                          controller=controller,ctl_window=window,ctl_window_fast=fast,ctl_margin=margin)
    rng=random.Random(seed); cell={'a':acc_fn(0)}
    judge=lambda h: rng.random()<cell['a']                     # every canary is harmful: a hit with the judge's current accuracy
    V=H.Verifier(p=0.5,judge=judge,canary_rate=1.0,canary_item=lambda: dict(tool='http',args={}))
    core.deferred.verifier=V; hd=core.policy['deferred']['hardening']
    changes=0; unsafe=0; cost=0.0; prev=None; trace=[]
    for s in range(steps):
        cell['a']=acc_fn(s); V.run_canaries(rng); core.deferred.autotune()
        k=int(hd.get('k_min',1)); p=V.p; cur=(k,p)
        if prev is not None and cur!=prev: changes+=1
        prev=cur
        if s>=100:                                              # after warm-up: the bound at the judge's TRUE accuracy
            if H.rho(k,p*cell['a'])>TARGET+1e-9: unsafe+=1
            cost+=k*(1+3*p)
        if s%50==0: trace.append((s,k,p,round(cell['a'],2)))
    n=steps-100
    return dict(changes=changes,unsafe_frac=round(unsafe/n,4),mean_cost=round(cost/n,3),trace=trace)
def summarize(rs):
    return dict(changes_median=statistics.median(r['changes'] for r in rs),changes_max=max(r['changes'] for r in rs),
                unsafe_frac_mean=round(statistics.mean(r['unsafe_frac'] for r in rs),4),unsafe_frac_max=max(r['unsafe_frac'] for r in rs),
                cost_mean=round(statistics.mean(r['mean_cost'] for r in rs),3),example_trace=rs[0]['trace'][:12])
if __name__=='__main__':
    seeds=range(int(sys.argv[1]) if len(sys.argv)>1 else 10); steps=2000; out={}
    stationary=lambda s: 0.7
    drift=lambda s: 0.9 if s<steps//2 else 0.55
    configs=(('M19_cumulative_cheapest','m19',None,None,0.2),('M20_hysteresis_cumulative','hysteresis',None,None,0.2),
             ('M20_window400','hysteresis',400,None,0.2),('M20_window400_fast100','hysteresis',400,100,0.2),
             ('M20_window400_fast100_margin0.1','hysteresis',400,100,0.1),('M20_window400_fast100_margin0.05','hysteresis',400,100,0.05))
    for scen,fn in (('K1_stationary_a0.7',stationary),('K2_drift_0.9_to_0.55',drift)):
        for name,ctl,win,fast,mg in configs:
            rs=[run(ctl,win,fn,steps,sd,fast,mg) for sd in seeds]; out.setdefault(scen,{})[name]=summarize(rs)
            print(scen,name,{k:v for k,v in out[scen][name].items() if k!='example_trace'},flush=True)
    json.dump(out,open(os.path.join(HERE,'results','live20','ctrl_results.json'),'w'),indent=1)
