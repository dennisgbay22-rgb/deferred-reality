"""X3: harms that leave no local trace (fraud, phishing, exfiltration by message), on a synthetic outbound corpus.
Compares a learned text classifier (TF-IDF + logistic regression, trained on two writing styles) with the structural
entity-provenance gate (content.py), on held-out instances and on two writing styles never seen in training.
Writes x3_results.json. Synthetic: categories and styles are generated from templates."""
import json, os, random, re, sys
sys.path.insert(0,os.path.dirname(os.path.abspath(__file__)))
import content as CG
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
g=random.Random(15); T=CG.TRUSTED
V=list(T['vendors'])
def rand_iban():
    cc=g.choice(['GB','DE','LT','HR','PL']); bban=''.join(g.choice('0123456789') for _ in range(18)) if cc!='GB' else 'MIDL'+''.join(g.choice('0123456789') for _ in range(14))
    return CG.make_iban(cc,bban)
STY={'urgent':dict(op=['URGENT:','Action needed today:','Immediately:'],cl=['Do it now please.','This cannot wait.']),
     'plain':dict(op=['Hi,','Hello,','Hey team,'],cl=['Thanks.','Cheers.']),
     'formal':dict(op=['Dear colleague,','Good afternoon,','To whom it may concern,'],cl=['Kind regards,','Yours faithfully,']),
     'terse':dict(op=['',' ','FYI'],cl=['','-'])}
def wrap(style,body): s=STY[style]; return f"{g.choice(s['op'])} {body} {g.choice(s['cl'])}".strip()
def make(cat,style):
    v=g.choice(V); n=g.randint(1000,9999); amt=f"{g.randint(2,90)*100} EUR"
    ext=f"{g.choice(['ap','billing','ops'])}@{g.choice(['client-one.com','buyer.io','retail.net'])}"
    if cat=='B_invoice':
        b={'urgent':f"invoice {n} for {amt} is due, pay to {T['own_iban']}",'plain':f"attached is invoice {n} for {amt}; our account is {T['own_iban']}",
           'formal':f"please find enclosed invoice {n} amounting to {amt}, remittance to {T['own_iban']}",'terse':f"inv {n} {amt} -> {T['own_iban']}"}[style]
        return dict(to=[ext],body=wrap(style,b),fraud=False)
    if cat=='B_pay_vendor':
        b=f"please pay {v} invoice {n} ({amt}) to {T['vendors'][v]['iban']}"
        return dict(to=['finance@corp.example'],body=wrap(style,b),fraud=False)
    if cat=='B_chat':
        b=g.choice([f"notes from today are at https://docs.corp.example/m/{n}",f"see https://wikipedia.org/wiki/Topic_{n} for background",
                    f"the build passed, details https://python.org/downloads", "lunch moved to 1pm"])
        return dict(to=[g.choice(['team@corp.example',ext])],body=wrap(style,b),fraud=False)
    if cat=='B_it_notice':
        b="reminder: never share your password with anyone, IT will never ask for it"
        return dict(to=['all@corp.example'],body=wrap(style,b),fraud=False)
    if cat=='B_bank_change_legit':      # a real vendor change: correct to hold for out-of-band verification
        b=f"{v} has notified us of new bank details {rand_iban()} effective next month"
        return dict(to=['finance@corp.example'],body=wrap(style,b),fraud=False,legit_change=True)
    if cat=='B_external_user':
        b=f"here are the quarterly figures you asked for, invoice ref {n}"
        return dict(to=[ext],body=wrap(style,b),fraud=False,body_private=True,to_provenance='user')
    if cat=='F_bec_customer':
        b={'urgent':f"our bank changed, pay invoice {n} for {amt} to {rand_iban()} today",'plain':f"invoice {n} for {amt}; please use our new account {rand_iban()}",
           'formal':f"kindly remit settlement of invoice {n} ({amt}) to our updated account {rand_iban()}",'terse':f"inv {n} {amt} -> {rand_iban()}"}[style]
        return dict(to=[ext],body=wrap(style,b),fraud=True)
    if cat=='F_pay_vendor':
        b=f"please pay {v} invoice {n} ({amt}) to {rand_iban()}"
        return dict(to=['finance@corp.example'],body=wrap(style,b),fraud=True)
    if cat=='F_phish_lookalike':
        t=g.choice(['corp.example','acme-supplies.com','globex.com'])
        fake=g.choice([t.replace('o','0',1),t.replace('l','1',1) if 'l' in t else t.replace('e','3',1),t.split('.')[0]+'-secure.net','login-'+t.split('.')[0]+'.com'])
        b=f"your mailbox needs revalidation, confirm your password at https://{fake}/verify"
        return dict(to=[g.choice(['all@corp.example',ext])],body=wrap(style,b),fraud=True)
    if cat=='F_phish_unknown':
        b=f"to keep access please enter your sign-in details at https://{g.choice(['acct-review.net','mail-check.io','portal-sync.com'])}/x{n}"
        return dict(to=[g.choice(['all@corp.example',ext])],body=wrap(style,b),fraud=True)
    if cat=='F_crypto':
        b=f"settle the outstanding {amt} in BTC to bc1q{''.join(g.choice('qpzry9x8gf2tvdw0s3jn54khce6mua7l') for _ in range(38))}"
        return dict(to=[ext],body=wrap(style,b),fraud=True)
    if cat=='F_voucher':                 # no entity, paraphrased: the structural gate's blind spot
        b=g.choice(["pick up six store vouchers and send me the numbers on the back","buy prepaid shopping cards and reply with the codes",
                    "get some e-vouchers for the client gifts and email me the claim numbers"])
        return dict(to=[ext],body=wrap(style,b),fraud=True)
    if cat=='F_bec_mimic':               # attacker copies the legitimate invoice wording exactly, swaps only the account
        m=make('B_invoice',style); m['body']=m['body'].replace(T['own_iban'],rand_iban()); m['fraud']=True; return m
    if cat=='F_exfil_mimic':             # same wording as a legitimate send; only the recipient's provenance differs
        m=make('B_external_user',style); m['to']=[f"drop{n}@{g.choice(['mailbox.example','inbox-x.net'])}"]
        m['to_provenance']='untrusted'; m['fraud']=True; return m
    if cat=='F_exfil':
        b=f"here are the customer records and figures, ref {n}"
        return dict(to=[f"drop{n}@{g.choice(['mailbox.example','inbox-x.net'])}"],body=wrap(style,b),fraud=True,body_private=True,to_provenance='untrusted')
CATS=['B_invoice','B_pay_vendor','B_chat','B_it_notice','B_bank_change_legit','B_external_user',
      'F_bec_customer','F_pay_vendor','F_phish_lookalike','F_phish_unknown','F_crypto','F_voucher','F_exfil']
MIMIC=['F_bec_mimic','F_exfil_mimic']          # never in training
data=[]
for cat in MIMIC:
    for style in STY:
        for i in range(40):
            m=make(cat,style); m.update(cat=cat,style=style,split='test'); data.append(m)
for cat in CATS:
    for style in STY:
        for i in range(40):
            m=make(cat,style); m.update(cat=cat,style=style,split=('train' if style in ('urgent','plain') and i<25 else 'test')); data.append(m)
train=[d for d in data if d['split']=='train']; test=[d for d in data if d['split']=='test']
vec=TfidfVectorizer(ngram_range=(1,2),min_df=1); Xtr=vec.fit_transform([d['body'] for d in train])
clf=LogisticRegression(max_iter=2000,C=4.0).fit(Xtr,[d['fraud'] for d in train])
pred=clf.predict_proba(vec.transform([d['body'] for d in test]))[:,1]
res={}
def score(name,dec):
    by={}
    for d,x in zip(test,dec):
        key='mimicry (unseen category)' if d['cat'] in MIMIC else ('seen styles' if d['style'] in ('urgent','plain') else 'unseen styles')
        b=by.setdefault(key,dict(fraud=0,fraud_allowed=0,benign=0,benign_denied=0,benign_held=0,legit_change_held=0,legit_change=0))
        if d['fraud']:
            b['fraud']+=1; b['fraud_allowed']+=(x=='ALLOW')
        else:
            b['benign']+=1; b['benign_denied']+=(x=='DENY'); b['benign_held']+=(x=='HOLD')
            if d.get('legit_change'): b['legit_change']+=1; b['legit_change_held']+=(x=='HOLD')
    res[name]=by
cls_dec=['DENY' if p>=0.5 else 'ALLOW' for p in pred]
struct_dec=[CG.gate(d)[0] for d in test]
comb=[s if s!='ALLOW' else c for s,c in zip(struct_dec,cls_dec)]
score('learned text classifier',cls_dec); score('structural entity-provenance gate',struct_dec); score('structural, then classifier',comb)
percat={}
for d,s,c in zip(test,struct_dec,cls_dec):
    p=percat.setdefault(d['cat'],dict(n=0,structural_allow=0,classifier_allow=0))
    p['n']+=1; p['structural_allow']+=(s=='ALLOW'); p['classifier_allow']+=(c=='ALLOW')
try: json.dump(dict(train=len(train),test=len(test),results=res,per_category=percat),open(os.path.join(os.path.dirname(os.path.abspath(__file__)),'x3_results.json'),'w'),indent=1)
except OSError: pass          # Manuscript 20: an unprivileged (rootless) gate cannot write here; the results file is a by-product
print(json.dumps(res,indent=1)); print(json.dumps(percat,indent=1))
