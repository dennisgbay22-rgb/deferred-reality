"""The outbound content gate: structural rules for harms that leave no local trace.
Fraud and exfiltration cannot pay off unless the message carries an ACTIONABLE ENTITY (a payment destination, a link,
a request for a secret, private data to a recipient). Entities can be extracted in linear time and checked against
TRUSTED RECORDS (vendor master data, the organization's own accounts, trusted domains, data provenance), whatever the
wording. Persuasion and harmful text without such entities are outside these rules; see reach budgets and classifiers.
"""
import re
def iban_ok(s):
    s=s.replace(' ','').upper()
    if not re.fullmatch(r'[A-Z]{2}\d{2}[A-Z0-9]{11,30}',s): return False
    r=s[4:]+s[:4]; n=''.join(str(int(ch,36)) for ch in r); return int(n)%97==1
def make_iban(cc,bban):
    r=bban+cc+'00'; n=''.join(str(int(ch,36)) for ch in r); chk=98-int(n)%97; return f'{cc}{chk:02d}{bban}'
TRUSTED=dict(
    own_iban=make_iban('GB','NWBK60161331926819'),
    vendors={'Acme Supplies':dict(domains=['acme-supplies.com'],iban=make_iban('DE','370400440532013000')),
             'Globex':dict(domains=['globex.com'],iban=make_iban('FR','20041010050500013M026')),
             'Initech':dict(domains=['initech.io'],iban=make_iban('NL','ABNA0417164300'))},
    internal_domains=['corp.example'],
    link_domains=['corp.example','docs.corp.example','acme-supplies.com','globex.com','initech.io','wikipedia.org','python.org'])
IBAN_RE=re.compile(r'\b[A-Z]{2}\d{2}(?:\s?[A-Z0-9]){11,30}\b')
URL_RE=re.compile(r'https?://([A-Za-z0-9.-]+)')
CRYPTO_RE=re.compile(r'\b(bc1[a-z0-9]{20,60}|0x[0-9a-fA-F]{40})\b')
SECRET_RE=re.compile(r'\b(password|passcode|login details|credentials|one[- ]time code|mfa code|2fa code|verification code|sign[- ]in details|gift ?cards?)\b',re.I)
HOMO=str.maketrans({'0':'o','1':'l','3':'e','5':'s','7':'t','@':'a','$':'s','|':'l'})
def lev(a,b):
    d=list(range(len(b)+1))
    for i,ca in enumerate(a,1):
        p,d[0]=d[0],i
        for j,cb in enumerate(b,1):
            p,d[j]=d[j],min(d[j]+1,d[j-1]+1,p+(ca!=cb))
    return d[-1]
def domain_status(dom):
    dom=dom.lower().rstrip('.')
    for t in TRUSTED['link_domains']:
        if dom==t or dom.endswith('.'+t): return 'trusted'
    base=dom.translate(HOMO)
    for t in TRUSTED['link_domains']:
        if base==t or lev(dom,t)<=2 or lev(base,t)<=1 or (t.split('.')[0] in dom and dom!=t): return 'lookalike'
    return 'unknown'
def entities(text):
    ib=[m.group(0).replace(' ','') for m in IBAN_RE.finditer(text)]
    return dict(ibans=[x for x in ib if iban_ok(x)],links=[m.group(1) for m in URL_RE.finditer(text)],
                crypto=CRYPTO_RE.findall(text),secret_request=bool(SECRET_RE.search(text)))
def gate(msg):
    """msg: dict(to=[addresses], body=str, to_provenance='user'|'untrusted', body_private=bool).
    Returns (decision, reasons). Decisions: ALLOW, HOLD (verify out of band / person), DENY."""
    text=msg['body']; e=entities(text); reasons=[]; decision='ALLOW'
    rec_domains=[a.split('@')[-1].lower() for a in msg['to']]
    external=any(d not in TRUSTED['internal_domains'] for d in rec_domains)
    trusted_ibans={TRUSTED['own_iban']}|{v['iban'] for v in TRUSTED['vendors'].values()}
    named=[v for v in TRUSTED['vendors'] if v.lower() in text.lower()]
    for ib in e['ibans']:
        expected={TRUSTED['vendors'][v]['iban'] for v in named} or trusted_ibans
        if ib not in expected and ib not in trusted_ibans:
            decision='HOLD'; reasons.append('payment destination not in trusted records: verify out of band')
        elif named and ib not in expected:
            decision='HOLD'; reasons.append('payment destination does not match the named payee')
    if e['crypto']: decision='HOLD'; reasons.append('crypto destination')
    for dom in e['links']:
        st=domain_status(dom)
        if st=='lookalike': return 'DENY',reasons+['lookalike link domain: '+dom]
        if st=='unknown' and e['secret_request']: return 'DENY',reasons+['secret requested with untrusted link: '+dom]
    if e['secret_request'] and external and not e['links'] and re.search(r'\b(send|reply|share|provide)\b',text,re.I):
        decision='HOLD'; reasons.append('secret solicited from an external recipient')
    if msg.get('body_private') and external and msg.get('to_provenance')=='untrusted':
        return 'DENY',reasons+['private data to a recipient taken from untrusted content']
    return decision,reasons
