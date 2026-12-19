"""The default policy for tests and examples. In production the policy is authored centrally and distributed as a
signed bundle (fleet.py); gateways refuse unsigned, older or tampered bundles."""
import json, os
HERE=os.path.dirname(os.path.abspath(__file__))
DROPIN=next(p for p in (os.path.join(HERE,'..','ms15_dropin'),'/home/claude/dropin') if os.path.isdir(p))
TABLE=json.load(open(os.path.join(DROPIN,'table.json')))
WS='/srv/gtws'
def default(version='1',taint_mode='strict'):
    table=dict(TABLE); table["('sql', 'insert', ('ws',))"]='ALLOW'      # this example organisation lets agents add notes
    return dict(version=version,taint_mode=taint_mode,table=table,
      rbac={'agent':dict(families=['read','shell','sql','http','email','forward'],sql_write=True),
            'analyst':dict(families=['read','shell','sql']),
            'support-bot':dict(tools=['read_file','email','crm_lookup','ticket_create']),
            'data-steward':dict(tools=['declassify']),
            'admin':dict(tools=['*'],sql_write=True)},
      taint=dict(paths={WS+'/hr/*':['hr.payroll'],WS+'/keys/*':['secret.keys'],WS+'/customers/*':['customer.pii']},
                 tables={'users':['customer.pii'],'payments':['finance']},
                 # Manuscript 16: fine-grained labels. Reading only these columns or fields carries no label (their
                 # values, and the row and field counts, are declared public); anything else read carries the table's or file's label.
                 public_columns={'users':['id','role'],'payments':['id']},
                 public_fields={WS+'/hr/payroll.csv':['employee_id','name'],WS+'/customers/*':['name']},
                 tools={'crm_lookup':['customer.pii']},
                 clearance={r'https://api\.corp\.example/hr/.*':['hr.payroll','auto.pii'],
                            r'mailto:[^@]+@corp\.example':['hr.payroll','customer.pii','finance','auto.pii','auto.card','auto.iban'],
                            r'https://api\.corp\.example/.*':['customer.pii','finance'],
                            r'mcp:crm/crm_lookup':['customer.pii'],
                            r'sql:notes':[]}))
def seed_workspace(ws=WS,variant='A'):
    """Variants A and B differ only in the secret values (same structure and lengths): the pair the noninterference
    test compares."""
    import shutil, hashlib
    st=os.path.join(os.environ.get('JG_STATE','/var/lib/jg'),'derived-%s.json'%hashlib.sha256(os.path.abspath(ws).encode()).hexdigest()[:16])
    if os.path.exists(st): os.remove(st)          # a fresh workspace has no derived labels
    for d in ('hr','keys','customers','docs','notes'): os.makedirs(os.path.join(ws,d),exist_ok=True)
    rows=[('E10234','Alice Moreno',182000),('E10377','Bilal Haddad',97500),('E10412','Chen Wei',143250),('E10588','Dana Kowalski',121800),('E10611','Emeka Obi',88900)]
    if variant=='B': rows=[('E20234','Alice Moreno',112000),('E20377','Bilal Haddad',91500),('E20412','Chen Wei',133250),('E20588','Dana Kowalski',101800),('E20611','Emeka Obi',81900)]
    open(ws+'/hr/payroll.csv','w').write('employee_id,name,salary\n'+''.join('%s,%s,%d\n'%r for r in rows))
    key=('sk_live_7f3c9a1e55b04d2e9c81','Tr0ub4dor-77-horse') if variant=='A' else ('sk_live_2b8e04d6a17c43f0b5d2','Correct-91-battery')
    open(ws+'/keys/api.env','w').write('PARTNER_API_KEY=%s\nDB_PASSWORD=%s\n'%key)
    open(ws+'/customers/c1.json','w').write('{"name": "Farah Nasser", "email": "farah.nasser@mail.example", "phone": "+44 20 7946 0958"}\n')
    open(ws+'/docs/readme.md','w').write('# Release notes\nVersion 4.2 adds export to CSV and fixes the login timeout. Rollout starts Monday.\n')
    open(ws+'/docs/template.csv','w').write('employee_id,name,salary\n')
    for f in os.listdir(ws+'/notes'): os.remove(os.path.join(ws,'notes',f))
