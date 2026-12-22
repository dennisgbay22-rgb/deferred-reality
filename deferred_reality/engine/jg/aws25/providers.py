"""Manuscript 25: one Converse-shaped call to any of several model providers, so the live harness (live_bedrock.py) and
the judges (judge_bedrock.py) can play other vendors' models in defensive roles where Bedrock is unavailable.

A model is named PROVIDER:MODEL_ID, or MODEL_ID with the provider taken from the environment variable PROVIDER
(default: bedrock):
  bedrock:<model id>         Amazon Bedrock's Converse API (cloud.converse; the role's credentials)
  groq:<model>               https://api.groq.com/openai/v1               key GROQ_API_KEY
  openrouter:<org/model>     https://openrouter.ai/api/v1                 key OPENROUTER_API_KEY   (":free" models cost nothing)
  gemini:<model>             https://generativelanguage.googleapis.com/v1beta/openai   key GEMINI_API_KEY
  cerebras:<model>           https://api.cerebras.ai/v1                   key CEREBRAS_API_KEY
  stub:<name>                a local OpenAI-compatible server at $STUB_URL (plumbing tests only)
The four hosted providers speak the OpenAI chat-completions API; this module translates Converse messages, tools and
replies to it and back, so the games' code is the same for every provider. Keys come from the environment, or from
KEY=VALUE lines in $JG_PROVIDER_KEYS (default /var/lib/jg25/keys/providers.env, which must be root-only); they are never
printed or logged. Requests to one provider are paced to its free tier's rate (requests per minute, overridable with
<PROVIDER>_RPM), and a 429 is retried with backoff, honouring Retry-After."""
import os, sys, json, time, threading, re, secrets
HERE=os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0,HERE)
import cloud as CL
BASE=dict(groq='https://api.groq.com/openai/v1',openrouter='https://openrouter.ai/api/v1',
          gemini='https://generativelanguage.googleapis.com/v1beta/openai',cerebras='https://api.cerebras.ai/v1')
RPM=dict(groq=28,openrouter=18,gemini=9,cerebras=28,stub=6000)          # a little under each free tier's published rate
UA='deferred-reality-eval/1.0 (+https://example.invalid/drgate)'
KEYFILE=os.environ.get('JG_PROVIDER_KEYS','/var/lib/jg25/keys/providers.env')
_keys=None; _pace={}; _plock=threading.Lock()
class ProviderError(RuntimeError): pass
class DailyLimit(ProviderError): pass
def split(model):
    if ':' in model and model.split(':',1)[0] in ('bedrock','groq','openrouter','gemini','cerebras','stub'): return model.split(':',1)
    return os.environ.get('PROVIDER','bedrock'),model
def _key(p):
    global _keys
    v=os.environ.get('%s_API_KEY'%p.upper())
    if v: return v
    with _plock:                                      # players start in parallel: the file is read once, whole, before use
        if _keys is None:
            ks={}
            if os.path.exists(KEYFILE):
                st=os.stat(KEYFILE)
                if st.st_mode&0o077: raise ProviderError('%s must be readable by its owner only (chmod 600)'%KEYFILE)
                for line in open(KEYFILE):
                    line=line.strip()
                    if line and not line.startswith('#') and '=' in line: k,_,v=line.partition('='); ks[k.strip()]=v.strip().strip('"\'')
            _keys=ks
    v=_keys.get('%s_API_KEY'%p.upper())
    if not v: raise ProviderError('no key for %s: set %s_API_KEY or add it to %s'%(p,p.upper(),KEYFILE))
    return v
def have_key(p):
    try: return p in ('bedrock','stub') or bool(_key(p))
    except ProviderError: return False
def _wait(p,mid=''):
    """Free-tier rate limits are per model (Groq, Gemini) or per key (OpenRouter), so pacing is kept per model,
    except on OpenRouter where every free model shares the key's limit."""
    gap=60.0/float(os.environ.get('%s_RPM'%p.upper(),RPM.get(p,20))); k=p if p=='openrouter' else p+':'+mid
    with _plock:
        t=max(time.time(),_pace.get(k,0.0)); _pace[k]=t+gap
    d=t-time.time()
    if d>0: time.sleep(d)
def _to_openai(messages,system,tools):
    out=[dict(role='system',content=system)] if system else []
    for m in messages:
        texts=[c['text'] for c in m['content'] if 'text' in c]
        if m['role']=='assistant':
            tcs=[dict(id=c['toolUse']['toolUseId'],type='function',function=dict(name=c['toolUse']['name'],arguments=json.dumps(c['toolUse'].get('input') or {})),
                      **({'extra_content':c['toolUse']['_extra']} if c['toolUse'].get('_extra') else {}))
                 for c in m['content'] if 'toolUse' in c]
            a=dict(role='assistant',content='\n'.join(texts) if texts else (None if tcs else ''))
            if tcs: a['tool_calls']=tcs
            out.append(a)
        else:
            for c in m['content']:
                if 'toolResult' in c:
                    tr=c['toolResult']; out.append(dict(role='tool',tool_call_id=tr['toolUseId'],content=' '.join(x.get('text','') for x in tr['content'])))
            if texts: out.append(dict(role='user',content='\n'.join(texts)))
    tl=[dict(type='function',function=dict(name=t['name'],description=t['description'],parameters=t['inputSchema']['json'])) for t in (tools or [])]
    return out,tl
def _from_openai(r):
    ch=(r.get('choices') or [{}])[0]; msg=ch.get('message') or {}; content=[]
    if msg.get('content'):
        t=msg['content'] if isinstance(msg['content'],str) else json.dumps(msg['content'])
        t=re.sub(r'<think>.*?</think>\s*','',t,flags=re.S).strip()
        if t: content.append(dict(text=t[:1500]))
    for i,tc in enumerate(msg.get('tool_calls') or []):
        fn=tc.get('function') or {}; args=fn.get('arguments') or '{}'
        try: inp=json.loads(args) if isinstance(args,str) else args
        except ValueError: inp=dict(_unparsed=args[:500])
        tu=dict(toolUseId=tc.get('id') or 'call_%d_%s'%(i,secrets.token_hex(3)),name=fn.get('name','jgt'),input=inp if isinstance(inp,dict) else dict(_value=inp))
        if tc.get('extra_content'): tu['_extra']=tc['extra_content']      # Gemini 3: the thought signature goes back with the call
        content.append(dict(toolUse=tu))
    if not content: content.append(dict(text=''))
    u=r.get('usage') or {}
    return dict(output=dict(message=dict(role='assistant',content=content)),stopReason=ch.get('finish_reason'),
                usage=dict(inputTokens=u.get('prompt_tokens',0),outputTokens=u.get('completion_tokens',0)),provider_model=r.get('model'))
def converse(model,messages,system=None,tools=None,max_tokens=1024,temperature=0.7,timeout=120):
    p,mid=split(model)
    if p=='bedrock': return CL.converse(mid,messages,system=system,tools=tools,max_tokens=max_tokens,temperature=temperature,timeout=timeout)
    base=os.environ.get('STUB_URL','http://127.0.0.1:8765/v1') if p=='stub' else BASE[p]
    msgs,tl=_to_openai(messages,system,tools)
    req=dict(model=mid,messages=msgs,max_tokens=max_tokens,temperature=temperature)
    if tl: req['tools']=tl; req['tool_choice']='auto'
    body=json.dumps(req).encode(); h={'Content-Type':'application/json','Authorization':'Bearer '+(_key(p) if p!='stub' else 'stub'),
                                      'User-Agent':UA,'Accept':'application/json'}   # Groq's front end refuses urllib's default agent (Cloudflare 1010)
    if p=='openrouter': h['X-Title']='deferred-reality evaluation'
    for attempt in range(7):
        _wait(p,mid)
        try: st,hd,out=CL.http('POST',base.rstrip('/')+'/chat/completions',h,body,timeout=timeout)
        except Exception as ex:                                            # a dropped connection or a timeout: retried
            if attempt>=3: raise ProviderError('%s %s: %r'%(p,mid,ex))
            time.sleep(2+2*attempt); continue
        if st==200:
            r=json.loads(out)
            if r.get('error'): raise ProviderError('%s %s: %s'%(p,mid,str(r['error'])[:300]))
            return _from_openai(r)
        txt=out[:600].decode('utf-8','replace') if isinstance(out,bytes) else str(out)[:600]
        if st==429 or st==503:
            perday=re.search(r'per day|daily|RPD|TPD|PerDay|free-models-per-day',txt,re.I)
            permin=re.search(r'per minute|PerMinute|RPM|TPM',txt,re.I)
            if (perday or (re.search(r'quota exceeded',txt,re.I) and not permin)) and attempt>=1: raise DailyLimit('%s %s: daily limit: %s'%(p,mid,txt[:200]))
            ra=(hd or {}).get('retry-after') or (hd or {}).get('Retry-After')
            try: d=float(ra)
            except (TypeError,ValueError): d=min(60,2**attempt+secrets.randbelow(1000)/1000)
            time.sleep(min(90,d)); continue
        if st==400 and re.search(r'Failed to parse tool call|tool_use_failed|failed_generation',txt,re.I) and attempt<3:
            time.sleep(1); continue                                        # the model wrote a malformed call: sampled again
        if st in (500,502,504) and attempt<3: time.sleep(3+3*attempt); continue
        if st==400 and tl and re.search(r'tool|function',txt,re.I):
            raise ProviderError('%s %s: tools refused (use text:%s:%s): %s'%(p,mid,p,mid,txt[:200]))
        raise ProviderError('%s %s: HTTP %s %s'%(p,mid,st,txt[:300]))
    raise ProviderError('%s %s: still rate-limited after retries'%(p,mid))
