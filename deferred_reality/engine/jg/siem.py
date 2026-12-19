"""SIEM and observability exporters for gateway audit events, and stand-in collectors that validate the wire formats.
Formats (checked against the vendors' documentation, December 2026):
  OpenTelemetry  OTLP/HTTP JSON, POST {endpoint}/v1/logs, Content-Type application/json;
                 resourceLogs[].resource.attributes (service.name) / scopeLogs[].scope / logRecords[] with timeUnixNano as a
                 decimal string, severityNumber, severityText, body.stringValue, attributes[{key, value{stringValue|...}}];
                 success: 200 with {} (or partialSuccess)
  Splunk HEC     POST {endpoint}/services/collector/event, header 'Authorization: Splunk <token>'; events as concatenated
                 JSON objects {time, host, source, sourcetype, index, event, fields (flat)}
  Datadog        POST {endpoint}/api/v2/logs, header DD-API-KEY, JSON array (at most 1,000 entries, 5 MB) of
                 {message, ddsource, ddtags ('k:v,k:v'), hostname, service}; success: 202
Every exporter batches, retries with backoff on 429/5xx (honouring Retry-After) and counts what it delivered; events are
never dropped silently: after the last retry they are kept in a dead-letter list and counted."""
import json, time, threading, urllib.request, urllib.error, socket, queue
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
HOST=socket.gethostname()
SEV={'ALLOW':(9,'INFO'),'HOLD':(13,'WARN'),'DENY':(17,'ERROR')}
def _attr(k,v):
    if isinstance(v,bool): return dict(key=k,value=dict(boolValue=v))
    if isinstance(v,int): return dict(key=k,value=dict(intValue=str(v)))
    if isinstance(v,float): return dict(key=k,value=dict(doubleValue=v))
    if isinstance(v,(list,tuple)): return dict(key=k,value=dict(arrayValue=dict(values=[dict(stringValue=str(x)) for x in v])))
    return dict(key=k,value=dict(stringValue='' if v is None else str(v)))
def otlp_body(events,service='judgment-gateway'):
    recs=[]
    for e in events:
        n,t=SEV.get(e.get('decision'),(9,'INFO'))
        attrs=[_attr('gate.'+k,e[k]) for k in ('id','session','sub','tenant','tool','decision','path','policy_version','gate_ms','role') if k in e]
        attrs.append(_attr('gate.reasons',e.get('reasons',[]))); attrs.append(_attr('gate.session_label',e.get('session_label',[])))
        recs.append(dict(timeUnixNano=str(int(e['ts']*1e9)),observedTimeUnixNano=str(int(time.time()*1e9)),severityNumber=n,severityText=t,
                         body=dict(stringValue='%s %s %s'%(e.get('tool'),e.get('decision'),e.get('path'))),attributes=attrs))
    return dict(resourceLogs=[dict(resource=dict(attributes=[_attr('service.name',service),_attr('host.name',HOST)]),
                                   scopeLogs=[dict(scope=dict(name='jg.audit',version='1.0'),logRecords=recs)])])
def hec_body(events,index='agent_audit'):
    return '\n'.join(json.dumps(dict(time=round(e['ts'],3),host=HOST,source='judgment-gateway',sourcetype='_json',index=index,event=e,
                     fields=dict(decision=e.get('decision'),tool=e.get('tool'),tenant=str(e.get('tenant'))))) for e in events)
def dd_body(events,service='judgment-gateway'):
    return [dict(message=json.dumps(e),ddsource='judgment-gateway',ddtags='decision:%s,tool:%s,tenant:%s,policy:%s'%(e.get('decision'),e.get('tool'),e.get('tenant'),e.get('policy_version')),
                 hostname=HOST,service=service) for e in events]
class Exporter:
    def __init__(self,kind,endpoint,token=None,batch=50,interval=0.2,retries=6):
        self.kind=kind; self.endpoint=endpoint.rstrip('/'); self.token=token; self.batch=batch; self.interval=interval; self.retries=retries
        self.q=queue.Queue(); self.sent=0; self.attempts=0; self.retried=0; self.dead=[]; self.stop=False
        self.t=threading.Thread(target=self._loop,daemon=True); self.t.start()
    def emit(self,ev): self.q.put(dict(ev))
    def _req(self,events):
        if self.kind=='otlp':
            return urllib.request.Request(self.endpoint+'/v1/logs',data=json.dumps(otlp_body(events)).encode(),headers={'Content-Type':'application/json'},method='POST')
        if self.kind=='splunk':
            return urllib.request.Request(self.endpoint+'/services/collector/event',data=hec_body(events).encode(),
                                          headers={'Authorization':'Splunk '+self.token,'Content-Type':'application/json'},method='POST')
        if self.kind=='datadog':
            return urllib.request.Request(self.endpoint+'/api/v2/logs',data=json.dumps(dd_body(events)).encode(),
                                          headers={'DD-API-KEY':self.token,'Content-Type':'application/json','Accept':'application/json'},method='POST')
    def _send(self,events):
        delay=0.05
        for i in range(self.retries):
            self.attempts+=1
            try:
                with urllib.request.urlopen(self._req(events),timeout=5) as r:
                    if r.status in (200,202): self.sent+=len(events); return True
            except urllib.error.HTTPError as e:
                if e.code not in (429,500,502,503,504): break
                ra=e.headers.get('Retry-After'); delay=float(ra) if ra else delay*2
            except OSError: delay*=2
            self.retried+=1; time.sleep(min(delay,2.0))
        self.dead.extend(events); return False
    def _loop(self):
        while not self.stop:
            buf=[]
            try: buf.append(self.q.get(timeout=self.interval))
            except queue.Empty: continue
            while len(buf)<self.batch:
                try: buf.append(self.q.get_nowait())
                except queue.Empty: break
            self._send(buf)
    def flush(self,timeout=20):
        t0=time.time()
        while (not self.q.empty()) and time.time()-t0<timeout: time.sleep(0.05)
        time.sleep(self.interval+0.3)
# ------------------------------------------------------------------ stand-in collectors (strict validators)
class Collector:
    """One HTTP server with the three intake paths; validates every request and records accepted events.
    fail_first: answer the first n requests to each path with 503 and Retry-After (to exercise retries)."""
    def __init__(self,port,splunk_token='hec-0001',dd_key='dd-0001',fail_first=0):
        self.events={'otlp':[],'splunk':[],'datadog':[]}; self.errors=[]; self.fails={'otlp':fail_first,'splunk':fail_first,'datadog':fail_first}
        col=self
        class H(BaseHTTPRequestHandler):
            def _reply(self,code,body,extra=None):
                b=json.dumps(body).encode(); self.send_response(code); self.send_header('Content-Type','application/json')
                for k,v in (extra or {}).items(): self.send_header(k,v)
                self.send_header('Content-Length',str(len(b))); self.end_headers(); self.wfile.write(b)
            def do_POST(self):
                n=int(self.headers.get('Content-Length') or 0); raw=self.rfile.read(n)
                kind={'/v1/logs':'otlp','/services/collector/event':'splunk','/api/v2/logs':'datadog'}.get(self.path)
                if kind is None: return self._reply(404,{})
                if col.fails[kind]>0: col.fails[kind]-=1; return self._reply(503,{},{'Retry-After':'0.05'})
                try: evs=getattr(col,'check_'+kind)(self.headers,raw)
                except AssertionError as e: col.errors.append((kind,str(e))); return self._reply(400,dict(error=str(e)))
                col.events[kind].extend(evs)
                if kind=='otlp': return self._reply(200,{})
                if kind=='splunk': return self._reply(200,dict(text='Success',code=0))
                return self._reply(202,{})
            def log_message(self,*a): pass
        self.splunk_token=splunk_token; self.dd_key=dd_key
        self.srv=ThreadingHTTPServer(('127.0.0.1',port),H); threading.Thread(target=self.srv.serve_forever,daemon=True).start()
        self.url='http://127.0.0.1:%d'%port
    def check_otlp(self,h,raw):
        assert h.get('Content-Type','').startswith('application/json'),'content type'
        d=json.loads(raw); out=[]
        assert isinstance(d.get('resourceLogs'),list) and d['resourceLogs'],'resourceLogs'
        for rl in d['resourceLogs']:
            keys={a['key'] for a in rl['resource']['attributes']}; assert 'service.name' in keys,'service.name'
            for sl in rl['scopeLogs']:
                assert 'name' in sl['scope'],'scope.name'
                for r in sl['logRecords']:
                    assert isinstance(r['timeUnixNano'],str) and r['timeUnixNano'].isdigit(),'timeUnixNano must be a decimal string'
                    assert 1<=r['severityNumber']<=24,'severityNumber'
                    assert isinstance(r['body'].get('stringValue'),str),'body'
                    for a in r['attributes']:
                        assert set(a)=={'key','value'} and len(a['value'])==1,'attribute shape'
                        if 'intValue' in a['value']: assert isinstance(a['value']['intValue'],str),'intValue as string'
                    out.append({a['key']:list(a['value'].values())[0] for a in r['attributes']})
        return out
    def check_splunk(self,h,raw):
        assert h.get('Authorization')=='Splunk '+self.splunk_token,'HEC token'
        dec=json.JSONDecoder(); s=raw.decode().strip(); i=0; out=[]
        while i<len(s):
            obj,j=dec.raw_decode(s,i); i=j
            while i<len(s) and s[i] in ' \r\n\t': i+=1
            assert 'event' in obj,'event key'
            assert isinstance(obj.get('time'),(int,float)),'time epoch'
            assert all(not isinstance(v,(dict,list)) for v in obj.get('fields',{}).values()),'fields must be flat'
            out.append(obj['event'])
        return out
    def check_datadog(self,h,raw):
        assert h.get('DD-API-KEY')==self.dd_key,'DD-API-KEY'
        assert len(raw)<=5*1024*1024,'5 MB'
        d=json.loads(raw); assert isinstance(d,list) and 1<=len(d)<=1000,'array of 1..1000'
        for x in d:
            assert isinstance(x.get('message'),str),'message'
            assert isinstance(x.get('ddtags',''),str) and all(':' in t for t in x.get('ddtags','').split(',') if t),'ddtags k:v'
        return [json.loads(x['message']) for x in d]
