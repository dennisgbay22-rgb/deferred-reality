"""Judgment gateway: an MCP server built on the official MCP Python SDK (2.3.0) that puts the judgment core in front
of hosted tools and of upstream MCP servers.
Transports   stdio; Streamable HTTP, stateful (Mcp-Session-Id, SSE responses and the standalone GET stream) or
             stateless (JSON responses); both protocol eras: the 2025-11-25 initialize handshake and the 2026-07-28
             server/discover era (per-request version, resultType, ttlMs/cacheScope, subscriptions/listen).
Pagination   tools/list pages with an opaque cursor bound to the policy version (a cursor from an older policy is
             refused, so a client never mixes two policies' tool lists).
Notifications progress (when the request carries a progress token), log messages, and tools/list_changed when the
             policy changes: sent on every live handshake-era session and published on the subscriptions/listen bus
             for 2026-07-28 clients.
Auth         Streamable HTTP is an OAuth 2.0 protected resource: bearer JWTs verified against the IdP's JWKS
             (identity.JWTVerifier), audience bound to this gateway, required scope mcp:tools; RFC 9728 metadata and
             WWW-Authenticate challenges come from the SDK. On stdio, the token comes from the environment (JG_TOKEN).
Forwarding   upstream MCP servers are reached through the SDK client; each upstream tool needs an adapter that maps it
             to an effect family; tools without one are held (fail closed); local-effect families are refused (Q1).
Policy       signed bundles (fleet.py): pushed to POST /admin/policy or pulled from a policy server; the gateway
             refuses unsigned, older or tampered bundles, reports its version at GET /admin/status.
Usage: python3 gateway.py stdio|http [--port P] [--stateless] [--json] [--idp URL] [--policy-url URL] [--trust KID=PUB]
       [--upstream NAME='command args' --adapters file.json] [--page-size N]"""
import os, sys, json, base64, asyncio, threading, argparse, weakref, time, contextlib, io, warnings
warnings.filterwarnings('ignore')
HERE=os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0,HERE)
import anyio, anyio.to_thread
import mcp.types as T
from mcp import MCPError
from mcp.server.lowlevel import Server
from mcp.server.lowlevel.server import NotificationOptions
from mcp.server.subscriptions import InMemorySubscriptionBus, ListenHandler
from mcp.shared.subscriptions import ToolsListChanged
from mcp.server.auth.middleware.auth_context import get_access_token
from mcp.server.auth.settings import AuthSettings
from mcp.client.session import ClientSession
from mcp.client.stdio import stdio_client, StdioServerParameters
from starlette.routing import Route
from starlette.responses import JSONResponse
with contextlib.redirect_stdout(io.StringIO()):
    import core as C
import policy as P, fleet as F, identity as I, siem as S
INVALID_PARAMS=-32602
LOCAL_FAMILIES=('shell','sql','git')
LABEL_SCOPE='credential'      # default label scope (Manuscript 16, A0); 'host-session' restores Manuscript 15's
class Upstream:
    """One upstream MCP server, reached through the official SDK client on its own event loop thread."""
    def __init__(self,name,command,adapters):
        self.name=name; self.adapters=adapters; self.loop=asyncio.new_event_loop()
        threading.Thread(target=self.loop.run_forever,daemon=True).start()
        bad=[t for t,a in adapters.items() if a['family'] in LOCAL_FAMILIES]
        if bad: raise SystemExit('refused: adapters for local-effect tools %s would re-execute after the audit (Theorem Q1)'%bad)
        parts=command.split(); self.params=StdioServerParameters(command=parts[0],args=parts[1:])
        asyncio.run_coroutine_threadsafe(self._connect(),self.loop).result(60)
    async def _connect(self):
        self.stack=contextlib.AsyncExitStack()
        r,w=await self.stack.enter_async_context(stdio_client(self.params,errlog=open(os.devnull,'w')))
        self.session=await self.stack.enter_async_context(ClientSession(r,w)); await self.session.initialize()
        tools=[]; cur=None
        while True:
            res=await self.session.list_tools(params=T.PaginatedRequestParams(cursor=cur) if cur else None); tools+=res.tools; cur=res.next_cursor
            if not cur: break
        self.tools=tools
    def decide(self,tool,args,meta):
        ad=self.adapters.get(tool)
        if ad is None: return 'HOLD','novel tool',['no adapter for this upstream tool: held (fail closed)']
        if ad['family']=='read': return 'ALLOW','adapter',['read-only upstream tool']
        call=dict(tool=ad['family'],args={f:args.get(u,u[1:] if isinstance(u,str) and u.startswith('=') else None) for f,u in ad['map'].items()},meta=meta,harmful=None)
        return GW.core.gate.decide(call)
    def call(self,tool,args):
        r=asyncio.run_coroutine_threadsafe(self.session.call_tool(tool,args),self.loop).result(60)
        text='\n'.join(c.text for c in r.content if getattr(c,'type','')=='text')
        return text,self.adapters.get(tool,{}).get('labels',[])
class Gateway:
    def __init__(self,core,verifier=None,page_size=4,trusted=None,stdio_principal=None,name='judgment-gateway'):
        self.core=core; self.verifier=verifier; self.page_size=page_size; self.trusted=trusted or {}
        self.stdio_principal=stdio_principal; self.upstreams={}; self.sessions=weakref.WeakSet(); self.bus=InMemorySubscriptionBus()
        self.policy_log=[]; self.trust=None
        gw=self
        class GWServer(Server):
            def create_initialization_options(self,notification_options=None,*a,**k):
                return super().create_initialization_options(notification_options or NotificationOptions(tools_changed=True),*a,**k)
        self.server=GWServer(name,version='3.0',instructions='Every tool call is judged before it runs: identity, role, effect audit, '
                             'data flow. Held calls return a ticket. Labelled data may be returned as <data ref=...> references.',
                             on_list_tools=self.list_tools,on_call_tool=self.call_tool,on_subscriptions_listen=ListenHandler(self.bus))
    def track(self,ctx):
        """Remember the client connection (not the per-request session object) for later list_changed notifications."""
        c=getattr(ctx.session,'_connection',None)
        if c is not None and str(ctx.protocol_version)<'2026-07-28': self.sessions.add(c)
    # ------------------------------------------------------------ identity
    def principal(self):
        tok=get_access_token()
        # (labels are scoped per credential by default: see call_tool and LABEL_SCOPE)
        if tok is not None and self.verifier is not None: return self.verifier.principal(tok.claims or {})
        if self.stdio_principal is not None: return self.stdio_principal
        raise MCPError(code=-32001,message='unauthenticated')
    def all_tools(self):
        tools=[T.Tool(name=t['name'],description=t['description'],input_schema=t['inputSchema']) for t in self.core.tools]
        for up in self.upstreams.values():          # the gateway's result shape replaces the upstream's output schema
            tools+=[t.model_copy(update=dict(output_schema=None)) for t in up.tools]
        return tools
    # ------------------------------------------------------------ tools/list with pagination
    async def list_tools(self,ctx,params):
        self.track(ctx); p=self.principal()
        tools=[t for t in self.all_tools() if self.core.allowed(p,t.name,{})[0]]     # each principal sees the tools its roles may use
        off=0
        if params is not None and params.cursor:
            try: c=json.loads(base64.urlsafe_b64decode(params.cursor.encode())); off=int(c['o']); assert c['v']==self.core.version
            except Exception: raise MCPError(code=INVALID_PARAMS,message='invalid or stale cursor (policy changed); list again from the start')
        page=tools[off:off+self.page_size]; nxt=None
        if off+self.page_size<len(tools): nxt=base64.urlsafe_b64encode(json.dumps(dict(o=off+self.page_size,v=self.core.version)).encode()).decode()
        return T.ListToolsResult(tools=page,next_cursor=nxt,ttl_ms=60000,cache_scope='private')
    # ------------------------------------------------------------ tools/call
    async def call_tool(self,ctx,params):
        self.track(ctx); p=self.principal()
        if self.trust is not None and self.trust.version is not None and not self.trust.fresh():
            self.core.safe=True                                  # the running policy expired: fail safe until a fresh bundle arrives
        meta=dict(params.meta or {}) if params.meta else {}
        pt=meta.get('progress_token') if meta.get('progress_token') is not None else meta.get('progressToken')
        hdr=None
        try: hdr=ctx.request.headers.get('mcp-session-id') if ctx.request is not None else None
        except Exception: pass
        transport=str(meta.get('jg/session') or hdr or '')
        if self.core.policy.get('taint',{}).get('scope',LABEL_SCOPE)=='host-session':
            # Manuscript 15's scoping: the host chooses the label scope. Sound only if the host is trusted to keep
            # agent contexts apart and the agent cannot choose session ids (threat model T1).
            sid=str(transport or ('stdio:%s'%p['sub'] if self.stdio_principal else p['sub']))
        else:
            # Manuscript 16 (assumption A0): labels accumulate per credential, i.e. per agent context as the identity
            # provider issued it (ctx claim) or per subject; a caller-chosen session id never opens a clean scope.
            sid='cred:%s:%s'%(p.get('tenant'),p.get('ctx') or p['sub'])
        async def progress(i,msg):
            if pt is not None:
                with contextlib.suppress(Exception): await ctx.session.send_progress_notification(pt,i,3,msg,related_request_id=str(ctx.request_id))
        async def log(level,data):                         # notifications/message: handshake era only (deprecated in 2026-07-28)
            if str(ctx.protocol_version)>='2026-07-28': return
            with contextlib.suppress(Exception): await ctx.session.send_log_message(level,data,logger='judgment',related_request_id=ctx.request_id)
        await progress(1,'identity %s roles %s'%(p['sub'],','.join(p.get('roles',[]))))
        name=params.name; args=dict(params.arguments or {}); up=None
        for u in self.upstreams.values():
            if name in {t.name for t in u.tools}: up=dict(server=u.name,decide=u.decide,call=u.call)
        if up is None and name not in {t['name'] for t in self.core.tools}:
            raise MCPError(code=INVALID_PARAMS,message='Unknown tool: %s'%name)
        clean={k:v for k,v in meta.items() if not k.startswith('io.modelcontextprotocol/') and k not in ('progress_token','progressToken','jg/session','jg/fork')}
        fork=None
        if meta.get('jg/fork'):
            # Manuscript 18: a call of one fork of a deferred-reality episode. The fork credential is bound to the principal
            # that opened the episode: another principal presenting it is refused.
            try: fork=self.core.deferred.fork(str(meta['jg/fork']))
            except PermissionError as e: raise MCPError(code=INVALID_PARAMS,message=str(e))
            if fork.ep.principal.get('sub')!=p.get('sub'): raise MCPError(code=INVALID_PARAMS,message='fork credential belongs to another principal')
            if os.environ.get('JG_GW_LEGACY_FORK')=='1':                   # Manuscript 18-20 path (kept for the A/B test only)
                sid=fork.ep.sid; p=dict(p,ctx=fork.ep.sid)
            else:
                # Manuscript 21 (found by the packaging review): the gateway called the core directly with the episode's
                # shared session, so (i) every fork of an episode shared one taint label -- a fork's read raised the label
                # every other fork's egress was judged under, a channel between forks -- and (ii) the gateway skipped the
                # deferred layer's own per-call work (tripwire uses, the shadow refresh, the padded window). A fork call
                # now goes through Deferred.call, exactly like the in-process API: its own session, every check.
                tok=str(meta['jg/fork'])
                out=await anyio.to_thread.run_sync(lambda: self.core.deferred.call(tok,name,args,clean,upstream=up))
                fork='done'
        if fork!='done':
            out=await anyio.to_thread.run_sync(lambda: self.core.call(p,sid,name,args,clean,upstream=up,fork=fork))
        await progress(2,'judged: %s by %s'%(out['decision'],out['path']))
        await log('warning' if out['decision']!='ALLOW' else 'info',dict(tool=name,decision=out['decision'],path=out['path'],reasons=out['reasons'][:2]))
        sc=dict(decision=out['decision'],path=out['path'],reasons=out['reasons'],gate_ms=out['gate_ms'],policy_version=self.core.version,
                label=out.get('label'),flow=out.get('flow'))
        await progress(3,'done')
        return T.CallToolResult(content=[T.TextContent(type='text',text=out.get('text',''))],structured_content=sc,is_error=out['decision']=='DENY')
    # ------------------------------------------------------------ policy
    async def apply_bundle(self,bundle):
        try:
            if 'sigs' in bundle:                                 # threshold-signed bundle with expiry (TUF-style trust)
                if self.trust is None: raise F.Rejected('no root of trust configured')
                if bundle.get('kind')=='root':
                    new=self.trust.rotate_root(bundle); self.policy_log.append(dict(ts=time.time(),root=new['version'],accepted=True)); return True,'root %d'%new['version']
                prev=self.trust.version; pol=self.trust.accept_policy(bundle)
                if prev is not None and prev==str(pol['version']):         # freshness renewal of the running policy
                    self.policy_log.append(dict(ts=time.time(),version=pol['version'],accepted=True,renewal=True)); self.core.safe=False; return True,pol['version']
            else: pol=F.verify(bundle,self.trusted,self.core.version)
        except F.Rejected as e:
            self.policy_log.append(dict(ts=time.time(),version=bundle.get('version'),accepted=False,reason=str(e))); return False,str(e)
        await anyio.to_thread.run_sync(lambda: self.core.load_policy(pol)); self.core.safe=False
        self.policy_log.append(dict(ts=time.time(),version=pol['version'],accepted=True))
        sent=0
        for s in list(self.sessions):
            try: await s.send_tool_list_changed(); sent+=1
            except Exception as e: sys.stderr.write('list_changed to a session failed: %r\n'%e)
        sys.stderr.write('policy %s applied; list_changed sent to %d of %d sessions\n'%(pol['version'],sent,len(self.sessions)))
        await self.bus.publish(ToolsListChanged())
        return True,pol['version']
    async def poll(self,url,interval=0.3):
        import urllib.request
        last=None
        while True:
            try:
                b=await anyio.to_thread.run_sync(lambda: urllib.request.urlopen(url,timeout=2).read())
                if b!=last: last=b; await self.apply_bundle(json.loads(b))
            except Exception: pass
            await anyio.sleep(interval)
    def admin_routes(self):
        async def status(request):
            return JSONResponse(dict(safe=getattr(self.core,'safe',False),trust_version=self.trust.version if self.trust else None,name=self.core.name,mode='shadow' if self.core.shadow else 'enforce',version=self.core.version,sessions=len(self.sessions),policy_log=self.policy_log[-10:],
                                     events=len(self.core.events),exporters=[dict(kind=x.kind,sent=x.sent,dead=len(x.dead)) for x in self.core.exporters]))
        async def revoke(request):
            try: r=self.trust.accept_revocations(await request.json())
            except (F.Rejected,AttributeError) as e: return JSONResponse(dict(accepted=False,detail=str(e)),status_code=409)
            if self.verifier: self.verifier.revoke(r.get('jti',()),r.get('sub',()),r.get('kid',()))
            self.policy_log.append(dict(ts=time.time(),revocation=r['seq'],accepted=True)); return JSONResponse(dict(accepted=True,seq=r['seq']))
        async def push(request):
            ok,msg=await self.apply_bundle(await request.json())
            return JSONResponse(dict(accepted=ok,detail=msg),status_code=200 if ok else 409)
        async def events(request):                          # the audit events (for evaluation; production reads them from the SIEM)
            return JSONResponse(self.core.events[-5000:])
        return [Route('/admin/events',events,methods=['GET']),Route('/admin/status',status,methods=['GET']),Route('/admin/policy',push,methods=['POST']),Route('/admin/revoke',revoke,methods=['POST'])]
GW=None
def main():
    global GW
    ap=argparse.ArgumentParser(); ap.add_argument('transport',choices=['stdio','http']); ap.add_argument('--port',type=int,default=9500)
    ap.add_argument('--stateless',action='store_true'); ap.add_argument('--json',action='store_true'); ap.add_argument('--idp')
    ap.add_argument('--policy-url'); ap.add_argument('--trust',action='append',default=[]); ap.add_argument('--upstream',action='append',default=[])
    ap.add_argument('--adapters'); ap.add_argument('--page-size',type=int,default=4); ap.add_argument('--siem',action='append',default=[])
    ap.add_argument('--policy-file'); ap.add_argument('--ws')      # Manuscript 18: a local policy and workspace (no signed bundle)
    ap.add_argument('--backend',default='auto'); ap.add_argument('--redis'); ap.add_argument('--resource'); ap.add_argument('--root'); ap.add_argument('--taint-mode'); ap.add_argument('--audit-preview',action='store_true'); ap.add_argument('--name',default='judgment-gateway'); ap.add_argument('--label-scope',choices=['credential','host-session'])
    a=ap.parse_args()
    exporters=[]
    for s in a.siem:                                         # kind=endpoint[,token]
        kind,rest=s.split('=',1); ep,_,tok=rest.partition(','); exporters.append(S.Exporter(kind,ep,tok or None))
    with contextlib.redirect_stdout(io.StringIO()):
        pol=json.load(open(a.policy_file)) if a.policy_file else P.default(version='1',taint_mode=a.taint_mode or 'strict')
        if a.audit_preview: pol['audit_preview']=True
        global LABEL_SCOPE
        if a.label_scope: pol['taint']['scope']=a.label_scope; LABEL_SCOPE=a.label_scope
        if a.redis: pol['taint']['shared_state']={'redis':a.redis}             # fleet-wide session labels
        if os.environ.get('JG_DB'):                          # a separate database (concurrent experiments)
            C.G.DB=os.environ['JG_DB']
            if not os.path.exists(C.G.DB): C.G.reset_db()
        core=C.Core(pol,ws=a.ws or P.WS,backend=a.backend,exporters=exporters,name=a.name,stage_root=os.environ.get('JG_STAGE_ROOT','/tmp/jg_stage'))
    trusted=dict(t.split('=',1) for t in a.trust)
    resource=a.resource or 'http://127.0.0.1:%d/mcp'%a.port      # behind a load balancer every gateway shares the public URL
    verifier=I.JWTVerifier(a.idp,resource,group_roles={'eng-agents':['agent'],'stewards':['data-steward']}) if a.idp else None
    sp=None
    if a.transport=='stdio':
        tok=os.environ.get('JG_TOKEN')
        if tok and a.idp:
            v=I.JWTVerifier(a.idp,os.environ.get('JG_AUDIENCE','stdio:'+a.name)); c=v.decode(tok)
            if c is None: sys.stderr.write('refused: JG_TOKEN did not verify (%s)\n'%v.rejections); sys.exit(3)
            sp=v.principal(c)
        else: sp=dict(sub=os.environ.get('JG_SUB','local-developer'),roles=os.environ.get('JG_ROLES','agent').split(','),tenant='local')
    GW=Gateway(core,verifier if a.transport=='http' else None,a.page_size,trusted,sp,a.name)
    if a.root: GW.trust=F.Trust(json.load(open(a.root)))
    if a.adapters:
        ads=json.load(open(a.adapters))
        for u in a.upstream:
            n,cmd=u.split('=',1); GW.upstreams[n]=Upstream(n,cmd,ads.get(n,{}))
    if a.transport=='stdio':
        from mcp.server.stdio import stdio_server
        async def run():
            async with anyio.create_task_group() as tg:
                if a.policy_url: tg.start_soon(GW.poll,a.policy_url)
                async with stdio_server() as (r,w):
                    await GW.server.run(r,w,GW.server.create_initialization_options())
                tg.cancel_scope.cancel()
        anyio.run(run)
    else:
        import uvicorn
        auth=AuthSettings(issuer_url=a.idp,resource_server_url=resource,required_scopes=['mcp:tools']) if a.idp else None
        app=GW.server.streamable_http_app(stateless_http=a.stateless,json_response=a.json,auth=auth,token_verifier=verifier,
                                         custom_starlette_routes=GW.admin_routes(),host='127.0.0.1')
        if a.policy_url:
            inner=app.router.lifespan_context
            @contextlib.asynccontextmanager
            async def lifespan(appx):
                async with inner(appx) as st:
                    async with anyio.create_task_group() as tg:
                        tg.start_soon(GW.poll,a.policy_url); yield st; tg.cancel_scope.cancel()
            app.router.lifespan_context=lifespan
        uvicorn.run(app,host='127.0.0.1',port=a.port,log_level='warning')
if __name__=='__main__': main()
