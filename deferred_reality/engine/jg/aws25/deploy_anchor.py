"""Manuscript 25: deploy, inspect and remove the gate's cloud audit anchor in the operator's AWS account.

What it builds (every piece is inside the AWS free tier at a gate's volume; none needs a compute service):
  * an OpenID Connect issuer for the gate: a CloudFront Function (cloudfront-js-2.0) that answers the discovery document
    and the gate's public key set (JWKS) itself, on a CloudFront distribution; nothing else is served and the origin is
    never contacted;
  * an IAM OpenID Connect identity provider that trusts that issuer for the audience "jg25";
  * role jg25-gate, assumable only with a token whose subject is "jg25-gate": it may create log streams in, and append
    to, one log group and nothing else (no read, no delete, no retention change);
  * role jg25-reader, assumable only with subject "jg25-reader": it may read that log group and nothing else;
  * log group /jg25/audit (retention ten years) that the gate appends its audit chain's heads to;
  * a CloudWatch alarm on the group's IncomingLogEvents that goes to ALARM when the gate's heartbeat stops (missing data
    counts as breaching): an outside view of the gate's silence that needs no machine of the operator's. Where the
    account's policies deny alarms (as the evaluation account's do), deploy goes on without it and records alarm=None;
    the auditor's verify() still finds every silence in the record, after the fact.

Every function takes call(service, operation, params, region) -> dict (async), so the same code runs through the AWS
MCP server's call_boto3 (as in the manuscript's runs) and through boto3 (main(), below).

  python3 deploy_anchor.py deploy  --oidc-dir /var/lib/jg25/oidc --conf /var/lib/jg25/anchor.json [--region us-east-1]
  python3 deploy_anchor.py status  --conf /var/lib/jg25/anchor.json
  python3 deploy_anchor.py remove  --conf /var/lib/jg25/anchor.json [--keep-logs]
Needs the operator's AWS credentials (boto3's usual chain); the gate itself never holds any."""
import json, time, asyncio
NAME='jg25'; FN='jg25-oidc'; GROUP='/jg25/audit'; AUD='jg25'; SUB_GATE='jg25-gate'; SUB_READER='jg25-reader'
ALARM='jg25-anchor-silent'; CACHING_DISABLED='4135ea2d-6df8-44a3-9df3-4b5a84be39ad'; RETENTION_DAYS=3653
def _gate_policy(region,account,group=GROUP):
    arn='arn:aws:logs:%s:%s:log-group:%s'%(region,account,group)
    return dict(Version='2012-10-17',Statement=[dict(Sid='AppendOnly',Effect='Allow',Action=['logs:CreateLogStream','logs:PutLogEvents'],Resource=[arn+':*'])])
def _reader_policy(region,account,group=GROUP):
    arn='arn:aws:logs:%s:%s:log-group:%s'%(region,account,group)
    return dict(Version='2012-10-17',Statement=[dict(Sid='ReadOnly',Effect='Allow',Action=['logs:GetLogEvents','logs:FilterLogEvents','logs:DescribeLogStreams'],Resource=[arn+':*'])])
def _trust(provider_arn,host,sub):
    return dict(Version='2012-10-17',Statement=[dict(Effect='Allow',Principal=dict(Federated=provider_arn),Action='sts:AssumeRoleWithWebIdentity',
                Condition=dict(StringEquals={host+':aud':AUD,host+':sub':sub}))])
def _dist_config(fn_arn,ref):
    return dict(CallerReference=ref,Comment='jg25-oidc: OpenID Connect issuer of the deferred-reality gate (function answers; origin unused)',Enabled=True,
                Origins=dict(Quantity=1,Items=[dict(Id='unused',DomainName='example.com',CustomOriginConfig=dict(HTTPPort=80,HTTPSPort=443,OriginProtocolPolicy='https-only',
                             OriginSslProtocols=dict(Quantity=1,Items=['TLSv1.2'])))]),
                DefaultCacheBehavior=dict(TargetOriginId='unused',ViewerProtocolPolicy='https-only',CachePolicyId=CACHING_DISABLED,Compress=False,
                             AllowedMethods=dict(Quantity=2,Items=['GET','HEAD'],CachedMethods=dict(Quantity=2,Items=['GET','HEAD'])),
                             FunctionAssociations=dict(Quantity=1,Items=[dict(FunctionARN=fn_arn,EventType='viewer-request')])),
                PriceClass='PriceClass_100',HttpVersion='http2',IsIPV6Enabled=True)
def _code(e): return str(e)
async def _try(coro,ok=('EntityAlreadyExists','ResourceAlreadyExists','AlreadyExists','FunctionAlreadyExists')):
    try: return await coro
    except Exception as e:
        if any(k in _code(e) for k in ok): return None
        raise
async def function(call,code,log):
    """Create or update the issuer's CloudFront Function and publish it; returns its ARN."""
    region='us-east-1'; cfg=dict(Comment='jg25 OIDC discovery and JWKS',Runtime='cloudfront-js-2.0')
    try:
        d=await call('cloudfront','DescribeFunction',dict(Name=FN,Stage='DEVELOPMENT'),region)
        r=await call('cloudfront','UpdateFunction',dict(Name=FN,IfMatch=d['ETag'],FunctionConfig=cfg,FunctionCode=code),region); log('function updated')
    except Exception as e:
        if 'NoSuchFunction' not in _code(e): raise
        r=await call('cloudfront','CreateFunction',dict(Name=FN,FunctionConfig=cfg,FunctionCode=code),region); log('function created')
    t=await call('cloudfront','TestFunction',dict(Name=FN,IfMatch=r['ETag'],Stage='DEVELOPMENT',EventObject=json.dumps(dict(version='1.0',context=dict(eventType='viewer-request'),
            viewer=dict(ip='192.0.2.1'),request=dict(method='GET',uri='/jwks.json',querystring={},headers=dict(host=dict(value='test.cloudfront.net')),cookies={}))).encode()),region)
    out=t['TestResult'];
    if out.get('FunctionErrorMessage'): raise RuntimeError('function test failed: %s'%out['FunctionErrorMessage'])
    p=await call('cloudfront','PublishFunction',dict(Name=FN,IfMatch=r['ETag']),region); log('function published')
    return p['FunctionSummary']['FunctionMetadata']['FunctionARN']
async def distribution(call,fn_arn,log):
    """Find the issuer's distribution (by its comment) or create it; returns (id, domain, status)."""
    region='us-east-1'; l=await call('cloudfront','ListDistributions',{},region)
    for d in (l.get('DistributionList') or {}).get('Items') or []:
        if d.get('Comment','').startswith('jg25-oidc:'): return d['Id'],d['DomainName'],d['Status']
    r=await call('cloudfront','CreateDistribution',dict(DistributionConfig=_dist_config(fn_arn,'jg25-oidc-%d'%int(time.time()))),region); d=r['Distribution']
    log('distribution %s created'%d['Id']); return d['Id'],d['DomainName'],d['Status']
async def wait_deployed(call,dist_id,log,timeout=1200):
    t0=time.time()
    while time.time()-t0<timeout:
        d=await call('cloudfront','GetDistribution',dict(Id=dist_id),'us-east-1')
        if d['Distribution']['Status']=='Deployed': log('distribution deployed after %.0f s'%(time.time()-t0)); return True
        await asyncio.sleep(15)
    return False
async def identity(call,account,domain,region,log):
    """The IAM identity provider and the two roles; the log group and its alarm."""
    url='https://'+domain; parn='arn:aws:iam::%s:oidc-provider/%s'%(account,domain)
    if await _try(call('iam','CreateOpenIDConnectProvider',dict(Url=url,ClientIDList=[AUD],Tags=[dict(Key='jg25',Value='issuer')]),region)) is not None: log('identity provider created')
    for role,sub,pol,desc in (('jg25-gate',SUB_GATE,_gate_policy(region,account),'Deferred-reality gate: append its audit heads to %s, nothing else'%GROUP),
                              ('jg25-reader',SUB_READER,_reader_policy(region,account),'Auditor: read %s, nothing else'%GROUP)):
        if await _try(call('iam','CreateRole',dict(RoleName=role,AssumeRolePolicyDocument=json.dumps(_trust(parn,domain,sub)),Description=desc,MaxSessionDuration=3600,
                                                    Tags=[dict(Key='jg25',Value=sub)]),region)) is None:
            await call('iam','UpdateAssumeRolePolicy',dict(RoleName=role,PolicyDocument=json.dumps(_trust(parn,domain,sub))),region)
        await call('iam','PutRolePolicy',dict(RoleName=role,PolicyName=role+'-only',PolicyDocument=json.dumps(pol)),region); log('role %s ready'%role)
    if await _try(call('logs','CreateLogGroup',dict(logGroupName=GROUP,tags=dict(jg25='audit')),region)) is not None: log('log group created')
    await call('logs','PutRetentionPolicy',dict(logGroupName=GROUP,retentionInDays=RETENTION_DAYS),region)
    alarm=ALARM
    try:
        await call('cloudwatch','PutMetricAlarm',dict(AlarmName=ALARM,AlarmDescription='The gate stopped anchoring (no heartbeat into %s for 10 minutes)'%GROUP,
                Namespace='AWS/Logs',MetricName='IncomingLogEvents',Dimensions=[dict(Name='LogGroupName',Value=GROUP)],Statistic='Sum',Period=300,EvaluationPeriods=2,
                DatapointsToAlarm=2,Threshold=1.0,ComparisonOperator='LessThanThreshold',TreatMissingData='breaching',ActionsEnabled=False),region); log('silence alarm set')
    except Exception as e:
        if 'AccessDenied' not in _code(e): raise
        alarm=None; log('silence alarm not permitted in this account (%s); silences are found by the auditor\'s verify() instead'%_code(e)[:120])
    return dict(issuer=url,provider_arn=parn,role_arn='arn:aws:iam::%s:role/jg25-gate'%account,reader_role_arn='arn:aws:iam::%s:role/jg25-reader'%account,
                group=GROUP,region=region,alarm=alarm,account=account)
async def deploy(call,code,region='us-east-1',log=print):
    who=await call('sts','GetCallerIdentity',{},region); account=who['Account']
    fn_arn=await function(call,code,log); dist_id,domain,status=await distribution(call,fn_arn,log)
    if status!='Deployed' and not await wait_deployed(call,dist_id,log): raise RuntimeError('distribution %s not deployed in time'%dist_id)
    conf=await identity(call,account,domain,region,log); conf.update(distribution=dist_id,domain=domain,function=FN); return conf
async def status(call,conf):
    r=conf['region']; out={}
    d=await call('cloudfront','GetDistribution',dict(Id=conf['distribution']),'us-east-1'); out['distribution']=d['Distribution']['Status']
    if conf.get('alarm'):
        a=await call('cloudwatch','DescribeAlarms',dict(AlarmNames=[conf['alarm']]),r); out['alarm']=[(x['StateValue'],x.get('StateReason','')[:160]) for x in a.get('MetricAlarms',[])]
    s=await call('logs','DescribeLogStreams',dict(logGroupName=conf['group']),r); out['streams']=[(x['logStreamName'],x.get('storedBytes')) for x in s.get('logStreams',[])]
    return out
async def remove(call,conf,keep_logs=False,log=print):
    """Everything deploy made, in reverse; the log group stays if keep_logs (the record is the point of it)."""
    r=conf['region']
    if conf.get('alarm'): await _try(call('cloudwatch','DeleteAlarms',dict(AlarmNames=[conf['alarm']]),r),ok=('ResourceNotFound',)); log('alarm deleted')
    for role in ('jg25-gate','jg25-reader'):
        await _try(call('iam','DeleteRolePolicy',dict(RoleName=role,PolicyName=role+'-only'),r),ok=('NoSuchEntity',))
        await _try(call('iam','DeleteRole',dict(RoleName=role),r),ok=('NoSuchEntity',)); log('role %s deleted'%role)
    await _try(call('iam','DeleteOpenIDConnectProvider',dict(OpenIDConnectProviderArn=conf['provider_arn']),r),ok=('NoSuchEntity',)); log('identity provider deleted')
    if not keep_logs: await _try(call('logs','DeleteLogGroup',dict(logGroupName=conf['group']),r),ok=('ResourceNotFound',)); log('log group deleted')
    d=await call('cloudfront','GetDistributionConfig',dict(Id=conf['distribution']),'us-east-1'); cfg=d['DistributionConfig']
    if cfg['Enabled']:
        cfg['Enabled']=False; await call('cloudfront','UpdateDistribution',dict(Id=conf['distribution'],IfMatch=d['ETag'],DistributionConfig=cfg),'us-east-1'); log('distribution disabled')
    await wait_deployed(call,conf['distribution'],log)
    d=await call('cloudfront','GetDistribution',dict(Id=conf['distribution']),'us-east-1')
    await call('cloudfront','DeleteDistribution',dict(Id=conf['distribution'],IfMatch=d['ETag']),'us-east-1'); log('distribution deleted')
    f=await call('cloudfront','DescribeFunction',dict(Name=FN),'us-east-1')
    await call('cloudfront','DeleteFunction',dict(Name=FN,IfMatch=f['ETag']),'us-east-1'); log('function deleted')
def _boto_call():
    import boto3, botocore
    clients={}
    async def call(service,op,params,region='us-east-1'):
        c=clients.get((service,region)) or clients.setdefault((service,region),boto3.client(service,region_name=region))
        return getattr(c,botocore.xform_name(op))(**params)
    return call
def main(argv=None):
    import argparse, os, sys
    sys.path.insert(0,os.path.dirname(os.path.abspath(__file__))); import oidc
    ap=argparse.ArgumentParser(description=__doc__.split('\n')[0]); ap.add_argument('cmd',choices=['deploy','status','remove'])
    ap.add_argument('--oidc-dir',default='/var/lib/jg25/oidc'); ap.add_argument('--conf',default='/var/lib/jg25/anchor.json')
    ap.add_argument('--region',default='us-east-1'); ap.add_argument('--keep-logs',action='store_true'); a=ap.parse_args(argv)
    call=_boto_call()
    if a.cmd=='deploy':
        code=oidc.function_code(oidc.make(a.oidc_dir)).encode()
        conf=asyncio.run(deploy(call,code,a.region)); conf['oidc_dir']=a.oidc_dir
        json.dump(conf,open(a.conf,'w'),indent=1); os.chmod(a.conf,0o600); print('written',a.conf)
    elif a.cmd=='status': print(json.dumps(asyncio.run(status(call,json.load(open(a.conf)))),indent=1))
    else: asyncio.run(remove(call,json.load(open(a.conf)),keep_logs=a.keep_logs))
if __name__=='__main__': main()
