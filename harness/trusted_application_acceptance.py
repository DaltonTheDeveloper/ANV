"""Synthetic ordinary-owner trusted-app workflow plus a coupled native guard test.

Images MUST already be built from reviewed public inputs. This harness never
builds/pulls images, runs application code on the host, reads production inputs,
prints application streams, approves an existing owner vault or repairs services.
Only public-trusted-application-acceptance.json is intended for publication.
"""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import secrets
import stat
import sys
import time

from online_acceptance_platform import bounded_native_run
from online_worker_fixture import create as create_owner_file
from openssh_worker_fixture import canonical_public_key, create, protected_directory, read_regular
from worker_installer_acceptance import protected_file, protected_tool

PATH='/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin'
ENV={'PATH':'/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin'}
WORKER=Path('/var/lib/anv-application-worker/bin/anv')
DESCRIPTION=Path('/var/lib/anv-application-worker/worker-description.json')
CONFIG=Path('/etc/anv-application/worker.json')
SSH=Path('/etc/anv-application-ssh')
SERVICE='anv-application-worker.service'
SUCCEEDED=b'guarded trusted application completed: succeeded; output discarded\n'
FAILED=b'guarded trusted application completed: failed; output discarded\n'
REFUSAL=b'ANV: operation refused (invalid input, permissions, or incomplete feature)\n'
NATIVE_MARKER=b'ANV_TRUSTED_APPLICATION_NATIVE_OVERLAP_PASS\n'
DIGEST=re.compile('[0-9a-f]{64}')
LIMIT=1<<20
FAILURE_PREFIX=b'ANV_TRUSTED_APPLICATION_FAILURE '
FAILURE_KIND='anv-guarded-application-failure-1'
CLIENT_FAILURE_STAGES=frozenset('''unavailable attempt-begin owner-context approval owner-current profile profile-target
transport-key tcp-dial handshake-deadline ssh-handshake session-deadline ssh-session stdin-pipe stdout-pipe
worker-start hello-write ready-frame ready-binding lazy-resolver selected-validation selected-write input-close
result-frame result-validation result-eof ssh-wait final-binding session-close client-close connection-close final-context'''.split())
WORKER_FAILURE_STAGES=frozenset('''unavailable worker-entry worker-pipes worker-self worker-config worker-identity
worker-admission hello-frame hello-binding approval approval-binding framing-closers worker-reservation state-directory
guard-prepare bootstrap-binding ready-output selected-frame selected-binding-eof application-run application-close-current
result-output worker-lease-close worker-context worker-self-close reservation-close application-defer-close session-context'''.split())
GUARD_FAILURE_STAGES=frozenset('''unavailable guard-entry bootstrap-request state-root docker-config native-session
image-policy image-inspect-read image-shape begin-journal create-arguments container-create container-id created-inspect-read
created-inspect-policy created-journal created-daemon-current input-pipe output-pipe stderr-pipe start-client copied-pipe-close
bootstrap-request-write bootstrap-ready-frame bootstrap-ready-binding capture-inspect capture-daemon-current capture-init-root
capture-init-birth capture-init-pidfd capture-cgroup-path capture-cgroup-root capture-cgroup-root-stamp capture-cgroup-root-mount
capture-domain-root capture-domain-file capture-domain-stamp capture-domain-mount capture-namespaces current-admission
current-daemon current-init current-namespaces current-quotas current-domain current-context current-final-daemon ready-journal
selected-admission selected-write selected-close outcome-frame outcome-binding outcome-eof stderr-join terminal-current
terminal-inspect terminal-actor retirement-init retirement-root retirement-domain retirement-removed retirement-path
retirement-identity terminal-journal container-remove container-remove-ack inventory-read inventory-shape cleanup-current
cleanup-close final-context close-pipes close-native close-state inspect-base inspect-attach inspect-status inspect-code
inspect-schema inspect-policy inspect-pid'''.split())


class Refused(Exception):
    """No argv, application values or underlying stream/error text."""


def require(condition):
    if not condition:raise Refused('Trusted application acceptance refused')


def sha(raw):return hashlib.sha256(raw).hexdigest()


def bare_digest(raw):
    require(isinstance(raw,bytes) and re.fullmatch(rb'[0-9a-f]{64}\n',raw))
    return raw[:-1].decode('ascii')


def closed_json(raw,limit=65536):
    require(isinstance(raw,bytes) and 0<len(raw)<=limit)
    def unique(pairs):
        value={}
        for name,item in pairs:
            require(name not in value);value[name]=item
        return value
    try:return json.loads(raw,object_pairs_hook=unique)
    except (ValueError,UnicodeError,RecursionError):raise Refused('Closed public JSON refused') from None


def synthetic_values(challenge):
    require(isinstance(challenge,str) and re.fullmatch('[0-9a-f]{32}',challenge))
    return {'APP_A':'ANV synthetic A\nchallenge='+challenge+'\r\nmultiline=α雪🙂\n',
            'APP_B':'ANV synthetic B\r\nchallenge='+challenge+'\nmultiline=β水🚀\r\n'}


def dotenv(values):
    # UTF8 remains literal; quoted CR/LF escapes are understood by ANV's parser.
    return ''.join(name+'='+json.dumps(value,ensure_ascii=False)+'\n' for name,value in sorted(values.items())).encode()


def assert_status(code,streams,succeeded):
    require(type(code) is int and set(streams)=={'stdout','stderr'})
    require(streams['stdout']==(SUCCEEDED if succeeded else FAILED))
    # Exit 2 is the finalized OWNER boolean-false classification, never a guest
    # numeric status. Generic or late refusal remains exit 1 and cannot qualify.
    require(code==(0 if succeeded else 2) and streams['stderr']==b'')


def refusal_hint(code,streams):
    """Observe ONLY an exact failed-owner record, never progress or authority.

    Unknown/malformed/oversize records propagate no hint. The failed command
    stays failed; no raw diagnostic bytes enter the public receipt.
    """
    if type(code) is not int or code!=1 or not isinstance(streams,dict) or set(streams)!={'stdout','stderr'} or streams['stdout']!=b'':return None
    raw=streams['stderr']
    if not isinstance(raw,bytes) or not 0<len(raw)<=512+len(REFUSAL) or not raw.endswith(REFUSAL):return None
    line=raw[:-len(REFUSAL)]
    if not 0<len(line)<=512 or not line.startswith(FAILURE_PREFIX) or not line.endswith(b'\n'):return None
    try:
        value=closed_json(line[len(FAILURE_PREFIX):-1],512)
        if not isinstance(value,dict) or set(value)!={'kind','client_stage','stderr_seen','worker_stage','guard_stage'}:return None
        if value['kind']!=FAILURE_KIND or type(value['stderr_seen']) is not bool:return None
        for key,allowed in [('client_stage',CLIENT_FAILURE_STAGES),('worker_stage',WORKER_FAILURE_STAGES),('guard_stage',GUARD_FAILURE_STAGES)]:
            if not isinstance(value[key],str) or value[key] not in allowed:return None
        observed={key:value[key] for key in ['kind','client_stage','stderr_seen','worker_stage','guard_stage']}
        if line!=FAILURE_PREFIX+json.dumps(observed,separators=(',',':')).encode()+b'\n':return None
        return observed
    except Refused:return None


def transport_seed(raw):
    value=closed_json(raw,1024)
    require(isinstance(value,dict) and set(value)=={'kind','seed'}
            and value['kind']=='anv-trusted-application-transport-key-1' and isinstance(value['seed'],str))
    try:seed=base64.b64decode(value['seed'],validate=True)
    except ValueError:raise Refused('Application transport seed refused') from None
    require(len(seed)==32 and base64.b64encode(seed).decode()==value['seed']
            and raw==json.dumps(value,separators=(',',':')).encode())
    return seed


def installer_arguments(python,script,binary,args,transport,authority,authority_sha):
    return [python,'-I',script,'--role','application','--binary',binary,'--binary-sha',args.binary_sha,
        '--image',args.image,'--transport-public-key',transport,'--application-authority',authority,
        '--application-authority-sha',authority_sha,'--application-manifest',args.manifest_sha,
        '--application-data-keys','APP_A,APP_B','--listen-address','127.0.0.1','--port',str(args.port),'--activate']


def validate_install(raw,binary_sha,image,manifest,authority,port):
    value=closed_json(raw)
    true={'configuration_prepared','activation_requested','service_active_observed'}
    false={'source_free_client_check_passed','provider_credentials_received','vm_no_share_qualified',
           'full_product_completion','application_credentials_received'}
    fields={'kind','description_file','description_sha256','host_key_wire_base64','user','listen_address','port',
            'image','worker_sha256','service','manifest_sha256','authority_sha256','data_keys'}|true|false
    require(isinstance(value,dict) and set(value)==fields)
    require(value['kind']=='anv-application-worker-install-result-1')
    require(all(value[k] is True for k in true) and all(value[k] is False for k in false))
    require(value['description_file']==str(DESCRIPTION) and isinstance(value['description_sha256'],str)
            and DIGEST.fullmatch(value['description_sha256']))
    require(value['image']==image and value['worker_sha256']==binary_sha and value['service']==SERVICE)
    require(value['manifest_sha256']==manifest and value['authority_sha256']==authority and value['data_keys']==['APP_A','APP_B'])
    require(value['user']=='anvappworker' and value['listen_address']=='127.0.0.1' and type(value['port']) is int and value['port']==port)
    require(isinstance(value['host_key_wire_base64'],str))
    canonical_public_key(b'ssh-ed25519 '+value['host_key_wire_base64'].encode('ascii'))
    require(raw==json.dumps(value,separators=(',',':')).encode()+b'\n')
    return value


def validate_description(raw,install,architecture):
    value=closed_json(raw,16384)
    require(isinstance(value,dict) and set(value)=={'kind','worker','backend','image','manifest_sha256','authority_sha256','data_keys'})
    require(value['kind']=='anv-guarded-application-description-1' and value['backend']=='docker')
    for name in ['image','manifest_sha256','authority_sha256','data_keys']:require(value[name]==install[name])
    worker=value['worker']
    require(isinstance(worker,dict) and set(worker)=={'machine','boot','architecture','worker_sha256','config_sha256'})
    require(isinstance(worker['machine'],str) and re.fullmatch('[0-9a-f]{32}',worker['machine']))
    require(isinstance(worker['boot'],str) and re.fullmatch('[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}',worker['boot']))
    require(worker['architecture']==architecture and worker['worker_sha256']==install['worker_sha256'])
    require(isinstance(worker['config_sha256'],str) and DIGEST.fullmatch(worker['config_sha256']))
    require(raw==json.dumps(value,separators=(',',':')).encode() and sha(raw)==install['description_sha256'])
    return value


def validate_plan(raw,profile_sha,description,authority_sha,vault_sha,argv,keys,architecture):
    value=closed_json(raw)
    require(isinstance(value,dict) and set(value)=={'kind','version','root','worker_profile_sha256','worker','backend','image','manifest_sha256','profile',
                         'argv','keys','network','input','output','artifacts','expires_unix','nonce'})
    require(value['kind']=='anv-guarded-application-plan-1' and type(value['version']) is int and value['version']==1)
    require(value['worker_profile_sha256']==profile_sha and value['worker']==description['worker'])
    require(value['backend']=='docker' and value['image']==description['image'] and value['manifest_sha256']==description['manifest_sha256'])
    require(value['profile']=='guarded-env-application-1' and value['argv']==argv and value['keys']==keys)
    require(value['network']=='none' and value['input']=='none' and value['output']=='discard' and value['artifacts']=='none')
    require(type(value['expires_unix']) is int and time.time()<value['expires_unix']<=time.time()+901)
    require(isinstance(value['nonce'],str) and DIGEST.fullmatch(value['nonce']))
    root=value['root']
    require(isinstance(root,dict) and set(root)=={'os','architecture','identity','authority_sha256','vault_sha256'})
    require(root['os']=='linux' and root['architecture']==architecture and root['authority_sha256']==authority_sha and root['vault_sha256']==vault_sha)
    require(isinstance(root['identity'],str) and 0<len(root['identity'].encode())<=1024 and not any(c in root['identity'] for c in '\x00\r\n'))
    require(raw==json.dumps(value,ensure_ascii=False,separators=(',',':')).encode())
    return value


def validate_native(raw,image,agent_image,manifest):
    value=closed_json(raw)
    true={'application_child_live_before','application_child_live_after','agent_controls_passed','normal_cleanup_checked'}
    false={'values_sent_to_agent','result_authority','native_host_launch'}
    require(isinstance(value,dict) and set(value)=={'kind','image','agent_image','manifest_sha256'}|true|false)
    require(value['kind']=='anv-guarded-application-native-overlap-1' and value['image']==image
            and value['agent_image']==agent_image and value['manifest_sha256']==manifest)
    require(all(value[k] is True for k in true) and all(value[k] is False for k in false))
    return value


def assert_native_output(raw):
    require(isinstance(raw,bytes) and raw.endswith(b'\n'))
    lines=raw.split(b'\n')
    marker=rb'    application_acceptance_linux_test\.go:[1-9][0-9]*: ANV_TRUSTED_APPLICATION_NATIVE_OVERLAP_PASS'
    require(lines[-2]==b'PASS' and raw.count(NATIVE_MARKER[:-1])==1
            and sum(bool(re.fullmatch(marker,line)) for line in lines)==1
            and sum(bool(re.fullmatch(rb'--- PASS: TestTrustedApplicationNativeOverlap \([0-9]+(?:\.[0-9]+)?s\)',line)) for line in lines)==1
            and b'--- SKIP:' not in raw and b'--- FAIL:' not in raw)


class Acceptance:
    def __init__(self,output,args):
        self.output=output;self.args=args;self.admin=output/'administrator';self.admin.mkdir(mode=0o700)
        # Public failure receipts must remain readable even before image setup.
        # Only this fresh parent is public; private child directories stay 0700.
        output.chmod(0o755)
        self.sensitive=[];self.commands=[]
        self.report={'kind':'anv-synthetic-trusted-application-acceptance-1','classification':'REFUSED_NO_QUALIFICATION',
                     'stage':'inputs','owner_uid':args.owner_uid,'owner_gid':args.owner_gid,
                     'application_image':args.image,'agent_image':args.agent_image,'manifest_sha256':args.manifest_sha,
                     'source_binary_sha256':args.binary_sha,'installer_sha256':args.installer_sha,
                     'guard_control_binary_sha256':args.guard_control_sha,'cases':[],
                     'provider_or_model_used':False,'host_application_code_executed':False,
                     'runtime_image_pull':False,'result_or_artifact_authority':False,'general_cleanup_authority':False,
                     'vm_no_share_qualification':False,'full_product_completion':False,'qualification_pass':False}

    def protect_owner_material(self,unlock,signer):
        require(isinstance(unlock,bytes) and len(unlock)==32 and isinstance(signer,bytes) and len(signer)==64)
        self.sensitive.extend([unlock,signer,signer[:32]])

    def protect_transport(self,raw):
        self.sensitive.append(transport_seed(raw))

    def scan(self,raw):
        for value in self.sensitive:
            variants={value,value.hex().encode(),base64.b64encode(value)}
            try:
                text=value.decode('utf8');variants|={json.dumps(text,ensure_ascii=ascii).encode()[1:-1] for ascii in [True,False]}
            except UnicodeError:pass
            require(not any(part and part in raw for part in variants))

    def command(self,stage,argv,environment=None,timeout=60):
        self.report['stage']=stage
        for argument in argv:self.scan(str(argument).encode())
        item={'stage':stage,'outcome':'launch-or-join-unknown','exit_code':None};self.commands.append(item)
        try:code,streams=bounded_native_run(argv,environment or ENV,timeout=timeout,limit=LIMIT)
        except Exception:raise Refused('Trusted command outcome unknown') from None
        item.update(outcome='completed',exit_code=code)
        for name,raw in streams.items():
            self.scan(raw);item[name+'_bytes']=len(raw);item[name+'_sha256']=sha(raw)
        hint=refusal_hint(code,streams)
        if hint is not None:item['refusal_hint']=hint
        # Never persist raw application/owner/test streams, even in private logs.
        return code,streams

    def zero(self,stage,argv,environment=None,timeout=60):
        code,streams=self.command(stage,argv,environment,timeout)
        require(code==0 and streams['stderr']==b'')
        return streams['stdout']

    def publish(self):
        self.report['commands']=self.commands
        raw=(json.dumps(self.report,separators=(',',':'))+'\n').encode()
        self.scan(raw)
        create(self.output/'public-trusted-application-acceptance.json',raw,0o644)


def owner_file(path,uid,limit=LIMIT,mode=0o600):
    # Check ownership/type BEFORE a privileged fixture reads any owner bytes.
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC)
    try:
        info=os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and info.st_nlink==1 and info.st_uid==uid
                and stat.S_IMODE(info.st_mode)==mode and 0<info.st_size<=limit)
        identity=lambda s:(s.st_dev,s.st_ino,s.st_mode,s.st_uid,s.st_gid,s.st_nlink,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
        first=identity(info);raw=bytearray()
        while len(raw)<=limit:
            part=os.read(fd,min(65536,limit+1-len(raw)))
            if not part:break
            raw.extend(part)
        require(len(raw)==info.st_size and identity(os.fstat(fd))==first==identity(path.lstat()))
        return bytes(raw),first
    finally:os.close(fd)


def public_reference_file(path,uid):
    mode=stat.S_IMODE(path.lstat().st_mode)
    require(mode in {0o600,0o644})
    return owner_file(path,uid,LIMIT,mode)


def image_check(accepted,docker,name,manifest=None):
    raw=accepted.zero('public-image-inspection',[docker,'--config',accepted.admin/'absent-docker-config',
        '--host=unix:///var/run/docker.sock','image','inspect',name])
    value=closed_json(raw,LIMIT)
    require(isinstance(value,list) and len(value)==1 and value[0]['Id']==name)
    image=value[0];cfg=image['Config']
    require(image['Os']=='linux' and image['Architecture']==accepted.report['architecture'])
    require(cfg['Env']==['PATH='+PATH] and cfg['User']=='65534:65534')
    require(not cfg.get('Volumes') and not cfg.get('OnBuild') and not cfg.get('Entrypoint') and not cfg.get('Cmd'))
    require(cfg['WorkingDir']==('/' if manifest else '/work'))
    if manifest:require(cfg.get('Labels')=={'org.anv.manifest.sha256':manifest})
    return sha(raw)


def prepare_values(accepted,docker,image,agent_image,manifest):
    image_check(accepted,docker,image,manifest)
    image_check(accepted,docker,agent_image)
    accepted.report['images_checked_before_values_generated']=True
    challenge=secrets.token_hex(16);wrong=secrets.token_hex(16)
    require(challenge!=wrong)
    values=synthetic_values(challenge)
    values['APP_UNSELECTED']='ANV unselected synthetic '+secrets.token_hex(32)
    return challenge,wrong,values


def main(argv=None):
    if not __debug__:raise Refused('Optimized trusted application acceptance refused')
    p=argparse.ArgumentParser(description=__doc__,allow_abbrev=False)
    for name in ['binary','binary-sha','installer','installer-sha','image','agent-image','manifest-sha',
                 'guard-control','guard-control-sha','output']:p.add_argument('--'+name,required=True)
    p.add_argument('--owner-uid',type=int,required=True);p.add_argument('--owner-gid',type=int,required=True)
    p.add_argument('--port',type=int,default=2223)
    a=p.parse_args(argv)
    require(sys.platform=='linux' and os.geteuid()==0 and platform.machine() in {'x86_64','aarch64'}
            and 'microsoft' not in platform.release().lower())
    require(0<a.owner_uid<1<<31 and 0<a.owner_gid<1<<31 and 1024<=a.port<=65535)
    for value in [a.binary_sha,a.installer_sha,a.manifest_sha,a.guard_control_sha]:require(DIGEST.fullmatch(value))
    for value in [a.image,a.agent_image]:require(re.fullmatch('sha256:[0-9a-f]{64}',value))
    require(len({a.binary,a.installer,a.guard_control})==3)
    for name in [a.binary,a.installer,a.guard_control]:
        require(Path(name).is_absolute() and str(Path(name))==os.path.normpath(name) and '\x00' not in name)
    output=Path(a.output);require(output.is_absolute() and str(output)==os.path.normpath(str(output)))
    protected_directory(output.parent);output.mkdir(mode=0o700)
    accepted=Acceptance(output,a)
    try:
        architecture={'x86_64':'amd64','aarch64':'arm64'}[platform.machine()]
        accepted.report['architecture']=architecture
        tools={name:protected_tool(name) for name in ['/usr/bin/python3','/usr/bin/setpriv','/usr/bin/env','/usr/bin/id',
                                                     '/usr/bin/systemctl','/usr/bin/docker']}
        copies={}
        for argument,expected,limit in [(a.binary,a.binary_sha,128<<20),(a.installer,a.installer_sha,LIMIT),
                                        (a.guard_control,a.guard_control_sha,128<<20)]:
            raw,_=read_regular(Path(argument),limit);require(sha(raw)==expected)
            name={a.binary:'anv',a.installer:'install-worker.py',a.guard_control:'guard.test'}[argument]
            copy=accepted.admin/name;create(copy,raw,0o500);copies[name]=copy
        client=output/'anv-client';create(client,read_regular(copies['anv'],128<<20)[0],0o555)
        challenge,wrong_challenge,values=prepare_values(accepted,tools['/usr/bin/docker'],a.image,a.agent_image,a.manifest_sha)
        accepted.sensitive.extend(value.encode() for value in values.values())
        owner=output/'owner';owner.mkdir(mode=0o700)
        home=owner/'home';home.mkdir(mode=0o700)
        os.chown(home,a.owner_uid,a.owner_gid,follow_symlinks=False)
        os.chown(owner,a.owner_uid,a.owner_gid,follow_symlinks=False)
        prefix=[tools['/usr/bin/setpriv'],'--reuid='+str(a.owner_uid),'--regid='+str(a.owner_gid),'--clear-groups','--no-new-privs','--',
                tools['/usr/bin/env'],'-i','--chdir='+str(home),'PATH='+ENV['PATH'],'HOME='+str(home)]
        def owner_zero(stage,args):return accepted.zero(stage,[*prefix,*args])
        require(owner_zero('owner-uid',[tools['/usr/bin/id'],'-u'])==str(a.owner_uid).encode()+b'\n')
        require(owner_zero('owner-gid',[tools['/usr/bin/id'],'-g'])==str(a.owner_gid).encode()+b'\n')
        require(owner_zero('owner-groups',[tools['/usr/bin/id'],'-G'])==str(a.owner_gid).encode()+b'\n')
        vault=owner/'vault';unlock=owner/'unlock.key';source=owner/'original.env';public=owner/'project.anv';key=owner/'transport.json'
        create_owner_file(source,dotenv(values),0o600,owner=(a.owner_uid,a.owner_gid))
        owner_zero('owner-vault-init',[client,'vault-init',vault]);owner_zero('owner-keygen',[client,'keygen',unlock])
        owner_zero('owner-authority-init',[client,'owner-init',vault])
        signer=owner_file(vault/'owner.key',a.owner_uid,64)[0]
        accepted.protect_owner_material(owner_file(unlock,a.owner_uid,32)[0],signer)
        owner_zero('owner-import',[client,'--key-file',unlock,'import',source,vault,public])
        transport=owner_zero('owner-application-transport-key',[client,'trusted-app-keygen',key])
        require(transport==canonical_public_key(transport)+b'\n')
        accepted.protect_transport(owner_file(key,a.owner_uid,1024)[0])
        authority=owner_file(vault/'owner.pub',a.owner_uid,32)[0];require(len(authority)==32)
        authority_path=accepted.admin/'authority.pub';transport_path=accepted.admin/'transport.pub'
        create(authority_path,authority,0o600);create(transport_path,transport,0o600)
        installed=validate_install(accepted.zero('application-role-install',installer_arguments(
            tools['/usr/bin/python3'],copies['install-worker.py'],copies['anv'],a,transport_path,authority_path,sha(authority)),timeout=180),
            a.binary_sha,a.image,a.manifest_sha,sha(authority),a.port)
        description=protected_file(DESCRIPTION,0o600,16384)
        desc=validate_description(description,installed,architecture)
        require(sha(protected_file(CONFIG,0o600,16384))==desc['worker']['config_sha256'])
        require(accepted.zero('application-administrator-description',[WORKER,'trusted-app-describe',CONFIG])==description)
        transferred=owner/'description.json';create_owner_file(transferred,description,0o600,owner=(a.owner_uid,a.owner_gid))
        profile=owner/'application-profile.json'
        profile_sha=bare_digest(owner_zero('owner-application-profile',[client,'trusted-app-profile',profile,key,
            '127.0.0.1:'+str(a.port),'anvappworker',installed['host_key_wire_base64'],transferred,sha(description)]))
        profile_raw,_=owner_file(profile,a.owner_uid,16384);require(DIGEST.fullmatch(profile_sha) and sha(profile_raw)==profile_sha)
        retained={path:owner_file(path,a.owner_uid,limit,mode) for path,limit,mode in [(source,LIMIT,0o600),(unlock,32,0o600),
            (vault/'owner.key',64,0o600),(vault/'owner.pub',32,0o600),(vault/'vault.bin',2<<20,0o600),
            (key,1024,0o600),(profile,16384,0o600),(transferred,16384,0o600)]}
        retained[public]=public_reference_file(public,a.owner_uid)
        accepted.scan(retained[public][0])
        nonces=set()
        for case,key_name,mode,token,succeeded in [('selected-a','APP_A','A',challenge,True),
            ('missing-a','APP_B','A',challenge,False),('wrong-a','APP_A','A',wrong_challenge,False),('selected-b','APP_B','B',challenge,True)]:
            plan=owner/(case+'.plan');signature=owner/(case+'.signature')
            argv=['/application','--case',mode,'--challenge',token]
            plan_sha=bare_digest(owner_zero(case+'-plan',[client,'trusted-app-plan',vault,profile,profile_sha,a.image,a.manifest_sha,
                key_name,plan,*argv]))
            raw,plan_id=owner_file(plan,a.owner_uid,65536);require(DIGEST.fullmatch(plan_sha) and sha(raw)==plan_sha)
            policy=validate_plan(raw,profile_sha,desc,sha(authority),sha(retained[vault/'vault.bin'][0]),argv,[key_name],architecture)
            require(policy['nonce'] not in nonces);nonces.add(policy['nonce']);accepted.scan(raw)
            reviewed=owner_zero(case+'-review',[client,'trusted-app-review',plan,plan_sha])
            require(reviewed.endswith(b'\n') and all(byte==10 or 32<=byte<127 for byte in reviewed)
                    and closed_json(reviewed)==policy)
            signature_sha=bare_digest(owner_zero(case+'-approve',[client,'trusted-app-approve',vault,plan,plan_sha,signature]))
            signed,_=owner_file(signature,a.owner_uid,64);require(len(signed)==64 and DIGEST.fullmatch(signature_sha) and sha(signed)==signature_sha)
            code,streams=accepted.command(case+'-run', [*prefix,client,'trusted-app-run',vault,profile,profile_sha,plan,signature,unlock],timeout=180)
            assert_status(code,streams,succeeded)
            require(owner_file(plan,a.owner_uid,65536)==(raw,plan_id))
            require(all(owner_file(path,a.owner_uid,len(original) or 1,stat.S_IMODE(identity[2]))==(original,identity)
                        for path,(original,identity) in retained.items()))
            accepted.report['cases'].append({'case':case,'selected_names':[key_name],'expected_succeeded':succeeded,
                'cli_exit':code,'exact_status_only_footer':True,'plan_sha256':plan_sha,'signature_sha256':signature_sha,
                'synthetic_original_files_retained':True,'known_guard_completion_before_footer':True,
                'final_owner_completion_checked':True,
                'final_owner_success_qualified':succeeded})
        evidence=accepted.admin/'guard-public';evidence.mkdir(mode=0o700)
        env=dict(ENV,ANV_REQUIRE_APPLICATION_NATIVE='1',ANV_TEST_APPLICATION_IMAGE=a.image,
            ANV_TEST_APPLICATION_AGENT_IMAGE=a.agent_image,ANV_TEST_APPLICATION_MANIFEST_SHA=a.manifest_sha,
            ANV_TEST_APPLICATION_EVIDENCE=str(evidence))
        raw=accepted.zero('coupled-native-guard-control',[copies['guard.test'],'-test.v','-test.run=^TestTrustedApplicationNativeOverlap$'],env,timeout=240)
        assert_native_output(raw)
        control_raw,_=read_regular(evidence/'public-trusted-application-native.json',65536)
        native=validate_native(control_raw,a.image,a.agent_image,a.manifest_sha)
        accepted.scan(control_raw)
        accepted.report['coupled_native_guard_control']=native
        require(all(owner_file(path,a.owner_uid,len(original) or 1,stat.S_IMODE(identity[2]))==(original,identity)
                    for path,(original,identity) in retained.items()))
        require(accepted.zero('application-service-active',[tools['/usr/bin/systemctl'],'is-active',SERVICE])==b'active\n')
        accepted.report.update(stage='complete',classification='SYNTHETIC_OWNER_TRUSTED_APPLICATION_AND_NATIVE_GUARD_CONTROLS_PASSED',
            qualification_pass=True,application_service_retained=True,service_uninstall_qualified=False,
            no_selected_values_in_public_owner_channels=True,ordinary_owner_cli_scope='four role-specific signed application cases',
            live_overlap_scope='separate native original-custody guard control; not inferred from owner CLI or hold duration')
    finally:accepted.publish()


if __name__=='__main__':
    try:main()
    except (Exception,KeyboardInterrupt):
        raise SystemExit('Synthetic trusted application acceptance refused; retain original state; no completion or recovery authority') from None
