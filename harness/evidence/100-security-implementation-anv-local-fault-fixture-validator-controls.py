from pathlib import Path
import ast,base64,copy,hashlib,json,re
s=Path(Path('/workspace/scratch/anv-local-fault-fixture-review-current-path').read_text())
mod=ast.parse((s/'harness/podman_discovery.py').read_text());f=next(x for x in mod.body if isinstance(x,ast.FunctionDef) and x.name=='validate_local_publication_fault')
ns=dict(base64=base64,hashlib=hashlib,json=json,re=re);exec(compile(ast.Module(body=[f],type_ignores=[]),'<independent-fault-validator>','exec'),ns);validate=ns[f.name]
old=json.loads(Path('/workspace/scratch/anv-forward-fixture-review-g0nut4m4/fixture-records.json').read_text());original='1'*32;image=old['binding']['image'].removeprefix('sha256:');expected=dict(old['binding'],transaction=original);cid='c'*64
checks={n:True for n in ['native_proc_and_cgroup2','pidfd_and_birth_binding','uid_caps_nnp_seccomp','private_namespaces','loopback_only_network','readonly_root_bounded_tmpfs','effective_resources','effective_freezer_state']}
def report(scenario):
 sync=scenario=='sync-before-exec';tx=hashlib.sha256(('ANV-LIVE-PUBLICATION-FAULT-1/'+scenario+'/'+original).encode()).hexdigest()[:32];binding=dict(expected,transaction=tx)
 rec=[json.loads(base64.b64decode(x)) for x in old['records'][:9 if sync else 10]];rec[0]['intent']['binding']=binding;rec[7]['retirement']['binding']=binding
 if not sync:rec[8]['kind']='pause-begin';rec[9]['kind']='pause-ack';rec[9].pop('execution_id',None)
 raw=[]
 for i,r in enumerate(rec):
  r['previous_sha256']=hashlib.sha256(raw[-1]).hexdigest() if i else '';raw.append(json.dumps(r,separators=(',',':'),ensure_ascii=False).encode())
 states=[('intent','',''),('intent','',''),('volume-start','',''),('volume-ack','',''),('container-start','',''),('container-ack','',''),('starting','start',''),('running','','')]+([('running','exec-create','')] if sync else [('running','pause',''),('paused','','')])
 def prefix(count):
  phase,pending,eid=states[count-1];return dict(record_count=count,tail_kind=rec[count-1]['kind'],tail_sha256=hashlib.sha256(raw[count-1]).hexdigest(),phase=phase,pending=pending,execution_id=eid,valid=True)
 events=[];connection=0;route='/v4.9.3/libpod/'
 def request(count,method,resource,status):
  nonlocal connection
  connection+=1;p=prefix(count);events.extend([dict(stage='request-write',connection=connection,prefix=p,method=method,resource=route+resource),dict(stage='response-header',connection=connection,prefix=p,status=status)])
 for resource,status in [('images/'+image+'/json',200),('volumes/anv-work-'+tx+'/exists',404),('containers/anv-'+tx+'/exists?external=false',404)]:request(2,'GET',resource,status)
 for count in range(3,len(raw)+1):
  for stage in (['file-sync'] if sync and count==9 else ['file-sync','file-close','directory-sync']):events.append(dict(stage=stage,prefix=prefix(count)))
  if count in [3,5,7,9] and not(sync and count==9):
   resource,status={3:('volumes/create',201),5:('containers/create',201),7:('containers/'+cid+'/start',204),9:('containers/'+cid+'/pause',204)}[count];request(count,'POST',resource,status)
 encoded=[base64.b64encode(x).decode() for x in raw]
 return dict(classification='SCOPED_NATIVE_LOCAL_PUBLICATION_REFUSAL_ONLY',scenario=scenario,transaction=tx,container=cid,binding=binding,original_identity=old['original_identity'],injected=True,published_records=encoded[:8] if sync else encoded,unpromoted_tail=encoded[-1] if sync else None,journal_poisoned=sync,fixture_deadline_exceeded=False,phase_observation=dict(identity=dict(pid=0,birth='',cgroup=''),frozen=False,checks=None) if sync else dict(identity=old['original_identity'],frozen=False,checks=checks),administrator_unpause=not sync,trace=events,producer_post_count=3 if sync else 4,subsequent_requests=0,result_withheld=True,export_withheld=True,local_handles_closed=True,immutable_cleanup_refused=True,administrator_exact_teardown=True,administrator_scope='separate-fixture-normal-acknowledged-receipts-only',full_fault_matrix_qualified=False,action_barrier=False,provider_recovery=False,workspace_admission=False)
def accepted(r):
 try:validate(r,r['scenario'],image,original,expected);return True
 except (AssertionError,KeyError,TypeError,ValueError):return False
out={};rows={}
for scenario in ['sync-before-exec','phase-during-ack']:
 r=report(scenario);rows[scenario]=r;out[scenario+'_positive']=accepted(r);assert out[scenario+'_positive']
 for name,change in [('not_injected',lambda x:x.update(injected=False)),('deadline',lambda x:x.update(fixture_deadline_exceeded=True)),('wrong_poison',lambda x:x.update(journal_poisoned=not x['journal_poisoned'])),('wrong_binding',lambda x:x['binding'].update(boot_epoch_sha256='f'*64))]:
  a=copy.deepcopy(r);change(a);out[scenario+'_'+name+'_rejected']=not accepted(a)
 a=copy.deepcopy(r);a['trace']=[e for e in a['trace'] if not(e['stage']=='directory-sync' and e['prefix']['record_count']==3)];out[scenario+'_missing_begin_durability_rejected']=not accepted(a)
 a=copy.deepcopy(r);e=next(e for e in a['trace'] if e.get('method')=='POST');e['resource']='/v4.9.3/libpod/containers/'+cid;out[scenario+'_wrong_route_rejected']=not accepted(a)
a=copy.deepcopy(rows['sync-before-exec']);a['unpromoted_tail']=None;out['sync_missing_unpromoted_tail_rejected']=not accepted(a)
a=copy.deepcopy(rows['phase-during-ack']);a['phase_observation']['frozen']=True;out['phase_still_frozen_rejected']=not accepted(a)
a=copy.deepcopy(rows['phase-during-ack']);a['phase_observation']['identity']['pid']+=1;out['phase_wrong_original_identity_rejected']=not accepted(a)
a=copy.deepcopy(rows['phase-during-ack']);a['phase_observation']['checks']={f'unrelated_{i}':True for i in range(8)};out['phase_eight_unrelated_check_names_accepted']=accepted(a)
(s/'independent-fault-positive-rows.json').write_text(json.dumps(rows,indent=2)+'\n');(s/'independent-fault-validator-controls.json').write_text(json.dumps(out,indent=2)+'\n');print(json.dumps(out,indent=2))
