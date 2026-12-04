import copy,importlib.util,json,pathlib
root=pathlib.Path(__file__).resolve().parent
flag='remote_worker_explicit_profile_cli_component_verified'
def load(name,path):
 spec=importlib.util.spec_from_file_location(name,path);mod=importlib.util.module_from_spec(spec);spec.loader.exec_module(mod);return mod
old=load('old185',root/'initial/harness/native_inspection.py')
new=load('new185',root/'final/harness/native_inspection.py')
candidate=b'synthetic public nonexecutable candidate'
report={key:True for key in new.FLAGS}
report.update(target='linux/amd64',source_commit='1'*40,runner_identity='synthetic owner fixture',runner_observations={'system':'linux','architecture':'amd64','execution_method':'native','translated':False},commands=[{'argv':['go','test','-count=1','-v','./...'],'exit_code':0,'expected_exit_code':0}],candidate_sha256=new.digest(candidate))
rows=[]
for kind,value in [('missing',None),('false',False),('integer',1),('true',True)]:
 row=copy.deepcopy(report)
 if value is None:del row[flag]
 else:row[flag]=value
 outcomes={}
 for name,module in [('initial',old),('fixed',new)]:
  try:module.validate_report(row,'linux/amd64','1'*40,candidate);outcomes[name]='accepted'
  except (KeyError,ValueError):outcomes[name]='refused'
 assert outcomes['initial']=='accepted'
 assert outcomes['fixed']==('accepted' if value is True else 'refused')
 rows.append({'case':kind,**outcomes})
(root/'reader-controls.json').write_text(json.dumps({'scope':'actual in-memory captured initial/final validate_report; no native proof/binary execution','cases':rows},indent=2)+'\n')
print(json.dumps(rows,indent=2))
