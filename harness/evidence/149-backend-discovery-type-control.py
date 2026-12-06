import ast, pathlib, json, sys
source=pathlib.Path(sys.argv[1]).read_text();tree=ast.parse(source)
branch=next(n for n in ast.walk(tree) if isinstance(n,ast.If) and ast.get_source_segment(source,n.test)=='retain_cancel_fixture' and any(isinstance(x,ast.Assign) and "retained_work_refusal" in ast.get_source_segment(source,x) for x in n.body))
selected=[]
for node in ast.walk(branch):
    if isinstance(node,ast.Assert):
        expression=ast.get_source_segment(source,node.test)
        if any(field in expression for field in ["row['owner_cli_exit_code']","row['exit_code']","row['guest_exec_running_snapshot']","row['guest_exec_terminal_snapshot']"]):selected.append(node.test)
rows=[]
for label,updates,want in [('int1',{},True),('bool-exit',{'exit_code':True},False),('float-exit',{'exit_code':1.0},False),('string-exit',{'exit_code':'1'},False),('wrong-exit',{'exit_code':0},False),('terminal',{'guest_exec_running_snapshot':False,'guest_exec_terminal_snapshot':True},True),('numeric-terminal0',{'guest_exec_terminal_snapshot':0},False),('numeric-terminal1',{'guest_exec_running_snapshot':False,'guest_exec_terminal_snapshot':1},False),('numeric-running1',{'guest_exec_running_snapshot':1},False),('numeric-running0',{'guest_exec_running_snapshot':0,'guest_exec_terminal_snapshot':True},False),('both-false',{'guest_exec_running_snapshot':False},False),('both-true',{'guest_exec_terminal_snapshot':True},False)]:
    row={'owner_cli_exit_code':1,'exit_code':1,'exit_code_role':'owner-refusal-not-guest-status','guest_exec_running_snapshot':True,'guest_exec_terminal_snapshot':False};row.update(updates)
    accepted=all(eval(compile(ast.Expression(node),'copied-type-check','eval'),{'row':row}) for node in selected)
    rows.append({'case':label,'accepted':accepted,'wanted':want})
print(json.dumps({'expressions':[ast.get_source_segment(source,n) for n in selected],'results':rows},indent=2))
if '--expect-fixed' in sys.argv and any(r['accepted'] is not r['wanted'] for r in rows):raise SystemExit(1)
