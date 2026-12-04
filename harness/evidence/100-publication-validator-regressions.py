"""Portable synthetic parser controls; no native/provider qualification."""
import ast
import base64
import copy
import hashlib
import json
from pathlib import Path
import re

if not __debug__:
    raise SystemExit('Optimized Python cannot verify evidence')
ROOT = Path(__file__).resolve().parents[2]
module = ast.parse((ROOT / 'harness/podman_discovery.py').read_text())
function = next(x for x in module.body if isinstance(x, ast.FunctionDef) and x.name == 'validate_local_publication_fault')
namespace = dict(base64=base64, hashlib=hashlib, json=json, re=re)
exec(compile(ast.Module(body=[function], type_ignores=[]), '<synthetic-publication-validator>', 'exec'), namespace)
validate = namespace[function.name]
basic = json.loads((Path(__file__).parent / '096-synthetic-validator-positive.json').read_text())
original_tx = '1'*32
image = basic['binding']['image'].removeprefix('sha256:')
expected = dict(basic['binding'], transaction=original_tx)


def positive(scenario):
    sync = scenario == 'sync-before-exec'
    tx = hashlib.sha256(('ANV-LIVE-PUBLICATION-FAULT-1/'+scenario+'/'+original_tx).encode()).hexdigest()[:32]
    binding = dict(expected, transaction=tx)
    old = [json.loads(base64.b64decode(value)) for value in basic['records']]
    records = copy.deepcopy(old[:8] + (old[8:9] if sync else old[20:22]))
    records[0]['intent']['binding'] = binding
    records[7]['retirement']['binding'] = binding
    raw = []
    for index, record in enumerate(records):
        record['sequence'] = index
        record['previous_file_identity'] = records[index-1]['file_identity'] if index else ''
        record['previous_sha256'] = hashlib.sha256(raw[-1]).hexdigest() if index else ''
        raw.append(json.dumps(record, separators=(',', ':')).encode())
    events = copy.deepcopy([event for event in basic['trace'] if event['prefix']['record_count'] <= 8 or not sync and event['prefix']['record_count'] in [21,22] and '/archive?' not in event.get('resource','') and event['stage'] in ['file-sync','file-close','directory-sync','request-write','response-header']])
    # The basic archive response shares count22. Keep only connections whose
    # corresponding request survived, never an orphan response.
    request_ids = {event['connection'] for event in events if event['stage'] == 'request-write'}
    events = [event for event in events if 'connection' not in event or event['connection'] in request_ids]
    if sync:
        event = copy.deepcopy(next(event for event in basic['trace'] if event['stage'] == 'file-sync' and event['prefix']['record_count'] == 9))
        events.append(event)
    ids = [event['connection'] for event in events if event['stage'] == 'request-write']
    renumber = {value:index+1 for index,value in enumerate(ids)}
    for event in events:
        prefix = event['prefix']
        count = prefix['record_count']
        if count in [21,22]:
            count -= 12
        prefix.update(record_count=count, tail_sha256=hashlib.sha256(raw[count-1]).hexdigest())
        if 'connection' in event:
            event['connection'] = renumber[event['connection']]
        if 'resource' in event:
            event['resource'] = event['resource'].replace(basic['transaction'], tx)
    checks = {key:True for key in ['native_proc_and_cgroup2','pidfd_and_birth_binding','uid_caps_nnp_seccomp','private_namespaces','loopback_only_network','readonly_root_bounded_tmpfs','effective_resources','effective_freezer_state']}
    return dict(classification='SCOPED_NATIVE_LOCAL_PUBLICATION_REFUSAL_ONLY', scenario=scenario,
                transaction=tx, container=basic['container'], binding=binding,
                original_identity=basic['original_identity'], injected=True,
                published_records=[base64.b64encode(value).decode() for value in raw[:8 if sync else 10]],
                unpromoted_tail=base64.b64encode(raw[8]).decode() if sync else None,
                journal_poisoned=sync, fixture_deadline_exceeded=False,
                phase_observation=dict(identity=dict(pid=0,birth='',cgroup=''),frozen=False,checks=None) if sync else dict(identity=basic['original_identity'],frozen=False,checks=checks),
                administrator_unpause=not sync, trace=events, producer_post_count=3 if sync else 4,
                subsequent_requests=0, result_withheld=True, export_withheld=True, local_handles_closed=True,
                immutable_cleanup_refused=True, administrator_exact_teardown=True,
                administrator_scope='separate-fixture-normal-acknowledged-receipts-only',
                full_fault_matrix_qualified=False, action_barrier=False, provider_recovery=False, workspace_admission=False)


controls = ['empty-trace','missing-post','bad-status','prefix-hash','early-next-record','missing-directory','missing-preflight','deadline','subsequent-io','result-leak','cleanup-missing','promoted-tail','authority','wrong-phase','wrong-check-name']
for scenario in ['sync-before-exec', 'phase-during-ack']:
    report = positive(scenario)
    validate(report, scenario, image, original_tx, expected)
    print('PASS synthetic positive '+scenario+'; not native evidence')
    for case in controls:
        changed = copy.deepcopy(report)
        if case == 'empty-trace':
            changed['trace'] = []
        elif case in ['missing-post','missing-preflight']:
            method = 'POST' if case == 'missing-post' else 'GET'
            connection = next(e['connection'] for e in changed['trace'] if e.get('method') == method)
            changed['trace'] = [e for e in changed['trace'] if e.get('connection') != connection]
        elif case == 'bad-status':
            next(e for e in changed['trace'] if e['stage'] == 'response-header')['status'] = 500
        elif case == 'prefix-hash':
            changed['trace'][0]['prefix']['tail_sha256'] = '0'*64
        elif case == 'early-next-record':
            events = changed['trace']
            moved = next(e for e in events if e['stage'] == 'directory-sync' and e['prefix']['record_count'] == 4)
            events.remove(moved)
            index = next(index for index,e in enumerate(events) if e['stage'] == 'file-sync' and e['prefix']['record_count'] == 5)
            events.insert(index+1,moved)
        elif case == 'missing-directory':
            changed['trace'] = [e for e in changed['trace'] if e['stage'] != 'directory-sync']
        elif case == 'deadline':
            changed['fixture_deadline_exceeded'] = True
        elif case == 'subsequent-io':
            changed['subsequent_requests'] = 1
        elif case == 'result-leak':
            changed['result_withheld'] = False
        elif case == 'cleanup-missing':
            changed['administrator_exact_teardown'] = False
        elif case == 'promoted-tail':
            changed['published_records'].append(changed['unpromoted_tail'] or changed['published_records'][-1])
        elif case == 'authority':
            changed['action_barrier'] = True
        elif case == 'wrong-phase':
            changed['phase_observation']['frozen'] = True
        elif case == 'wrong-check-name':
            changed['phase_observation']['checks'] = {str(index):True for index in range(8)}
        try:
            validate(changed, scenario, image, original_tx, expected)
        except (AssertionError, KeyError, TypeError, ValueError):
            print('PASS rejected '+scenario+'/'+case)
        else:
            raise AssertionError('accepted malformed synthetic evidence: '+scenario+'/'+case)
print('PASS both synthetic positives and30 negative controls; no native acceptance')
