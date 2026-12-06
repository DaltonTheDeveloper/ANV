"""Synthetic evidence-parser controls only; no native/provider qualification."""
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
EVIDENCE = Path(__file__).resolve().parent
module = ast.parse((ROOT / 'harness/podman_discovery.py').read_text())
function = next(x for x in module.body if isinstance(x, ast.FunctionDef) and x.name == 'validate_forward_prototype')
namespace = dict(base64=base64, hashlib=hashlib, json=json, re=re)
exec(compile(ast.Module(body=[function], type_ignores=[]), '<synthetic-validator>', 'exec'), namespace)
validate = namespace[function.name]
positive = json.loads((EVIDENCE / '096-synthetic-validator-positive.json').read_text())
original_tx = '1'*32
image = positive['binding']['image'].removeprefix('sha256:')
expected = dict(positive['binding'], transaction=original_tx)
validate(positive, image, original_tx, expected)
print('PASS unchanged synthetic positive; not native evidence')


def renumber(events):
    ids = [x['connection'] for x in events if x['stage'] == 'request-write']
    mapping = {old: new+1 for new, old in enumerate(ids)}
    for event in events:
        if 'connection' in event:
            event['connection'] = mapping[event['connection']]


def remove_reads(report, count=None):
    events = report['trace']
    ids = {e['connection'] for e in events if e.get('method') == 'GET' and '/exec/' in e.get('resource', '') and (count is None or e['prefix']['record_count'] == count)}
    report['trace'] = [e for e in events if e.get('connection') not in ids]
    renumber(report['trace'])


for case in ['all-exec-reads-absent', 'created-read-absent', 'terminal-read-absent', 'created-read404', 'terminal-read404', 'preflight-after-create', 'prior-ack-after-next-request', 'ack-directory-before-close', 'inspect-before-create-reply']:
    report = copy.deepcopy(positive)
    events = report['trace']
    if case.endswith('reads-absent'):
        remove_reads(report)
    elif case == 'created-read-absent':
        remove_reads(report, 9)
    elif case == 'terminal-read-absent':
        remove_reads(report, 11)
    elif case in ['created-read404', 'terminal-read404']:
        count = 9 if case.startswith('created') else 11
        connection = next(e['connection'] for e in events if e.get('method') == 'GET' and '/exec/' in e.get('resource', '') and e['prefix']['record_count'] == count)
        next(e for e in events if e['stage'] == 'response-header' and e['connection'] == connection)['status'] = 404
    elif case == 'preflight-after-create':
        first = events[:6]
        del events[:6]
        index = next(i for i, e in enumerate(events) if e['stage'] == 'response-header' and e['prefix']['record_count'] == 3)+1
        events[index:index] = first
        renumber(events)
    elif case == 'prior-ack-after-next-request':
        moved = [e for e in events if e['prefix']['record_count'] == 4 and e['stage'] in ['file-close', 'directory-sync']]
        events[:] = [e for e in events if e not in moved]
        index = next(i for i, e in enumerate(events) if e['stage'] == 'response-header' and e['prefix']['record_count'] == 5)+1
        events[index:index] = moved
    elif case == 'ack-directory-before-close':
        close = next(i for i, e in enumerate(events) if e['stage'] == 'file-close' and e['prefix']['record_count'] == 4)
        directory = next(i for i, e in enumerate(events) if e['stage'] == 'directory-sync' and e['prefix']['record_count'] == 4)
        events[close], events[directory] = events[directory], events[close]
    elif case == 'inspect-before-create-reply':
        read_connection = next(e['connection'] for e in events if e.get('method') == 'GET' and '/exec/' in e.get('resource', '') and e['prefix']['record_count'] == 9)
        pair = [e for e in events if e.get('connection') == read_connection]
        events[:] = [e for e in events if e.get('connection') != read_connection]
        index = next(i for i, e in enumerate(events) if e['stage'] == 'response-header' and e['prefix']['record_count'] == 9)
        events[index:index] = pair
        renumber(events)
    try:
        validate(report, image, original_tx, expected)
    except (AssertionError, KeyError, TypeError, ValueError):
        print('PASS rejected '+case)
    else:
        raise AssertionError('accepted malformed synthetic evidence: '+case)
print('PASS all9 synthetic trace regressions')
