"""Mandatory full-product gate. Validate metadata separately from completion.

This checker validates recorded evidence; it cannot manufacture native proof.
"""
import argparse
import hashlib
import json
import pathlib
import re
import sys


ROOT = pathlib.Path(__file__).resolve().parent.parent


def check(require_complete=False):
    contract = json.loads((ROOT / 'harness/COMPLETION_CONTRACT.json').read_text())
    release = json.loads((ROOT / 'RELEASE_GATE.json').read_text())
    platforms = {f'{os}/{arch}' for os in ['linux', 'darwin', 'windows', 'wsl2'] for arch in ['amd64', 'arm64']}
    assert set(contract['required_platforms']) == platforms, 'required native platforms changed'
    assert set(contract['required_backends']) == {'docker', 'podman'}
    assert set(contract['required_profiles']) == {'codex', 'claude', 'generic'}
    expected = {f'native:{p}' for p in platforms}
    for p in platforms:
        for b in contract['required_backends']:
            expected.add(f'isolation:{p}:{b}')
            expected.update(f'agent:{p}:{b}:{a}' for a in contract['required_profiles'])
    expected.update(f'artifact:{p}' for p in platforms if not p.startswith('wsl2/'))
    expected.update(['review:final', 'docs:product'])
    gates = contract['gates']
    assert {g['id'] for g in gates} == expected and len(gates) == len(expected), 'required gates missing/duplicated'
    incomplete = []
    for g in gates:
        assert g['status'] in ['pending', 'blocked', 'pass', 'fail'], g['id']
        assert g['requirements'], g['id']
        if g['status'] != 'pass':
            incomplete.append(g['id'])
            continue
        e = g['evidence']
        assert isinstance(e, dict), f"{g['id']}: evidence missing"
        for key in ['source_commit', 'platform', 'commands', 'log_path', 'log_sha256', 'run_url']:
            assert e.get(key), f"{g['id']}: missing {key}"
        assert re.fullmatch('[0-9a-f]{40}', e['source_commit']), g['id']
        log = (ROOT / e['log_path']).resolve()
        assert ROOT in log.parents, 'log escapes repository'
        assert hashlib.sha256(log.read_bytes()).hexdigest() == e['log_sha256'], g['id']
        assert all(c.get('argv') and c.get('exit_code') == 0 for c in e['commands']), g['id']
        if g['platform'] != 'all':
            assert e['platform'] == g['platform'] and e.get('native_execution') is True, g['id']
        if g['kind'] in ['isolation', 'online-agent', 'generic-agent']:
            assert set(e.get('assertions', [])) >= set(contract['required_attack_assertions']), g['id']
            assert e.get('backend_version') and e.get('image_id'), g['id']
        if g['kind'] == 'online-agent':
            assert e.get('actual_provider_interaction') is True and e.get('agent_version'), g['id']
    if incomplete:
        assert not release['release_ready'] and release['classification'] == 'BLOCKED', 'incomplete product claims readiness'
        print(f'Full product incomplete: {len(incomplete)}/{len(gates)} gates remain')
        if require_complete:
            print('\n'.join(incomplete))
            return 1
    else:
        print(f'All {len(gates)} mandatory product gates have evidence')
    return 0


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--require-complete', action='store_true')
    args = parser.parse_args()
    try:
        sys.exit(check(args.require_complete))
    except (AssertionError, OSError, ValueError, KeyError, TypeError) as error:
        print(f'Completion contract refused: {error}', file=sys.stderr)
        sys.exit(2)
