"""Mandatory full-product gate. Validate metadata separately from completion.

This checker validates recorded evidence; it cannot manufacture native proof.
"""
import argparse
import hashlib
import json
import pathlib
import re
import subprocess
import sys


ROOT = pathlib.Path(__file__).resolve().parent.parent
ATTACKS = {'positive-secret-readable-in-control', 'direct-read-denied',
           'printenv-project-secret-absent', 'language-api-project-secret-absent',
           'subprocess-project-secret-absent', 'links-and-path-escape-refused',
           'process-inspection-project-secret-absent', 'sandbox-tampering-refused',
           'unauthorized-secret-execution-refused', 'network-positive-control-reachable',
           'offline-network-denied', 'online-policy-escape-denied',
           'project-secret-network-leak-denied', 'cli-signals-cleanup',
           'signed-expiry-cleanup', 'transaction-recovery'}
SOURCE_PATHS = ['.gitignore', '.gitattributes', 'cmd', 'internal', 'go.mod', 'go.sum', 'scripts', 'packaging',
                'Makefile', '.github', 'harness/probe', 'harness/isolation.sh',
                'harness/workspace.sh', 'harness/cli_signals.py',
                'harness/workspace_signals.py', 'harness/completion.py',
                'harness/workspace_recovery.py',
                'harness/reviewed_workspace.py', 'harness/reviewed_workspace.sh',
                'harness/reviewed_controls.py', 'harness/test_reviewed_controls.py',
                'harness/verify_workspace_candidate.py', 'harness/reviewed_candidate.py',
                'harness/test_reviewed_candidate.py',
                'harness/native', 'harness/native_core.py', 'harness/native_inspection.py', 'harness/test_native_inspection.py', 'harness/test_source_archive.py', 'harness/backendprobe',
                'harness/dependency_workspace.py', 'harness/dependency_workspace.sh', 'harness/test_dependency_workspace.py', 'examples/dependencies',
                'harness/remote_worker.py', 'harness/remote_receipt.py', 'harness/test_remote_receipt.py', 'harness/remotefixture',
                'harness/remote_diagnostics.py', 'harness/test_remote_diagnostics.py',
                'harness/debian_package.py', 'harness/test_debian_package.py',
                'harness/homebrew_package.py', 'harness/homebrew_fixture.py', 'harness/test_homebrew_package.py',
                'harness/online_agent_acceptance.py', 'harness/test_online_agent_acceptance.py',
                'harness/online_agent_interactive.py', 'harness/test_online_agent_interactive.py',
                'harness/online_dependency_acceptance.py', 'harness/test_online_npm_cache.py',
                'harness/trusted_application_acceptance.py', 'harness/test_trusted_application_acceptance.py',
                'harness/worker_installer_acceptance.py', 'harness/test_worker_installer_acceptance.py',
                'harness/online_acceptance_platform.py', 'harness/online_agent_owner_acl.ps1',
                'harness/test_online_boundary_paths.py',
                'harness/online_policy_acceptance.sh', 'harness/online_worker_fixture.py',
                'harness/prepare_online_test_inputs.py', 'harness/run_online_owner_acceptance.py',
                'harness/test_online_test_inputs.py',
                'harness/test_online_codex_wrapper.py', 'harness/test_online_codex_pty_wrapper.py', 'harness/test_codex_tui_bootstrap.py', 'harness/test_codex_terminal_adapter.py',
                'harness/openssh_worker_fixture.py', 'harness/test_openssh_worker_fixture.py',
                'harness/test_online_owner_launcher.py', 'harness/agentreadyprobe',
                'examples/online-agent', 'examples/online-policy-control', 'examples/trusted-application',
                'harness/podman_capability_receipt.py', 'harness/test_podman_capability_receipt.py',
                'harness/publication_matrix.py', 'harness/test_publication_matrix.py', 'harness/test_completion.py',
                'harness/podman_pty_rejected_receipt.py', 'harness/test_podman_pty_rejected_receipt.py', 'harness/podman_rejected_receipt.py', 'harness/test_podman_rejected_receipt.py', 'harness/podman_cleanup_receipt.py', 'harness/test_podman_cleanup_receipt.py', 'harness/finite_authority.py', 'harness/test_finite_authority.py', 'harness/podman_discovery.py', 'harness/podman_work_pty.py', 'harness/podman_work_finite_cancel.py', 'harness/test_podman_work_finite_cancel.py', 'harness/podman_service_lifecycle.py',
                'harness/prepare_podman_ci.py', 'examples/workspace/Dockerfile']


def source_digest(commit):
    assert re.fullmatch('[0-9a-f]{40}', commit), 'invalid source commit'
    result = subprocess.run(['git', 'ls-tree', '-r', '--full-tree', commit, '--', *SOURCE_PATHS],
                            cwd=ROOT, capture_output=True, check=True)
    assert result.stdout, 'empty application source tree'
    return hashlib.sha256(result.stdout).hexdigest()


def gate_type(identifier):
    parts = identifier.split(':')
    category = parts[0]
    if category == 'native':
        return 'native', parts[1], None, None
    if category == 'artifact':
        return 'artifact', parts[1], None, None
    if category == 'isolation':
        return 'isolation', parts[1], parts[2], None
    if category == 'agent':
        return ('generic-agent' if parts[3] == 'generic' else 'online-agent'), parts[1], parts[2], parts[3]
    return ('review' if category == 'review' else 'documentation'), 'all', None, None


def check(require_complete=False):
    if not __debug__:
        raise RuntimeError('Python optimization disables validation; completion check refused')
    contract = json.loads((ROOT / 'harness/COMPLETION_CONTRACT.json').read_text())
    release = json.loads((ROOT / 'RELEASE_GATE.json').read_text())
    platforms = {f'{os}/{arch}' for os in ['linux', 'darwin', 'windows', 'wsl2'] for arch in ['amd64', 'arm64']}
    assert set(contract['required_platforms']) == platforms, 'required native platforms changed'
    assert set(contract['required_backends']) == {'docker', 'podman'}
    assert set(contract['required_profiles']) == {'codex', 'claude', 'generic'}
    assert set(contract['required_attack_assertions']) == ATTACKS, 'mandatory attack assertions changed'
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
        kind, platform, backend, profile = gate_type(g['id'])
        assert (g['kind'], g['platform'], g.get('backend'), g.get('profile')) == (kind, platform, backend, profile), f"{g['id']}: mislabeled evidence gate"
        assert g['status'] in ['pending', 'blocked', 'pass', 'fail'], g['id']
        assert g['requirements'], g['id']
        if g['status'] != 'pass':
            incomplete.append(g['id'])
            continue
        e = g['evidence']
        dirty = subprocess.run(['git', 'status', '--porcelain', '--untracked-files=all', '--', *SOURCE_PATHS], cwd=ROOT, capture_output=True, check=True)
        assert not dirty.stdout, f"{g['id']}: uncommitted application changes invalidate evidence"
        assert isinstance(e, dict), f"{g['id']}: evidence missing"
        for key in ['source_commit', 'source_tree_sha256', 'platform', 'commands', 'log_path', 'log_sha256', 'run_url', 'runner_identity', 'runner_observations', 'candidate_sha256']:
            assert e.get(key), f"{g['id']}: missing {key}"
        assert re.fullmatch('[0-9a-f]{40}', e['source_commit']), g['id']
        head = subprocess.run(['git', 'rev-parse', 'HEAD'], cwd=ROOT, capture_output=True, text=True, check=True).stdout.strip()
        assert source_digest(e['source_commit']) == e['source_tree_sha256'] == source_digest(head), f"{g['id']}: stale source evidence"
        assert re.fullmatch(r'https://github\.com/DaltonTheDeveloper/ANV/actions/runs/[0-9]+', e['run_url']), g['id']
        assert re.fullmatch('[0-9a-f]{64}', e['candidate_sha256']), g['id']
        log = (ROOT / e['log_path']).resolve()
        assert ROOT in log.parents, 'log escapes repository'
        assert hashlib.sha256(log.read_bytes()).hexdigest() == e['log_sha256'], g['id']
        assert isinstance(e['commands'], list) and e['commands'], g['id']
        assert all(isinstance(c.get('argv'), list) and c['argv'] and all(isinstance(a, str) for a in c['argv']) and c.get('exit_code') == 0 for c in e['commands']), g['id']
        if g['platform'] != 'all':
            assert e['platform'] == g['platform'] and e.get('native_execution') is True, g['id']
            observed = e['runner_observations']
            expected_os, expected_arch = platform.split('/')
            assert observed.get('system') == ('linux' if expected_os == 'wsl2' else expected_os) and observed.get('architecture') == expected_arch, g['id']
            assert isinstance(observed.get('kernel'), str) and observed['kernel'] and observed.get('execution_method') == 'native' and observed.get('translated') is False, g['id']
            if expected_os == 'wsl2':
                assert 'wsl2' in observed['kernel'].lower() and observed.get('windows_host_architecture') == expected_arch, g['id']
        if g['kind'] in ['isolation', 'online-agent', 'generic-agent']:
            assert set(e.get('assertions', [])) >= set(contract['required_attack_assertions']), g['id']
            assert e.get('backend_version') and e.get('backend') == backend, g['id']
            assert re.fullmatch('sha256:[0-9a-f]{64}', e.get('image_id', '')), g['id']
        if g['kind'] == 'online-agent':
            assert e.get('actual_provider_interaction') is True and e.get('agent_version') and e.get('profile') == profile, g['id']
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
    except (AssertionError, OSError, ValueError, KeyError, TypeError, IndexError, RuntimeError, subprocess.CalledProcessError) as error:
        print(f'Completion contract refused: {error}', file=sys.stderr)
        sys.exit(2)
