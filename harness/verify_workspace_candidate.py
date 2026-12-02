"""Replay six-native manual-workflow and candidate-byte PTY evidence offline.

Usage: python3 harness/verify_workspace_candidate.py INDEX ZIP_DIRECTORY REPORT
INDEX pins source_commit, native_run, pty_run and nine artifact id/name/run_id/digest
records. ZIP filenames are github-actions-artifact-ID.zip. No executable is run
or extracted. Historical PTY and exact-source rules are reused from pinned Git
functions; this checker does not qualify Podman, online agents or full release.
Optional reviewed_run requires two additional reviewed-workspace artifacts and
qualifies their 42 actual native Linux cases only when linked to candidate bytes.
"""
import argparse
import ast
import gzip
import hashlib
import io
import json
from pathlib import Path, PurePosixPath
import re
import stat
import subprocess
import tarfile
import tempfile
import zipfile
from reviewed_candidate import reviewed_report

ROOT = Path(__file__).resolve().parent.parent
# Evidence118 was committed after its tested product source8d9f6d7.
PTY_RULES = '27950d8a89e4bd682fc2cdd1e6f476289f4734f1'
TARGETS = [system+'-'+arch for system in ['linux', 'darwin', 'windows']
           for arch in ['amd64', 'arm64']]


def sha(data):
    return hashlib.sha256(data).hexdigest()


def git_blob(source, name):
    return subprocess.check_output(['git', 'show', source+':'+name], cwd=ROOT)


def pinned_function(source, filename, name, namespace):
    parsed = ast.parse(git_blob(source, filename))
    nodes = [node for node in parsed.body if isinstance(node, ast.FunctionDef) and node.name == name]
    assert len(nodes) == 1
    exec(compile(ast.Module(body=nodes, type_ignores=[]), '<pinned-'+name+'>', 'exec'), namespace)
    return namespace[name]


def checked_zip(directory, item):
    assert type(item['id']) is int and item['id'] > 0
    assert re.fullmatch('sha256:[0-9a-f]{64}', item['digest'])
    data = (directory/f"github-actions-artifact-{item['id']}.zip").read_bytes()
    assert 'sha256:'+sha(data) == item['digest'], 'ZIP digest mismatch'
    archive = zipfile.ZipFile(io.BytesIO(data))
    names = archive.namelist()
    assert len(names) == len(set(names)) and sum(i.file_size for i in archive.infolist()) < 150 << 20
    for info in archive.infolist():
        path = PurePosixPath(info.filename)
        assert info.filename and not path.is_absolute() and '\\' not in info.filename
        assert all(part not in ['', '.', '..'] for part in info.filename.split('/'))
        kind = stat.S_IFMT(info.external_attr >> 16)
        assert kind in [0, stat.S_IFREG], 'directory/link/special ZIP member'
    return archive


def checksums(archive, prefix=''):
    names = set()
    for line in archive.read(prefix+'SHA256SUMS').decode().splitlines():
        digest, name = line.split(None, 1)
        assert re.fullmatch('[0-9a-f]{64}', digest) and name not in names
        assert sha(archive.read(prefix+name)) == digest
        names.add(name)
    assert names == {name.removeprefix(prefix) for name in archive.namelist()
                     if name.startswith(prefix)}-{'SHA256SUMS'}


def manual_commands(report, target):
    commands = report['commands']
    norm = lambda value: value.replace('\\', '/')
    builds = [c for c in commands if len(c['argv']) == 3 and c['argv'][1] == 'scripts/build-release.sh']
    assert len(builds) == 2 and all(type(c['exit_code']) is type(c['expected_exit_code']) is int
                                 and c['exit_code'] == c['expected_exit_code'] == 0 for c in builds)
    paths = [norm(c['argv'][2]) for c in builds]
    root = paths[0].removesuffix('/build-a')
    assert paths == [root+'/build-a', root+'/build-b']
    binary = root+'/anv'+('.exe' if target.startswith('windows-') else '')
    def matching(argv, status):
        return [c for c in commands if [norm(a) for a in c['argv']] == argv
                and type(c['exit_code']) is type(c['expected_exit_code']) is int
                and c['exit_code'] == c['expected_exit_code'] == status]
    plans = [c for c in commands if len(c['argv']) == 8
             and norm(c['argv'][0]) == binary and c['argv'][1] == 'project-change-plan'
             and c['exit_code'] == c['expected_exit_code'] == 0]
    assert len(plans) == 1
    plan = plans[0]
    args = [norm(a) for a in plan['argv']]
    base = args[5].removesuffix('/changes.json')
    assert args[2:4] == [base+'/migration-owner/owner.pub', base+'/projected-snapshot']
    assert args[5:] == [base+'/changes.json', 'new.txt,empty.txt', 'main.txt']
    assert re.fullmatch('[0-9a-f]{64}', args[4])
    raw = json.dumps(dict(version=1, snapshot=args[4], mode_convention='text-100644',
                          create=['empty.txt', 'new.txt'], delete=['main.txt']), separators=(',', ':')).encode()
    digest = sha(raw)
    assert plan['stdout'] == digest+'\n' and plan['stderr'] == ''
    export = [binary, 'project-export-changes', *args[2:4], base+'/manual-edited',
              args[4], args[5], digest, base+'/review.patch']
    success = matching(export, 0)
    assert len(success) == 1 and success[0]['stderr'] == ''
    assert success[0]['stdout'] == 'manual review patch exported (text-100644 convention; original modes unverified)\n'
    assert len(matching(export, 1)) == 1, 'exclusive output refusal missing'
    bad = export.copy(); bad[-2:] = ['0'*64, base+'/refused-change.patch']
    assert len(matching(bad, 1)) == 1, 'wrong review digest refusal missing'
    keyed = [binary, '--key-file', base+'/key-files/vault.key', *export[1:-1], base+'/refused-change.patch']
    assert len(matching(keyed, 1)) == 1, 'key-bearing command refusal missing'
    git = ['git', '-c', 'core.hooksPath='+base+'/empty-hooks', '-C', base+'/manual-apply']
    assert len(matching(git+['init', '--template=', '-q'], 0)) == 1
    assert len(matching(git+['apply', '--check', export[-1]], 0)) == 1
    assert len(matching(git+['apply', export[-1]], 0)) == 1


def verify(index, zip_directory):
    source = index['source_commit']
    assert re.fullmatch('[0-9a-f]{40}', source)
    assert type(index['native_run']) is type(index['pty_run']) is int
    assert index['native_run'] > 0 and index['pty_run'] > 0 and index['native_run'] != index['pty_run']
    expected = {**{'native-core-'+target: index['native_run'] for target in TARGETS},
                'anv-six-native-development-candidate': index['native_run'],
                **{'pty-workspace-'+arch: index['pty_run'] for arch in ['amd64', 'arm64']}}
    if 'reviewed_run' in index:
        assert type(index['reviewed_run']) is int and index['reviewed_run'] > 0
        assert index['reviewed_run'] not in [index['native_run'], index['pty_run']]
        expected.update({'reviewed-workspace-'+arch: index['reviewed_run'] for arch in ['amd64', 'arm64']})
    items = index['artifacts']
    assert len(items) == len(expected) and len({item['id'] for item in items}) == len(expected)
    assert len({item['name'] for item in items}) == len(expected)
    assert {item['name']: item['run_id'] for item in items} == expected
    namespace = dict(SOURCE=source, sha=sha, re=re, json=json)
    pty_report = pinned_function(PTY_RULES, 'harness/evidence/118-verify-artifacts.py', 'pty_report', namespace)
    namespace = dict(hashlib=hashlib, gzip=gzip, io=io, pathlib=__import__('pathlib'),
                     subprocess=subprocess, tarfile=tarfile)
    verify_source = pinned_function(source, 'scripts/assemble-candidate.py', 'verify_source', namespace)
    observed, candidates, native_reports, pty, reviewed = [], {}, {}, {}, {}
    with tempfile.TemporaryDirectory(prefix='anv-candidate-replay-') as temporary:
        repo = Path(temporary)/'repo'
        subprocess.run(['git', 'clone', '--quiet', '--shared', '--no-checkout', str(ROOT), str(repo)], check=True)
        subprocess.run(['git', '-C', str(repo), 'update-ref', '--no-deref', 'HEAD', source], check=True)
        source_cache = set()

        def exact_source(archive, prefix):
            data = archive.read(prefix+'anv-source.tar.gz')
            digest = sha(data)
            if digest not in source_cache:
                with gzip.GzipFile(fileobj=io.BytesIO(data)) as stream:
                    assert len(stream.read((256 << 20)+1)) <= 256 << 20
                path = Path(temporary)/'source.tar.gz'
                path.write_bytes(data)
                verify_source(path, source, repo)
                source_cache.add(digest)
            assert archive.read(prefix+'SOURCE_COMMIT') == (source+'\n').encode()

        for item in items:
            if item['name'] != 'anv-six-native-development-candidate':
                continue
            with checked_zip(zip_directory, item) as archive:
                checksums(archive)
                exact_source(archive, '')
                provenance = json.loads(archive.read('NATIVE_PROVENANCE.json'))
                assert provenance['classification'] == 'DEVELOPMENT_NATIVE_CORE_ONLY'
                assert provenance['source_commit'] == source
                assert provenance['full_product_completion'] is False and provenance['publication_authorized'] is False
                assert len(provenance['targets']) == 6
                assert {row['target'] for row in provenance['targets']} == {target.replace('-', '/') for target in TARGETS}
                for target in TARGETS:
                    name = 'anv-'+target+('.exe' if target.startswith('windows-') else '')
                    candidates[target] = archive.read(name)
                observed.append(dict(name=item['name'], provenance_sha256=sha(archive.read('NATIVE_PROVENANCE.json'))))

        for item in items:
            name = item['name']
            with checked_zip(zip_directory, item) as archive:
                if name.startswith('reviewed-workspace-'):
                    arch = name.removeprefix('reviewed-workspace-')
                    raw, report = reviewed_report(archive, arch, source, sha(candidates['linux-'+arch]), git_blob)
                    reviewed[arch] = report
                    observed.append(dict(name=name, report_sha256=sha(raw), cases=21,
                                         binary_sha256=report['binary_sha256'], offline_patch_trees_replayed=8))
                elif name.startswith('pty-workspace-'):
                    arch = name.removeprefix('pty-workspace-')
                    raw, report = pty_report(archive, arch)
                    assert report['runtime']['binary_sha256'] == sha(candidates['linux-'+arch]), 'PTY/candidate bytes differ'
                    pty[arch] = report
                    observed.append(dict(name=name, report_sha256=sha(raw), cases=8,
                                         binary_sha256=report['runtime']['binary_sha256']))
                elif name.startswith('native-core-'):
                    target = name.removeprefix('native-core-')
                    raw = archive.read('native-core.json')
                    report = json.loads(raw)
                    assert report['source_commit'] == source and report['target'] == target.replace('-', '/')
                    runner = report['runner_observations']
                    assert runner['system']+'/'+runner['architecture'] == report['target']
                    assert runner['execution_method'] == 'native' and runner['translated'] is False
                    assert all(type(c['exit_code']) is type(c['expected_exit_code']) is int
                               and c['exit_code'] == c['expected_exit_code']
                               and isinstance(c['argv'], list) and c['argv']
                               and all(isinstance(a, str) for a in c['argv'])
                               and isinstance(c['stdout'], str) and isinstance(c['stderr'], str)
                               for c in report['commands'])
                    tests = [c for c in report['commands'] if c['argv'] == ['go', 'test', '-count=1', '-v', './...']]
                    assert len(tests) == 1 and tests[0]['exit_code'] == 0
                    for test in ['TestReviewedChangePlanAuthorityAndAliases', 'TestReviewedChangesGitRoundTripAndEmptyPresence',
                                 'TestReviewedChangesManualRefusals', 'TestReviewedChangesCLIManualAndProjection',
                                 'TestReviewedChangesManualRefusals/symlink', 'TestReviewedChangesManualRefusals/hardlink',
                                 'TestReviewedChangesManualRefusals/parent-link']:
                        assert '--- PASS: '+test+' (' in tests[0]['stdout'], test
                    if not target.startswith('windows-'):
                        for child in ['hello.txt', 'added.txt']:
                            assert '--- PASS: TestReviewedChangesSocketIsNotAbsence/'+child+' (' in tests[0]['stdout']
                    for flag in ['two_clean_native_builds_identical', 'install_uninstall_and_tamper_refusal_verified',
                                 'migration_archive_lifecycle_and_signed_projection_verified',
                                 'workspace_journal_native_storage_lease_and_cli_verified',
                                 'manual_reviewed_changes_native_cli_verified']:
                        assert report[flag] is True, flag
                    manual_commands(report, target)
                    linked = next(row for row in provenance['targets'] if row['target'] == report['target'])
                    assert linked['manual_reviewed_changes_native_cli_verified'] is True
                    assert linked['report_sha256'] == sha(raw)
                    assert linked['candidate_sha256'] == report['candidate_sha256'] == sha(candidates[target])
                    binary = 'anv-'+target+('.exe' if target.startswith('windows-') else '')
                    assert archive.read('anv'+('.exe' if target.startswith('windows-') else '')) == candidates[target]
                    for prefix in ['build-a/', 'build-b/']:
                        checksums(archive, prefix)
                        exact_source(archive, prefix)
                        assert archive.read(prefix+binary) == candidates[target]
                    members = {n.removeprefix('build-a/') for n in archive.namelist() if n.startswith('build-a/')}
                    assert members == {n.removeprefix('build-b/') for n in archive.namelist() if n.startswith('build-b/')}, 'native build member sets differ'
                    for member in members:
                        assert archive.read('build-a/'+member) == archive.read('build-b/'+member)
                    native_reports[target] = report
                    observed.append(dict(name=name, report_sha256=sha(raw), binary_sha256=sha(candidates[target])))
    assert len(native_reports) == 6 and len(pty) == 2 and len(observed) == len(expected)
    assert len(reviewed) == (2 if 'reviewed_run' in index else 0)
    return dict(classification=('SIX_NATIVE_MANUAL_PTY_AND_REVIEWED_CHANGES_COMPONENT_ONLY' if reviewed else
                                'SIX_NATIVE_MANUAL_AND_LINUX_DOCKER_PTY_COMPONENT_ONLY'),
                source_commit=source, full_product_completion=False, publication_authorized=False,
                manual_native_targets=sorted(native_reports), actual_pty_cases=16,
                linux_pty_candidate_bytes_identical=True, pty_rules_source=PTY_RULES,
                actual_reviewed_workspace_cases=42 if reviewed else 0,
                linux_reviewed_candidate_bytes_identical=bool(reviewed),
                binary_checksums={target: sha(data) for target, data in sorted(candidates.items())},
                artifacts=items, observations=observed)


def main():
    if not __debug__:
        raise RuntimeError('Optimized Python cannot verify artifacts')
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('index', type=Path)
    parser.add_argument('zip_directory', type=Path)
    parser.add_argument('report', type=Path)
    args = parser.parse_args()
    result = verify(json.loads(args.index.read_text()), args.zip_directory)
    result['verifier_sha256'] = sha(Path(__file__).read_bytes())
    result['reviewed_verifier_sha256'] = sha(Path(__file__).with_name('reviewed_candidate.py').read_bytes())
    with args.report.open('x') as output:
        output.write(json.dumps(result, indent=2)+'\n')
    print('PASS: '+str(len(result['artifacts']))+' ZIPs; six native manual workflows/build pairs/exact source;16 actual candidate-byte Docker PTY cases;'+str(result['actual_reviewed_workspace_cases'])+' reviewed native cases; full release BLOCKED')


if __name__ == '__main__':
    main()
