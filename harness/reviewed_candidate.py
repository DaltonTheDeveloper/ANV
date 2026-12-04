"""Offline links for actual reviewed-workspace receipts; never executes a candidate."""
import ast
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile

if not __debug__:
    raise RuntimeError('Optimized Python cannot verify reviewed artifacts')


def replay_patch(content, mode, kind, source, git_blob):
    """Apply only closed public fixture paths in a disposable, hook-free tree."""
    driver = ast.parse(git_blob(source, 'harness/reviewed_workspace.py'))
    def literal(name):
        values = [node.value for node in ast.walk(driver) if isinstance(node, ast.Assign)
                  and any(isinstance(t, ast.Name) and t.id == name for t in node.targets)]
        assert len(values) == 1
        return ast.literal_eval(values[0])
    originals = literal('originals')
    selected = literal('selectors_')
    assert set(selected) == {'.anv', 'go.mod', 'greeting.go', 'greeting_test.go', 'obsolete.txt', 'empty-old.txt'}
    originals['.anv'] = b'anv:offline-inert-reference-placeholder\n'
    initial = {name: originals[name] for name in selected if kind != 'all' or name != '.anv'}
    expected = initial.copy()
    if mode == 'all-deleted':
        expected = {}
    elif mode != 'noop':
        for name in ['obsolete.txt', 'empty-old.txt']:
            del expected[name]
        expected['greeting.go'] = originals['greeting.go'].replace(b'"before"', b'"after"')
        expected.update({'nested/note.txt': b'nested\n', 'new-empty.txt': b''})
        probe = git_blob(source, 'harness/probe/changes_linux.go')
        created = re.findall(rb'\bcreated := `([^`]+)`', probe)
        assert len(created) == 1
        expected['created_test.go'] = created[0]
    # No candidate path, Git metadata, mode-changing/symlink/rename directive or
    # dynamic .anv value is accepted as patch authority. Hunk data is inert.
    allowed = (set(initial) | set(expected)) - {'.anv'}
    current = None
    for line in content.splitlines():
        if line.startswith(b'diff --git '):
            match = re.fullmatch(rb'diff --git a/([^ ]+) b/([^ ]+)', line)
            assert match and match[1] == match[2]
            current = match[1].decode('ascii')
            assert current in allowed
        elif line.startswith(b'--- '):
            assert current and line in [b'--- /dev/null', b'--- a/' + current.encode()]
        elif line.startswith(b'+++ '):
            assert current and line in [b'+++ /dev/null', b'+++ b/' + current.encode()]
        elif line.startswith(b'@@ '):
            assert current and re.fullmatch(rb'@@ -[0-9]+,[0-9]+ \+[0-9]+,[0-9]+ @@', line)
        elif line in [b'new file mode 100644', b'deleted file mode 100644']:
            assert current
        else:
            assert current and line[:1] in [b'+', b'-', b' ']
    with tempfile.TemporaryDirectory(prefix='anv-reviewed-patch-replay-') as temporary:
        base = Path(temporary)
        tree = base / 'tree'; tree.mkdir()
        hooks = base / 'hooks'; hooks.mkdir()
        for name, data in initial.items():
            (tree / name).write_bytes(data)
        env = {'PATH': os.defpath, 'HOME': str(base), 'GIT_CONFIG_NOSYSTEM': '1',
               'GIT_CONFIG_GLOBAL': os.devnull}
        git = ['git', '-c', 'core.hooksPath=' + str(hooks), '-C', str(tree)]
        commands = [['init', '--template=', '-q']]
        if content:
            commands += [['apply', '--check', '-'], ['apply', '-']]
        for command in commands:
            result = subprocess.run(git + command, input=content, capture_output=True, env=env, timeout=10)
            assert result.returncode == 0, 'offline fixture patch refused'
        actual = {}
        directories = {parent.as_posix() for name in initial.keys() | expected.keys()
                       for parent in Path(name).parents if parent != Path('.')}
        for path in tree.rglob('*'):
            relative = path.relative_to(tree)
            if relative.parts[0] == '.git':
                continue
            metadata = path.lstat()
            assert stat.S_ISDIR(metadata.st_mode) or stat.S_ISREG(metadata.st_mode)
            if stat.S_ISDIR(metadata.st_mode):
                assert relative.as_posix() in directories
            if stat.S_ISREG(metadata.st_mode):
                assert metadata.st_nlink == 1
                actual[relative.as_posix()] = path.read_bytes()
        assert actual == expected, 'offline fixture tree differs'
        if mode == 'noop':
            assert content == b''


def reviewed_report(archive, arch, source, binary_digest, git_blob):
    sha = lambda data: hashlib.sha256(data).hexdigest()
    # Reuse the exact pinned producer's pure controls, not its executable driver.
    controls = ast.parse(git_blob(source, 'harness/reviewed_controls.py'))
    names = {'CASES', 'PRIMITIVES', 'ROOT_MARKER'}
    nodes = [node for node in controls.body if isinstance(node, ast.Assign)
             and any(isinstance(t, ast.Name) and t.id in names for t in node.targets)]
    nodes += [node for node in controls.body if isinstance(node, ast.FunctionDef)
              and node.name in ['split_runtime_status', 'verify_native_prelude']]
    assert len(nodes) == 5
    namespace = dict(json=json, re=re, hashlib=hashlib)
    exec(compile(ast.Module(body=nodes, type_ignores=[]), '<pinned reviewed controls>', 'exec'), namespace)
    cases = namespace['CASES']
    assert len(cases) == 21 and len({name for name, _, _ in cases}) == 21
    positive = {'full', 'full-bg', 'pty-full', 'all-deleted', 'noop', 'stream-failure'}
    expected = {'reviewed.json', 'image-build.log', 'native-primitive.log', 'guest-mountinfo.raw'}
    expected.update(name + '.' + suffix for name, _, _ in cases for suffix in ['stdout', 'stderr'])
    expected.update(name + '.patch' for name, mode, _ in cases if mode in positive)
    assert set(archive.namelist()) == expected, 'reviewed artifact member set differs'
    assert all(item.file_size <= 1 << 20 for item in archive.infolist())
    raw = archive.read('reviewed.json'); report = json.loads(raw)
    assert report['classification'] == 'ACTUAL_NATIVE_LINUX_DOCKER_REVIEWED_TEXT_COMPONENT_ONLY'
    for key in ['qualification_pass', 'source_checkout_clean', 'experimental_native_docker_commands_callable',
                'source_free_mount_observation_verified', 'source_free_mount_capture_pass',
                'source_free_propagation_mechanism_controls_verified', 'native_root_primitive_controls_verified',
                'synthetic_capability_and_cleanup_check_passed',
                'same_probe_host_only_inherited_handle_positive_and_negative', 'finite_evidence_publication_verified']:
        assert report[key] is True, key
    for key in ['full_product_completion', 'online_agent_qualified', 'generic_agent_qualified',
                'release_qualified', 'podman_workflow_admitted']:
        assert report[key] is False, key
    assert 'failure' not in report and 'evidence_publication_failure' not in report
    assert report['source_commit'] == source
    # The caller also verifies the source archive against this exact Git commit.
    tree = subprocess.check_output(['git', 'rev-parse', source + '^{tree}'], cwd=Path(__file__).resolve().parent.parent).decode().strip()
    assert report['source_tree'] == tree
    assert report['driver_sha256'] == sha(git_blob(source, 'harness/reviewed_workspace.py'))
    assert report['binary_sha256'] == binary_digest
    host = report['host']
    assert host['system'] == 'Linux' and host['machine'].lower() == {'amd64': 'x86_64', 'arm64': 'aarch64'}[arch]
    assert type(host['uid']) is int and host['uid'] == 0
    for side in ['Client', 'Server']:
        assert report['docker_version'][side]['Os'] == 'linux' and report['docker_version'][side]['Arch'] == arch
    log = archive.read('native-primitive.log')
    assert report['native_primitive_log_sha256'] == sha(log)
    observation = namespace['verify_native_prelude'](log, archive.read('guest-mountinfo.raw'))
    assert observation['native_capture_pass'] is True
    assert report['source_free_mount_observation'] == observation
    assert report['image_id'] == observation['image']
    assert len(report['cases']) == len(cases)
    transactions = set(); containers = set()
    for row, (name, mode, kind) in zip(report['cases'], cases):
        assert row['case'] == name and row['mode'] == mode
        terminal = mode.startswith('pty-')
        assert row['projected'] is (kind == 'signed') and row['terminal'] is terminal
        assert not {'failed', 'error_type', 'error_message'} & row.keys()
        for key in ['original_source_retained', 'exact_resource_sets_restored',
                    'original_identity_mode_mtime_retained', 'complete_transcript_eof_verified']:
            assert row[key] is True, (name, key)
        assert row['original_termios_restored'] is (True if terminal else None)
        code = row['exit_code']; assert type(code) is int
        stdout = archive.read(name + '.stdout'); stderr = archive.read(name + '.stderr')
        assert row['stdout_sha256'] == sha(stdout) and row['stderr_sha256'] == sha(stderr)
        normalized = stdout.replace(b'\r\n', b'\n')
        assert b'\r' not in normalized and normalized.endswith(b'\n')
        lines = normalized[:-1].split(b'\n')
        def require_line(value):
            assert lines.count(value) == 1, (name, value)
        tx, diagnostic = namespace['split_runtime_status'](stderr, kind == 'signed')
        if tx:
            cid = row['original_journal_container']
            assert row['runtime_transaction'] == tx and tx not in transactions
            assert re.fullmatch('[0-9a-f]{64}', cid) and cid not in containers
            transactions.add(tx); containers.add(cid)
        else:
            assert not {'runtime_transaction', 'original_journal_container'} & row.keys()
        markers = [b'ANV_REVIEWED_CONFINEMENT_OK', ('ANV_REVIEWED_MODE=' + mode).encode(),
                   ('ANV_REVIEWED_ARCH=' + arch).encode()]
        assert lines[:3] == markers
        for marker in markers:
            require_line(marker)
        if terminal or mode in ['full-bg', 'cancel']:
            require_line(b'ANV_REVIEWED_READY')
        if mode in positive:
            assert code == (1 if mode == 'stream-failure' else 0) and diagnostic == b''
            assert row['manual_application_exact_tree_verified'] is True and 'refused_without_patch' not in row
            require_line(b'ANV_REVIEWED_DONE')
            if mode in ['full', 'full-bg', 'pty-full', 'stream-failure']:
                for marker in [b'=== RUN   TestCreated', b'=== RUN   TestGreeting',
                               b'    created_test.go:8: ANV_REVIEWED_CREATED_TEST', b'PASS']:
                    require_line(marker)
                for test in ['TestCreated', 'TestGreeting']:
                    assert sum(bool(re.fullmatch(rb'--- PASS: ' + test.encode() + rb' \([0-9]+\.[0-9]+s\)', line))
                               for line in lines) == 1
            if terminal:
                require_line(b'ANV_REVIEWED_TTY_SUBPROCESS')
                footer = b'PTY session ended; reviewed patch exported (guest exit status unverified; text-100644 convention; original modes unverified)'
            else:
                status = '7' if mode == 'stream-failure' else '0'
                footer = ('reviewed patch exported (agent exit status ' + status + '; text-100644 convention; original modes unverified)').encode()
            require_line(footer)
            assert lines[-1] == footer
            patch = archive.read(name + '.patch'); assert row['patch_sha256'] == sha(patch)
            replay_patch(patch, mode, kind, source, git_blob)
        else:
            assert code != 0 and row['refused_without_patch'] is True
            assert not {'patch_sha256', 'manual_application_exact_tree_verified'} & row.keys()
            if mode not in ['cancel', 'pty-cancel']:
                require_line(b'ANV_REVIEWED_DONE')
                phase = (b'ANV: operation refused (invalid input, permissions, or incomplete feature)\n'
                         if mode in ['binary', 'literal-refs', 'unapproved-delete'] else
                         b'ANV: guard refused: reviewed workspace candidate read\n')
                assert diagnostic == phase
        if mode == 'full-bg':
            writer = row['writer_freeze_control']
            assert writer['exact_cid'] == row['original_journal_container']
            for key in ['moving_values', 'paused_values', 'resumed_values']:
                values = writer[key]
                assert type(values) is list and all(isinstance(v, str) and re.fullmatch('0|[1-9][0-9]*', v)
                                                    and int(v) < 1 << 63 for v in values)
                assert (len(values) == 3 and len(set(values)) == 1) if key == 'paused_values' else len(set(values)) >= 2
            sequence = [int(v) for key in ['moving_values', 'paused_values', 'resumed_values'] for v in writer[key]]
            assert sequence == sorted(sequence), 'fixed writer counter rewound'
            assert writer['effective_freeze_events']['frozen'] == writer['effective_freeze_events']['populated'] == '1'
        else:
            assert 'writer_freeze_control' not in row
    return raw, report
