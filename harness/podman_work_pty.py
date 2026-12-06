"""Root fixture for real native Podman Tty Work, never public admission.

Owns one controlling PTY; only the Go owner's stderr carries its report.
All provider/source/patch/cleanup work is in the existing Go acceptance path.
"""
import base64
import errno
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import selectors
import stat
import struct
import subprocess
import sys
import termios
import time

if not __debug__:
    raise RuntimeError('Optimized Python cannot qualify Podman terminal work')


def complete_lines(content):
    return bytes(content).replace(b'\r\n', b'\n').split(b'\n')[:-1]


def journal_observation(root):
    """Read-only pacing/diagnostics, NOT journal admission, ACK or resume proof.

    A complete-looking file can precede its writer's successful sync/return.
    Final acceptance still requires the Go owner's full original receipt proof.
    Never acquire its lease or read source, keys, vault or container paths.
    """
    result = {'diagnostic_only_never_cleanup_or_resume': True, 'records': [], 'resize_ack_hints': 0}
    if root is None:
        return result
    directory = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        info = os.fstat(directory)
        assert info.st_uid == 0 and stat.S_IMODE(info.st_mode) == 0o700
        names = os.listdir(directory)
        assert len(names) <= 132, 'single private fixture transaction bound'
        records = sorted(name for name in names if re.fullmatch(r'[0-9a-f]{32}\.podman-v2\.[0-9]{3}\.json', name))
        assert len(records) <= 128
        result['observed_record_names'] = records
        previous_file, previous_sha, prefix = '', '', None
        for index, name in enumerate(records):
            if prefix is None:
                prefix = name[:43] # transaction + .podman-v2.
            assert name == prefix+f'{index:03d}.json', 'single contiguous diagnostic prefix'
            handle = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK, dir_fd=directory)
            try:
                before = os.fstat(handle)
                assert stat.S_ISREG(before.st_mode) and before.st_uid == 0 and stat.S_IMODE(before.st_mode) == 0o600 and before.st_nlink == 1
                assert before.st_size <= 20480
                raw = os.read(handle, 20481)
                after = os.fstat(handle)
                if (before.st_size, before.st_mtime_ns, before.st_ctime_ns) != (after.st_size, after.st_mtime_ns, after.st_ctime_ns):
                    break # in-progress publication is not yet a pacing hint
            finally:
                os.close(handle)
            try:
                row = json.loads(raw)
            except (ValueError, UnicodeError):
                break
            identity = f'unix:{before.st_dev}:{before.st_ino}'
            if row.get('domain') != 'ANV-PODMAN-WORKSPACE-JOURNAL-2' or row.get('sequence') != index or row.get('file_identity') != identity or row.get('previous_file_identity') != previous_file or row.get('previous_sha256') != previous_sha:
                break
            digest = hashlib.sha256(raw).hexdigest()
            result['records'].append({'name': name, 'sha256': digest, 'raw_base64': base64.b64encode(raw).decode(), 'kind': row.get('kind')})
            result['resize_ack_hints'] += row.get('kind') == 'exec-resize-ack'
            previous_file, previous_sha = identity, digest
        result['poison_present'] = any(name.endswith('.podman-v2.poison') for name in names)
    finally:
        os.close(directory)
    return result


def authority_modes(shard):
    if shard in ['pty-legacy-rejected','pty-signed-rejected']:
        return ['rejected-125','rejected-130','rejected-255']
    if shard in ['pty-legacy-hangup','pty-signed-hangup']:
        return ['owner-hangup']
    if shard in ['pty-legacy-detach','pty-signed-detach']:
        return ['owner-detach']
    if shard in ['pty-legacy-cancel','pty-signed-cancel']:
        return ['owner-sigterm']
    if shard == 'pty-legacy-authority':
        return ['plan-change']
    if shard == 'pty-signed-authority':
        return ['plan-change', 'signer-change']
    assert shard in ['pty-legacy', 'pty-signed']
    return ['full', 'stream-failure']


def work_classification(shard):
    if shard in ['pty-legacy-rejected','pty-signed-rejected']:
        return 'ACTUAL_NATIVE_PODMAN_PTY_REJECTED_RESULT_CLEANUP_COMPONENT_ONLY'
    if shard.endswith(('-cancel','-detach','-hangup')):
        return 'ACTUAL_NATIVE_PODMAN_OWNER_CANCEL_RETAINED_REFUSAL_ONLY'
    return ('ACTUAL_NATIVE_PODMAN_POSTRUN_AUTHORITY_REFUSAL_COMPONENT_ONLY'
            if shard.endswith('-authority') else 'ACTUAL_NATIVE_PODMAN_INTERACTIVE_NORMAL_COMPONENT_ONLY')


def assert_no_owner_result(terminal):
    for marker in [b'PTY session completed;', b'PTY session ended;', b'reviewed patch exported',
                   b'verified agent exit status', b'agent exit status']:
        assert marker not in terminal, 'owner authority refusal exposed success/export/status text'


def change_synthetic_authority(runtime_root, mode):
    """Only a fixed public review file in this newly generated root fixture."""
    assert mode in ['plan-change', 'signer-change']
    base = Path(runtime_root).parent
    assert base.name.startswith('anv-native-podman-work-')
    directory = os.open(base, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    parent = directory
    target = 'owner-plan.json'
    try:
        info = os.fstat(directory)
        assert info.st_uid == 0 and stat.S_IMODE(info.st_mode) == 0o700
        if mode == 'signer-change':
            parent = os.open('owner', os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=directory)
            info = os.fstat(parent)
            assert info.st_uid == 0 and stat.S_IMODE(info.st_mode) == 0o700
            target = 'owner.pub'
        fd = os.open(target, os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=parent)
        try:
            before = os.fstat(fd)
            assert stat.S_ISREG(before.st_mode) and before.st_uid == 0 and before.st_nlink == 1 and stat.S_IMODE(before.st_mode) == 0o600
            assert 0 < before.st_size <= 65536 and (mode != 'signer-change' or before.st_size == 32)
            original = os.read(fd, 65537)
            assert len(original) == before.st_size
            changed = bytes([original[0] ^ 1])+original[1:]
            assert os.pwrite(fd, changed, 0) == len(changed)
            os.fsync(fd)
            after = os.fstat(fd)
            assert (before.st_dev, before.st_ino, before.st_uid, before.st_nlink, before.st_mode, before.st_size) == (after.st_dev, after.st_ino, after.st_uid, after.st_nlink, after.st_mode, after.st_size)
            assert os.pread(fd, 65537, 0) == changed and changed != original
            return {'mode': mode, 'identity': f'unix:{before.st_dev}:{before.st_ino}',
                    'before_sha256': hashlib.sha256(original).hexdigest(),
                    'after_sha256': hashlib.sha256(changed).hexdigest(), 'synced': True}
        finally:
            os.close(fd)
    finally:
        if parent != directory:
            os.close(parent)
        os.close(directory)


def complete_retained_journal(root, row):
    """Post-exit exact namespace/identities, unlike partial live pacing hints."""
    tx = row['transaction']
    assert re.fullmatch(r'[0-9a-f]{32}',tx)
    expected = [tx+'.podman-v2.'+f'{i:03d}.json' for i in range(len(row['records']))]
    assert 0<len(expected)<=128
    observed = journal_observation(root)
    assert observed['observed_record_names']==expected and len(observed['records'])==len(expected)
    assert observed['poison_present'] is False and [r['raw_base64'] for r in observed['records']]==row['records']
    directory=os.open(root,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
    try:
        info=os.fstat(directory)
        assert info.st_uid==0 and stat.S_IMODE(info.st_mode)==0o700
        assert f'unix:{info.st_dev}:{info.st_ino}'==row['intent']['runtime_root_identity']
        assert sorted(os.listdir(directory))==sorted(expected+['.anv-runtime-state',tx+'.lease'])
        for name,key in [('.anv-runtime-state','runtime_marker_identity'),(tx+'.lease','lease_identity')]:
            fd=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=directory)
            try:
                item=os.fstat(fd)
                assert stat.S_ISREG(item.st_mode) and item.st_uid==0 and item.st_nlink==1 and stat.S_IMODE(item.st_mode)==0o600
                assert f'unix:{item.st_dev}:{item.st_ino}'==row['intent'][key]
            finally:
                os.close(fd)
        current=os.stat(root,follow_symlinks=False)
        assert stat.S_ISDIR(current.st_mode) and (current.st_dev,current.st_ino,current.st_uid,stat.S_IMODE(current.st_mode))==(info.st_dev,info.st_ino,0,0o700)
    finally:
        os.close(directory)
    observed['complete_exact_namespace_after_checker_exit']=True
    return observed


def request_owned_cancel(runtime_root, mode):
    base = Path(runtime_root).parent
    assert base.name.startswith('anv-native-podman-work-')
    directory = os.open(base, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        info = os.fstat(directory)
        assert info.st_uid == 0 and stat.S_IMODE(info.st_mode) == 0o700
        fd = os.open('owner-control', os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=directory)
        try:
            info = os.fstat(fd)
            assert stat.S_ISREG(info.st_mode) and info.st_uid == 0 and info.st_nlink == 1 and stat.S_IMODE(info.st_mode)==0o600 and info.st_size==0
            assert mode in ['owner-sigterm','owner-detach','owner-hangup']
            token = b'terminal-hangup\n' if mode=='owner-hangup' else b'detach-input\n' if mode=='owner-detach' else b'cancel-sigterm\n'
            assert os.pwrite(fd,token,0)==len(token)
            os.fsync(fd)
            assert os.pread(fd,33,0)==token
            return f'unix:{info.st_dev}:{info.st_ino}'
        finally:
            os.close(fd)
    finally:
        os.close(directory)


def terminal_unavailable_after_hangup(slave, original_identity):
    info = os.fstat(slave)
    assert stat.S_ISCHR(info.st_mode) and (info.st_dev,info.st_ino,info.st_rdev)==original_identity, 'original open terminal descriptor required'
    try:
        termios.tcgetattr(slave)
    except termios.error as error:
        assert error.args[0]==errno.EIO, 'terminal disappearance must be actual native EIO, not a lost descriptor'
        return True
    return False


def run_case(binary, shard, mode, deadline):
    hangup_case = mode=='owner-hangup'
    terminal_lost = False
    environment = {'PATH': '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin'}
    for name in ['ANV_PODMAN_SERVICE_PROFILE', 'ANV_PODMAN_WORK_IMAGE', 'ANV_PODMAN_WORK_CLI', 'ANV_PODMAN_WORK_SHARD']:
        assert os.environ.get(name)
        environment[name] = os.environ[name]
    environment['ANV_PODMAN_WORK_PTY_MODE'] = mode
    master, slave = os.openpty()
    slave_info = os.fstat(slave)
    original_identity = (slave_info.st_dev,slave_info.st_ino,slave_info.st_rdev)
    original = termios.tcgetattr(slave)
    set_size = lambda rows, cols: fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack('HHHH', rows, cols, 0, 0))
    set_size(24, 80)
    os.set_blocking(master, False) # test-owned master OFD; never borrowed owner IO
    terminal, diagnostics = bytearray(), bytearray()
    report = {'classification': work_classification(shard),
              'qualification_pass': False, 'public_work_admitted': False,
              'active_cancellation_cleanup_qualified': False, 'full_product_completion': False,
              'shard': shard, 'uid': os.geteuid(), 'interactions': [],
              'driver_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
              'original_termios_restored_before_fixture_cleanup': False}
    process = None
    selector = selectors.DefaultSelector()
    current = None
    diagnostic_offset = 0
    final_restored = None
    runtime_root = None
    started = time.monotonic()
    next_journal = 0.0
    observation = journal_observation(None)
    expected_names = [('true' if shard.startswith('pty-signed') else 'false')+'-'+mode]

    def restored_observation():
        if terminal_lost:
            assert terminal_unavailable_after_hangup(slave, original_identity)
            return False
        return termios.tcgetattr(slave)==original

    def setup():
        os.setsid()
        fcntl.ioctl(0, termios.TIOCSCTTY, 0)

    def pump(timeout):
        nonlocal current, diagnostic_offset, runtime_root
        events = selector.select(timeout)
        for key, _ in events:
            try:
                chunk = os.read(key.fd, 65536)
            except OSError as error:
                if error.errno == errno.EAGAIN:
                    continue
                if error.errno != errno.EIO or key.data != 'terminal':
                    raise
                chunk = b''
            if not chunk:
                selector.unregister(key.fd)
                continue
            (terminal if key.data == 'terminal' else diagnostics).extend(chunk)
            assert len(terminal)+len(diagnostics) <= 1 << 20, 'captured synthetic output bound'
        while b'\n' in diagnostics[diagnostic_offset:]:
            end = diagnostics.index(b'\n', diagnostic_offset)
            line = bytes(diagnostics[diagnostic_offset:end]).decode()
            diagnostic_offset = end+1
            if line.startswith('ANV_PODMAN_PTY_CASE_BEGIN='):
                name = line.split('=', 1)[1]
                assert current is None and name == expected_names[len(report['interactions'])]
                current = {'case': name, 'offset': 0, 'stage': 'ready', 'queries': 0,
                           'next_query': 0.0, 'stage_deadline': None, 'stage_times_seconds': {}, 'restored_before_fixture_cleanup': False}
            elif line.startswith('ANV_PODMAN_PTY_RUNTIME='):
                assert current is not None and runtime_root is None
                runtime_root = line.split('=', 1)[1]
                assert os.path.isabs(runtime_root) and Path(runtime_root).name == 'state'
            elif line.startswith('ANV_PODMAN_PTY_CONTROL_ACK='):
                action=line.split('=',1)[1]
                assert current is not None and action==mode and mode in ['owner-sigterm','owner-detach','owner-hangup'] and 'control_acknowledged' not in current
                current['control_acknowledged']=action
            elif line.startswith('ANV_PODMAN_PTY_CASE_END='):
                assert current and line.split('=', 1)[1] == current['case'] and current['stage'] == 'finish'
                restored = final_restored if slave is None else restored_observation()
                assert restored is (not hangup_case), 'restoration is unavailable only after actual hangup'
                current['restored_before_fixture_cleanup'] = restored
                if hangup_case:
                    assert terminal_lost
                    current['terminal_unavailable_after_hangup']=True
                report['interactions'].append(current)
                current = None
        return bool(events)

    try:
        process = subprocess.Popen([binary, '-test.run=^TestPodmanWorkNormalNative$', '-test.count=1', '-test.v'],
                                   stdin=slave, stdout=slave, stderr=subprocess.PIPE, preexec_fn=setup, env=environment)
        selector.register(master, selectors.EVENT_READ, 'terminal')
        selector.register(process.stderr, selectors.EVENT_READ, 'owner')
        while process.poll() is None:
            assert time.monotonic() < deadline, 'whole terminal fixture process bound'
            pump(.05)
            if current is None:
                continue
            observed = complete_lines(terminal)
            now = time.monotonic()
            # The successful Go fixture removes its state after CASE_END.
            # Never let a late diagnostic open race normal owner completion.
            if current['stage'] in ['initial-control', 'changed-control'] and now >= next_journal and runtime_root is not None:
                observation = journal_observation(runtime_root)
                next_journal = now+.25
            stage = current['stage']
            if stage == 'ready' and b'ANV_REVIEWED_READY' in observed:
                assert termios.tcgetattr(slave) != original, 'real raw owner terminal positive'
                assert b'ANV_REVIEWED_TTY_STDERR' in observed and b'ANV_REVIEWED_TTY_STDERR' not in diagnostics
                current['stage'] = 'initial-control'
            elif stage == 'initial-control' and observation['resize_ack_hints'] >= 1:
                current['stage'], current['stage_deadline'] = 'initial-size', now+10
            elif stage == 'initial-size' and b'ANV_REVIEWED_SIZE=24,80' in observed:
                if mode in ['owner-sigterm','owner-detach','owner-hangup']:
                    current['control_identity'] = request_owned_cancel(runtime_root, mode)
                    current['stage'], current['stage_deadline'] = ('hangup-control' if hangup_case else 'detach-control' if mode=='owner-detach' else 'finish'), now+90
                    continue
                set_size(40, 100)
                current['stage'], current['stage_deadline'] = 'changed-control', None
            elif stage=='hangup-control' and current.get('control_acknowledged')=='owner-hangup':
                assert termios.tcgetattr(slave)!=original
                selector.unregister(master)
                os.close(master)
                master=None
                terminal_lost=True
                assert terminal_unavailable_after_hangup(slave, original_identity)
                current['terminal_master_closed_after_ack']=True
                report['terminal_closed_by_owner_action']=True
                current['stage'],current['stage_deadline']='finish',now+90
            elif stage=='detach-control' and current.get('control_acknowledged')=='owner-detach':
                assert termios.tcgetattr(slave)!=original
                assert os.write(master,b'\x10\x11')==2
                current['detach_input_bytes_written']=2
                current['stage'], current['stage_deadline']='finish',now+90
            elif stage == 'changed-control' and observation['resize_ack_hints'] >= 2:
                current['stage'], current['stage_deadline'] = 'changed-size', now+10
            elif stage == 'changed-size' and b'ANV_REVIEWED_SIZE=40,100' in observed:
                os.write(master, b'\x03')
                current['stage'], current['stage_deadline'] = 'interrupt', now+10
            elif stage == 'interrupt' and b'ANV_REVIEWED_GUEST_INTERRUPT' in observed:
                if mode in ['plan-change', 'signer-change']:
                    assert runtime_root is not None
                    current['authority_mutation'] = change_synthetic_authority(runtime_root, mode)
                os.write(master, b'finish\n')
                current['stage'], current['stage_deadline'] = 'finish', None
            if stage != current['stage']:
                current['stage_times_seconds'][current['stage']] = round(now-started, 3)
            if current['stage'] in ['initial-size', 'changed-size'] and now >= current['next_query']:
                current['queries'] += 1
                assert current['queries'] <= 82, 'bounded paced geometry queries'
                os.write(master, b'size\n')
                current['next_query'] = now+.25
            if current['stage_deadline'] is not None:
                assert now < current['stage_deadline'], 'guest control observation deadline'
        # Measure before closing the parent slave. Hangup keeps a captured
        # prefix only; other cases require actual PTY EIO/EOF. All require
        # genuine protected owner-stderr EOF.
        final_restored = restored_observation()
        os.close(slave)
        slave = None
        drain_deadline = min(deadline, time.monotonic()+10)
        while selector.get_map():
            assert time.monotonic() < drain_deadline, 'complete terminal/owner EOF bound'
            pump(.05)
        report['exit_code'] = process.wait()
        report['original_termios_restored_before_fixture_cleanup'] = final_restored
        prefix = 'ANV_PODMAN_WORK_NORMAL_OBSERVATION='
        rows = [json.loads(line[len(prefix):]) for line in diagnostics.decode().splitlines() if line.startswith(prefix)]
        assert report['exit_code'] == 0 and current is None and len(report['interactions']) == 1
        assert report['original_termios_restored_before_fixture_cleanup'] is (not hangup_case)
        assert len(rows) == 1 and prefix.encode() not in terminal, 'owner-only report channel'
        cancel_case = shard.endswith(('-cancel','-detach','-hangup'))
        assert rows[0]['qualification_pass'] is (not cancel_case) and rows[0]['shard'] == shard
        if cancel_case:
            assert rows[0]['retained_refusal_pass'] is True
        assert rows[0]['expected_case_count'] == 1 and len(rows[0]['cases']) == 1
        assert rows[0]['cases'][0]['case'] == expected_names[0]
        report['work_observation'] = rows[0]
        if cancel_case:
            assert_no_owner_result(terminal) # captured prefix only after terminal hangup
            row = rows[0]['cases'][0]
            assert row['signal_receipt']['control_identity']==report['interactions'][0]['control_identity']
            assert report['interactions'][0]['control_acknowledged']==mode
            retained = complete_retained_journal(runtime_root,row) # AFTER every Go checker defer
            assert retained['poison_present'] is False
            assert [r['raw_base64'] for r in retained['records']]==row['records']
            report['retained_prefix_after_checker_exit'] = retained
            if hangup_case:
                report['captured_prefix_has_no_owner_result_text']=True
                report['terminal_capture_complete']=False
                report['terminal_restoration_observation']='unavailable-after-actual-hangup'
            else:
                report['owner_result_text_withheld'] = True
        elif shard.endswith('-rejected'):
            assert_no_owner_result(terminal)
            report['owner_result_text_withheld'] = True
            report['rejected_result_cleanup_only'] = True
        elif shard.endswith('-authority'):
            assert_no_owner_result(terminal)
            assert report['interactions'][0]['authority_mutation']['synced'] is True
            report['owner_result_text_withheld'] = True
        else:
            code = 7 if mode == 'stream-failure' else 0
            footer = f'PTY session completed; reviewed patch exported (verified agent exit status {code}; text-100644 convention; original modes unverified)'.encode()
            assert complete_lines(terminal).count(footer)==1, 'one exact actual CLI verified-status footer'
            report['owner_verified_status_footer_observed'] = True
        lines = complete_lines(terminal)
        for marker in ([] if cancel_case else [b'ANV_REVIEWED_TTY_SUBPROCESS', b'ANV_REVIEWED_DONE']):
            assert marker in lines, 'actual guest subprocess/edit/test completion'
        if not cancel_case:
            assert any(re.fullmatch(rb'[ \t]+created_test\.go:[1-9][0-9]*: ANV_REVIEWED_CREATED_TEST', line) for line in lines)
        else:
            assert b'ANV_REVIEWED_DONE' not in lines and b'ANV_REVIEWED_TTY_SUBPROCESS' not in lines
        report['interactions'][0]['end_offset'] = len(terminal)
        report['interactions'][0]['terminal_sha256'] = hashlib.sha256(terminal).hexdigest()
        report['terminal_eof'] = not hangup_case
        report['owner_stderr_eof'] = True
        assert b'synthetic-project-value' not in terminal, 'project secret absent from captured terminal bytes'
        report['qualification_pass'] = not cancel_case
        report['retained_refusal_pass'] = cancel_case
    except Exception as error:
        report['error_type'] = type(error).__name__
        report['error_stage'] = current['stage'] if current else 'owner/report'
        if current is not None:
            report['failed_interaction'] = dict(current)
        report['elapsed_seconds_before_cancel'] = round(time.monotonic()-started, 3)
        try:
            report['failure_journal_before_cancel'] = journal_observation(runtime_root)
        except Exception as snapshot_error:
            report['failure_journal_error_type'] = type(snapshot_error).__name__
        if process is not None and process.poll() is None:
            process.terminate() # fixture SIGTERM -> Go context; never provider/admin cleanup
            cancel_deadline = time.monotonic()+10
            while process.poll() is None and time.monotonic() < cancel_deadline:
                try:
                    pump(.05)
                except Exception:
                    break
            report['owner_joined_after_fixture_cancel'] = process.poll() is not None
        report['termios_restored_after_cancel_wait_before_forced_kill'] = final_restored if slave is None else restored_observation()
    finally:
        if process is not None and process.poll() is None:
            report['fixture_forced_kill'] = True
            process.kill() # fixture process only; never provider/admin cleanup
            process.wait()
        if 'error_type' in report:
            try:
                report['failure_journal_after_owner_exit'] = journal_observation(runtime_root)
            except Exception as snapshot_error:
                report['failure_journal_after_error_type'] = type(snapshot_error).__name__
        # Even a failed test retains its protected owner diagnostic output.
        if process is not None and process.stderr is not None and slave is not None:
            # Sample after owner exit/forced kill; never infer successful restore
            # from a pre-exit sample or from this fixture's following repair.
            report['original_termios_restored_before_fixture_cleanup'] = restored_observation()
            if not terminal_lost:
                termios.tcsetattr(slave, termios.TCSANOW, original)
            os.close(slave)
            slave = None
            drain_deadline = time.monotonic()+2
            try:
                while selector.get_map() and time.monotonic() < drain_deadline:
                    pump(.05)
            except Exception as drain_error:
                report['failure_drain_error_type'] = type(drain_error).__name__
        if process is not None and process.stderr is not None:
            process.stderr.close()
        # Record restoration BEFORE this fixture-only repair. No failed owner
        # can acquire successful restoration/cleanup from this finally block.
        if slave is not None and not terminal_lost:
            termios.tcsetattr(slave, termios.TCSANOW, original)
        selector.close()
        if master is not None:
            os.close(master)
        if slave is not None:
            os.close(slave)
    for label, content in [('terminal', terminal), ('owner_stderr', diagnostics)]:
        report[label+'_sha256'] = hashlib.sha256(content).hexdigest()
        report[label+'_base64'] = base64.b64encode(content).decode()
    return report


def main():
    assert os.geteuid() == 0, 'dedicated native root fixture required'
    assert len(sys.argv) == 2 and os.path.isabs(sys.argv[1])
    shard = os.environ.get('ANV_PODMAN_WORK_SHARD')
    modes = authority_modes(shard)
    deadline = time.monotonic()+900 # aggregate Go fixture budget is preserved
    cases = []
    for mode in modes:
        case = run_case(sys.argv[1], shard, mode, deadline)
        cases.append(case)
        if case.get('retained_refusal_pass' if shard.endswith(('-cancel','-detach','-hangup')) else 'qualification_pass') is not True:
            break
    passed = len(cases)==len(modes) and all(c.get('retained_refusal_pass' if shard.endswith(('-cancel','-detach','-hangup')) else 'qualification_pass') is True for c in cases)
    report = {'classification': work_classification(shard),
              'qualification_pass': passed and not shard.endswith(('-cancel','-detach','-hangup')),
              'rejected_result_cleanup_only': shard in ['pty-legacy-rejected','pty-signed-rejected'],
              'retained_refusal_pass': passed and shard.endswith(('-cancel','-detach','-hangup')),
              'public_work_admitted': False, 'active_cancellation_cleanup_qualified': False,
              'full_product_completion': False, 'shard': shard, 'uid': os.geteuid(),
              'driver_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
              'independent_owner_cases': True, 'case_reports': cases, 'interactions': [],
              'original_termios_restored_before_fixture_cleanup': all(c['original_termios_restored_before_fixture_cleanup'] is True for c in cases)}
    terminal, owner = bytearray(), bytearray()
    for case in cases:
        data = base64.b64decode(case['terminal_base64'], validate=True)
        for interaction in case['interactions']:
            copied = dict(interaction)
            copied['offset'] += len(terminal)
            if 'end_offset' in copied:
                copied['end_offset'] += len(terminal)
            report['interactions'].append(copied)
        terminal.extend(data)
        owner.extend(base64.b64decode(case['owner_stderr_base64'], validate=True))
    for label, content in [('terminal', terminal), ('owner_stderr', owner)]:
        report[label+'_sha256'] = hashlib.sha256(content).hexdigest()
        report[label+'_base64'] = base64.b64encode(content).decode()
    if passed:
        work = dict(cases[0]['work_observation'])
        work['cases'] = [row for case in cases for row in case['work_observation']['cases']]
        work['expected_case_count'] = len(modes)
        report['work_observation'] = work
    print(json.dumps(report, separators=(',', ':')))
    return 0 if passed else 1


if __name__ == '__main__':
    sys.exit(main())
