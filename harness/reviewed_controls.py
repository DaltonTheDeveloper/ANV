"""Closed acceptance controls; these never qualify the full product."""
import json
import hashlib
import os
import re
import stat

CASES = (
    ('legacy-full', 'full', 'legacy'), ('signed-full', 'full', 'signed'),
    ('signed-background', 'full-bg', 'signed'), ('legacy-pty', 'pty-full', 'legacy'),
    ('signed-pty', 'pty-full', 'signed'), ('all-deleted', 'all-deleted', 'all'),
    ('noop', 'noop', 'legacy'), ('stream-failure', 'stream-failure', 'legacy'),
) + tuple((mode, mode, 'signed') for mode in (
    'socket-delete', 'socket-create', 'fifo', 'symlink', 'hardlink', 'parent-link',
    'oversize', 'binary', 'literal-refs', 'unapproved-delete', 'pty-socket',
    'cancel', 'pty-cancel'))

PRIMITIVES = (
    'TestReviewedWorkspaceNativeCandidateRead',
    'TestReviewedWorkspaceNativeNoInheritance',
    'TestReviewedWorkspaceNativePIDAndClose',
    'TestReviewedWorkspaceClosedStandardInput',
    'TestReviewedWorkspaceNativeMountObservation',
    'TestReviewedWorkspaceNativeDaemonClosedFailures',
)
ROOT_MARKER = b'native_UID65534_present_empty_absence_verified=true'


def verify_native_prelude(data, guest_raw):
    assert data.endswith(b'PASS\n'), 'root primitive suite did not pass'
    assert b'no tests to run' not in data and b'--- SKIP:' not in data
    for name in PRIMITIVES:
        assert re.search(rb'^--- PASS: '+name.encode()+rb' \([0-9.]+s\)$', data, re.M), name
    for name in ('hard.txt', 'link.txt', 'dangling.txt', 'parent-link/child.txt',
                 'present.txt/child', 'pipe.txt', 'socket.txt', 'nested', 'oversize.txt'):
        assert re.search(rb'^    --- PASS: TestReviewedWorkspaceNativeCandidateRead/'+re.escape(name.encode())+rb' \([0-9.]+s\)$', data, re.M), name
    assert ROOT_MARKER in data, 'root positive controls were not executed'
    observations=re.findall(rb'ANV_REVIEWED_MOUNT_OBSERVATION=(\{[^\n]*\})$', data, re.M)
    assert len(observations)==1, 'missing/ambiguous source-free mount observation'
    observation=json.loads(observations[0])
    assert observation['scope']=='source-free metadata observation only'
    for key in ('original_handles_closed','resources_restored','original_frozen_brackets_verified','guest_mount_eperm'):
        assert observation[key] is True, 'source-free observation lacked '+key
    assert type(observation['native_capture_pass']) is bool
    assert re.fullmatch('[0-9a-f]{32}',observation['transaction'])
    assert re.fullmatch('[0-9a-f]{64}',observation['original_cid'])
    assert re.fullmatch('sha256:[0-9a-f]{64}',observation['image'])
    for key in ('host_mount_id','guest_mount_id','original_tmpfs_device','original_tmpfs_inode'):
        assert type(observation[key]) is int and 0<observation[key]<(1<<64),key
    rows={}
    for key in ('guest_work_rows','host_work_rows'):
        value=observation[key]
        assert type(value) is list and len(value)==1
        row=value[0]
        assert isinstance(row,str) and 0<len(row)<=4096 and '\n' not in row and '\r' not in row
        left,separator,right=row.partition(' - ')
        fields=left.split()
        assert separator and right and len(fields)>=6
        assert re.fullmatch('[1-9][0-9]*',fields[0])
        rows[key]=(row,fields)
    assert isinstance(guest_raw,bytes) and 0<len(guest_raw)<=1<<20
    assert type(observation['guest_table_bytes']) is int and observation['guest_table_bytes']==len(guest_raw)
    assert observation['guest_table_sha256']==hashlib.sha256(guest_raw).hexdigest()
    guest,guest_fields=rows['guest_work_rows'];_,host_fields=rows['host_work_rows']
    assert guest.encode() in guest_raw.split(b'\n'),'declared guest row absent from original bytes'
    assert int(guest_fields[0])==observation['guest_mount_id'] and int(host_fields[0])==observation['host_mount_id']
    assert guest_fields[4]=='/work'
    assert host_fields[4]=='/var/lib/docker/volumes/anv-work-'+observation['transaction']+'/_data'
    device=observation['original_tmpfs_device']
    # Linux dev_t encoding, independent of the replay machine's host OS.
    major=((device>>8)&0xfff)|((device>>32)&0xfffff000)
    minor=(device&0xff)|((device>>12)&0xffffff00)
    assert guest_fields[2]==host_fields[2]==str(major)+':'+str(minor)
    root_flags=[line.split()[5].decode() for line in guest_raw.split(b'\n') if len(line.split())>=6 and line.split()[4]==b'/']
    assert type(observation['guest_root_flags']) is list and observation['guest_root_flags']==root_flags
    assert 0<len(root_flags)<=8 and all(len(flags)<=256 for flags in root_flags)
    if observation['native_capture_pass']:
        control=observation['propagation_control']
        assert type(control) is dict
        propagation=' '.join(guest_fields[6:])
        assert control['guest_propagation']==propagation
        if propagation:
            assert re.fullmatch('master:[1-9][0-9]*',propagation)
            assert host_fields[6:]==['shared:'+propagation.removeprefix('master:')]
        assert type(control['guest_child_observed']) is bool and control['guest_child_observed']==bool(propagation)
        assert type(control['guest_marker_visible']) is bool and control['guest_marker_visible']==bool(propagation)
        for key in ('changed_expectation_refused','host_marker_read_positive','candidate_crossing_refused',
                    'current_and_collection_refused','original_state_restored'):
            assert control[key] is True,'missing actual propagation control '+key
    # These are receipt links, deliberately not a second mount-policy parser.
    # A guest row refused by Work must remain observable without admission.
    return observation


def split_runtime_status(data, expected):
    prefix=b'runtime transaction: '
    if not expected:
        assert prefix not in data, 'unexpected transaction status'
        return None, data
    match=re.match(rb'runtime transaction: ([0-9a-f]{32})\n', data)
    assert match and data.count(prefix)==1, 'missing, malformed or repeated original transaction'
    return match[1].decode(), data[match.end():]


def publish_evidence(directory, uid, gid, report, report_name="reviewed.json", allowed_names=None):
    """Publish a finite flat FD-checked set; failed finalization never qualifies.

    Failed storage cannot promise a durable error tombstone. A failed rewrite
    is explicitly unpublishable and the workflow must fail independently.
    """
    qualified=report['qualification_pass']
    report['qualification_pass']=False
    report['finite_evidence_publication_verified']=False
    allowed={'image-build.log', 'native-primitive.log', 'guest-mountinfo.raw'}
    allowed.update(name+'.'+suffix for name, _, _ in CASES for suffix in ('patch', 'stdout', 'stderr'))
    assert report_name in {'reviewed.json','remote-work.json'}
    if allowed_names is not None:
        assert type(allowed_names) is set and all(type(n) is str and '/' not in n and '\\' not in n and n not in ['', '.', '..', report_name] for n in allowed_names)
        allowed=allowed_names
    handles=[];result=None;root=None;root_identity=None;result_identity=None;failure=None
    def identity(fd):
        info=os.fstat(fd)
        return info.st_dev, info.st_ino
    def write_report(fd):
        data=(json.dumps(report, indent=2)+'\n').encode()
        assert len(data)<=1<<20
        os.lseek(fd, 0, os.SEEK_SET);os.ftruncate(fd, 0)
        position=0
        while position<len(data):
            written=os.write(fd, data[position:]);assert written>0
            position+=written
        os.fsync(fd)
    try:
        root=os.open(directory, os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
        handles.append(root);root_identity=identity(root)
        names=set(os.listdir(root))
        result=os.open(report_name, os.O_RDWR|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC, 0o600, dir_fd=root)
        handles.append(result);result_identity=identity(result)
        assert names <= allowed, 'unexpected evidence name'
        for name in sorted(names):
            fd=os.open(name, os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC, dir_fd=root)
            handles.append(fd)
            info=os.fstat(fd)
            assert stat.S_ISREG(info.st_mode) and info.st_nlink==1, 'unsafe evidence object'
            assert info.st_uid in (0, uid) and info.st_size<=1<<20, 'evidence owner or size'
        for fd in handles[1:]:
            os.fchown(fd, uid, gid);os.fchmod(fd, 0o600)
        os.fchown(root, uid, gid);os.fchmod(root, 0o700)
        report['qualification_pass']=qualified
        report['finite_evidence_publication_verified']=True
        write_report(result)
    except BaseException as error:
        failure=error
    finally:
        for fd in reversed(handles):
            try:os.close(fd)
            except BaseException as error:
                if failure is None:failure=error
    if failure is None:return
    report['qualification_pass']=False
    report['finite_evidence_publication_verified']=False
    report['evidence_publication_failure']={'type':type(failure).__name__, 'message':str(failure)}
    # After any write/sync/close failure, reopen only these exact original
    # evidence inodes to best-effort replace success with a failure record.
    # This is diagnostic publication, never restoration of runtime custody.
    recovery_root=recovery_result=None
    try:
        assert root_identity is not None and result_identity is not None
        recovery_root=os.open(directory, os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
        assert identity(recovery_root)==root_identity
        recovery_result=os.open(report_name, os.O_RDWR|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC, dir_fd=recovery_root)
        info=os.fstat(recovery_result)
        assert identity(recovery_result)==result_identity and stat.S_ISREG(info.st_mode) and info.st_nlink==1
        write_report(recovery_result)
    except BaseException:
        # A completed false JSON may already be readable even if its fsync
        # failed. If writes failed, the truncated/partial file cannot qualify.
        os.write(2, b'ANV acceptance evidence unpublishable: failure report storage did not complete; workflow failed\n')
    finally:
        for fd in (recovery_result, recovery_root):
            if fd is not None:
                try:os.close(fd)
                except OSError:pass  # Original failure remains authoritative.
    raise failure
