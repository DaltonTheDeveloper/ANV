"""Bounded read-only failure hints. Never receipts or recovery/cleanup authority.

Only fixture-owned native journal names and fixed peer counters are observed.
No raw JSON, program/source output, configuration, keys or process/engine data.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import stat

ENTRY_LIMIT = 256
BYTE_LIMIT = 2 << 20
FILE_LIMIT = 20480
KINDS = set(('intent provider-gates-begin provider-work-begin volume-start volume-ack '
             'container-start container-candidate container-ack start-begin start-ack start-ack-native '
             'exec-begin exec-ack exec-create-begin exec-create-ack exec-start-begin exec-terminal-ack '
             'exec-resize-begin exec-resize-ack pause-begin pause-ack unpause-begin unpause-ack '
             'container-remove-begin container-remove-ack container-absent volume-remove-begin '
             'volume-remove-ack volume-absent work-seal done').split())
NATIVE_NAME = re.compile('[0-9a-f]{32}\\.(?:podman-v2\\.[0-9]{3}\\.json|intent\\.json|done)')


def _directory(name, parent=None, expected=None):
    fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent)
    try:
        s = os.fstat(fd)
        if s.st_uid != os.geteuid() or s.st_mode & 0o077:
            raise ValueError('Private owned directory required')
        if expected is not None and (s.st_dev, s.st_ino) != expected:
            raise ValueError('Original directory identity required')
    except BaseException:
        os.close(fd)
        raise
    return fd


def _read(parent, name, limit, budget):
    fd = os.open(name, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent)
    try:
        before = os.fstat(fd)
        if before.st_size >= BYTE_LIMIT-budget['bytes_read']:
            budget['truncated'] = True
        if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1 or before.st_uid != os.geteuid() or before.st_mode & 0o077 or not 0 <= before.st_size <= limit:
            raise ValueError('Bounded private regular single-link file required')
        ceiling = min(before.st_size+1, BYTE_LIMIT-budget['bytes_read'])
        raw = bytearray()
        eof = False
        while len(raw) < ceiling:
            part = os.read(fd, ceiling-len(raw))
            budget['bytes_read'] += len(part)  # Charge even a later refused read.
            raw.extend(part)
            if not part:
                eof = True
                break
        if budget['bytes_read'] >= BYTE_LIMIT:
            budget['truncated'] = True
        after = os.fstat(fd)
        if not eof or len(raw) != before.st_size or (
                before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns) != (
                after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns):
            raise ValueError('Changing observation refused')
        return bytes(raw)
    finally:
        os.close(fd)


def _peer(value, expected):
    counters = {'connections', 'authenticated', 'exec_accepted', 'rejected_requests', 'completed', 'active'}
    fields = counters | {'classification', 'binary_sha256', 'worker_exits', 'outcomes', 'full_product_completion'}
    if type(value) is not dict or set(value) != fields or value['classification'] != 'SYNTHETIC_LOOPBACK_FIXED_WORKER_SSH_PEER_ONLY' or value['binary_sha256'] != expected or value['full_product_completion'] is not False:
        raise ValueError('Peer schema/binary mismatch')
    if not all(type(value[k]) is int and 0 <= value[k] <= 8 for k in counters):
        raise ValueError('Peer counter bound')
    exits = value['worker_exits']
    if type(exits) is not list or len(exits) > 8 or not all(type(x) is int and -1 <= x <= 255 for x in exits):
        raise ValueError('Peer exit bound')
    outcomes = value['outcomes']
    bools = {'started', 'normal_exit', 'context_cancelled', 'forced_join', 'io_complete'}
    if type(outcomes) is not list or len(outcomes) > 8:
        raise ValueError('Peer outcome bound')
    for o in outcomes:
        if type(o) is not dict or set(o) != bools | {'exit_code'} or not all(type(o[k]) is bool for k in bools) or type(o['exit_code']) is not int or not -1 <= o['exit_code'] <= 255:
            raise ValueError('Peer outcome schema')
    return value



WORKER_STAGES = frozenset(('worker-entry worker-config online-policy worker-identity hello-binding '
    'state-parent pre-capability-binding state-initialization source-free-capability '
    'post-capability-binding ready-output public-request auth-intake request-binding '
    'agent-work result-output capability-work capability-result capability-context '
    'request-context request-currentness result-context result-currentness result-validation '
    'final-context final-currentness session-context worker-close unavailable').split())
WORK_PHASES = frozenset(('admission plan api transaction provider-gates create initial-transition seed '
    'seeded-pause seeded-candidates seeded-bytes seeded-unpause agent rejected-cleanup final-pause '
    'frozen-candidates cleanup-seal cleanup-remove cleanup-close api-close collect-candidates').split())
WORK_FENCES = frozenset(('none receiver pre-current paused-state pre-native candidate-read '
    'candidate-budget post-native post-current').split())


def _worker_failures(value, expected):
    # Fixed finite-worker observations only. Online diagnostic domains and raw
    # errors are deliberately unavailable here, not copied into public output.
    if (type(value) is not dict or set(value) != {'kind', 'binary_sha256', 'failures'} or
            value['kind'] != 'anv-fixture-worker-failure-hints-1' or value['binary_sha256'] != expected or
            type(value['failures']) is not list or len(value['failures']) > 8):
        raise ValueError('Worker failure hint schema')
    previous = 0
    for item in value['failures']:
        if (type(item) is not dict or set(item) != {'ordinal', 'facts'} or
                type(item['ordinal']) is not int or not previous < item['ordinal'] <= 8):
            raise ValueError('Worker failure ordinal')
        previous = item['ordinal']
        f = item['facts']
        required = {'kind', 'stage', 'guard_phase', 'guard_detail', 'context'}
        if (type(f) is not dict or set(f) not in (required, required | {'podman'}) or
                f['kind'] != 'anv-remote-worker-failure-1' or type(f['stage']) is not str or
                f['stage'] not in WORKER_STAGES or f['guard_phase'] != 'unavailable' or
                f['guard_detail'] != 'unavailable' or f['context'] not in ('active', 'deadline', 'cancelled')):
            raise ValueError('Closed finite worker failure required')
        if 'podman' in f:
            p = f['podman']
            if (type(p) is not dict or set(p) != {'phase', 'fence', 'context', 'elapsed_ms', 'phase_ms', 'remaining_ms'} or
                    type(p['phase']) is not str or p['phase'] not in WORK_PHASES or
                    type(p['fence']) is not str or p['fence'] not in WORK_FENCES or
                    p['context'] not in ('active', 'deadline', 'cancelled') or
                    not all(type(p[k]) is int and 0 <= p[k] <= 86400000 for k in ['elapsed_ms', 'phase_ms']) or
                    type(p['remaining_ms']) is not int or not -1 <= p['remaining_ms'] <= 86400000):
                raise ValueError('Closed bounded Podman failure required')
    return value

def _snapshot(state, stats, binary, state_identity, private_identity):
    """Best effort before/after owned peer shutdown; absence is NOT proof.

    Does not acquire locks, invoke a backend, validate a chain, claim native or
    process quiescence, or grant any action. Errors remain generic counters.
    """
    result = {'classification': 'BEST_EFFORT_FAILURE_HINTS_NOT_AUTHORITY',
              'qualification_pass': False, 'quiescence_proven': False,
              'action_authority': False, 'entries_examined': 0, 'bytes_read': 0,
              'unknown_entries': 0, 'refused_or_unavailable': 0, 'truncated': False,
              'files': [], 'peer': None, 'worker_failures': None}
    try:
        root = _directory(state, expected=state_identity)
        try:
            with os.scandir(root) as directories:
                for index, entry in enumerate(directories):
                    if index >= 8:
                        result['truncated'] = True
                        break
                    if not re.fullmatch('remote-[0-9a-f]{32}', entry.name):
                        result['unknown_entries'] += 1
                        continue
                    try:
                        child = _directory(entry.name, root)
                        try:
                            with os.scandir(child) as files:
                                for item in files:
                                    if result['entries_examined'] >= ENTRY_LIMIT or result['bytes_read'] >= BYTE_LIMIT:
                                        result['truncated'] = True
                                        break
                                    result['entries_examined'] += 1
                                    if not NATIVE_NAME.fullmatch(item.name):
                                        result['unknown_entries'] += 1
                                        continue
                                    try:
                                        raw = _read(child, item.name, min(FILE_LIMIT, BYTE_LIMIT-result['bytes_read']), result)
                                        kind = 'unrecognized'
                                        if item.name.endswith('.done'):
                                            kind = 'known-normal-marker' if raw == b'observed-absent-v1' else 'unrecognized'
                                        else:
                                            value = json.loads(raw)
                                            observed = value.get('kind') if type(value) is dict else None
                                            if type(observed) is str and observed in KINDS:
                                                kind = observed
                                        result['files'].append({'nonce': entry.name[7:], 'name': item.name,
                                                                'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest(),
                                                                'kind_hint_only': kind})
                                    except (OSError, ValueError, TypeError, RecursionError):
                                        result['refused_or_unavailable'] += 1
                        finally:
                            os.close(child)
                    except (OSError, ValueError, TypeError):
                        result['refused_or_unavailable'] += 1
        finally:
            os.close(root)
    except (OSError, ValueError, TypeError):
        result['refused_or_unavailable'] += 1
    try:
        stats = Path(stats)
        if stats.name != 'stats.json' or not re.fullmatch('[0-9a-f]{64}', binary):
            raise ValueError('Fixed stats/binary required')
        parent = _directory(stats.parent, expected=private_identity)
        try:
            result['peer'] = _peer(json.loads(_read(parent, 'stats.json', 16384, result)), binary)
            try:
                result['worker_failures'] = _worker_failures(json.loads(
                    _read(parent, 'worker-failures.json', 8192, result)), binary)
            except (OSError, ValueError, TypeError, RecursionError):
                result['refused_or_unavailable'] += 1
        finally:
            os.close(parent)
    except (OSError, ValueError, TypeError, RecursionError):
        result['refused_or_unavailable'] += 1
    return result


def snapshot(state, stats, binary, state_identity, private_identity):
    # Observability defects must not replace the original acceptance failure.
    # Process termination exceptions still propagate normally.
    try:
        if any(type(v) is not tuple or len(v) != 2 or not all(type(n) is int and n >= 0 for n in v)
               for v in [state_identity, private_identity]):
            raise ValueError('Original root identities required')
        return _snapshot(state, stats, binary, state_identity, private_identity)
    except Exception:
        return {'classification': 'FAILURE_HINTS_UNAVAILABLE_NOT_AUTHORITY',
                'qualification_pass': False, 'quiescence_proven': False,
                'action_authority': False, 'refused_or_unavailable': 1}
