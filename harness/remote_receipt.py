"""Strict receipts for loopback Linux remote finite guard components only."""
import hashlib
import base64
import json
import re
from pathlib import Path
import stat

if not __debug__:
    raise RuntimeError('optimized remote receipt validation refused')

CLASSIFICATION = 'ACTUAL_LOOPBACK_LINUX_REMOTE_FINITE_GUARD_COMPONENT_ONLY'
CASES = ['wrong-binding', 'source-free-check', 'bad-local-plan', 'full', 'exit7']


def require(value, message):
    if not value:
        raise ValueError(message)


def digest(value):
    return type(value) is str and re.fullmatch('[0-9a-f]{64}', value) is not None


def validate_report(r, source, binary, backend, require_teardown=True):

    allowed={'classification','qualification_pass','pending','full_product_completion','vm_qualified','online_agent_qualified','rejected_terminal_status_qualified','source_commit','source_tree','binary_sha256','producer_claims','driver_sha256','backend','image','arch','uid','same_client_worker_binary','cases','retained_fixture','ssh_peer','journals','owner_stdin_unchanged','real_process_and_protocol_join','fixture_config_removed_after_join','finite_evidence_publication_verified'}
    required=allowed-{'finite_evidence_publication_verified'}
    if not require_teardown:required.discard('fixture_config_removed_after_join')
    require(type(r) is dict and required<=set(r)<=allowed,'closed report schema')
    require(type(r) is dict and r['classification'] == CLASSIFICATION, 'remote classification')
    require(type(source) is str and re.fullmatch('[0-9a-f]{40}', source), 'source revision')
    require(r['source_commit'] == source and re.fullmatch('[0-9a-f]{40}', r['source_tree']), 'source binding')
    require(backend in ['docker', 'podman'] and r['backend'] == backend and r['binary_sha256'] == binary and digest(binary), 'backend/binary binding')
    require(r['qualification_pass'] is True and r['pending'] is False, 'completed component required')
    for flag in ['full_product_completion', 'vm_qualified', 'online_agent_qualified', 'rejected_terminal_status_qualified']:
        require(r[flag] is False, 'unsupported scope '+flag)
    for flag in ['same_client_worker_binary', 'owner_stdin_unchanged', 'real_process_and_protocol_join']:
        require(r[flag] is True, 'required fact '+flag)
    if require_teardown:
        require(r['fixture_config_removed_after_join'] is True, 'fixture teardown/join')
    require(type(r['uid']) is int and r['uid'] == 0 and r['arch'] in ['amd64', 'arm64'], 'actual root/native architecture')
    require(type(r['image']) is str and re.fullmatch('sha256:[0-9a-f]{64}', r['image']), 'immutable image')
    require(digest(r['driver_sha256']), 'producer source digest')
    require(set(r['producer_claims'])=={'fixture_sha256','native_prelude_sha256'} and all(digest(v) for v in r['producer_claims'].values()), 'explicit producer-only fingerprints')
    rows = r['cases']; require(type(rows) is list and [c['case'] for c in rows] == CASES, 'closed case list')
    for c in rows:
        keys={'case','owner_exit','no_state_allocated','resources_restored'} if c['case'] in ['wrong-binding','bad-local-plan'] else {'case','owner_exit','transaction_count','nonce','resources_restored'} if c['case']=='source-free-check' else {'case','owner_exit','verified_guest_exit','manual_patch_replayed','originals_unchanged','resources_restored','transaction_count','patch_sha256','patch_path','nonce','stdout_sha256','stderr_sha256'}
        require(set(c)==keys,'closed case schema')
        require(c['resources_restored'] is True, 'exact resource sets')
        require(type(c['owner_exit']) is int, 'typed owner status')
    for i in [0, 2]:
        require(rows[i]['owner_exit'] == 1 and rows[i]['no_state_allocated'] is True, 'negative stage bracket')
    require(rows[1]['owner_exit'] == 0 and type(rows[1]['transaction_count']) is int and rows[1]['transaction_count'] == 1, 'capability transaction')
    for c, code in zip(rows[3:], [0, 7]):
        require(type(c['verified_guest_exit']) is int and c['verified_guest_exit'] == code and c['owner_exit'] == (0 if code == 0 else 1), 'separate guest/owner status')
        require(c['manual_patch_replayed'] is True and c['originals_unchanged'] is True, 'manual patch/original proof')
        require(type(c['transaction_count']) is int and c['transaction_count'] == 2, 'distinct capability and Work')
        require(c['patch_path'] == 'remote-'+c['case']+'.patch', 'closed patch path')
        for key in ['patch_sha256', 'stdout_sha256', 'stderr_sha256']:
            require(digest(c[key]), 'case digest '+key)
    peer = r['ssh_peer']
    require(set(peer)=={'classification','binary_sha256','connections','authenticated','exec_accepted','rejected_requests','completed','active','worker_exits','outcomes','full_product_completion'},'closed peer schema')
    require(peer['classification'] == 'SYNTHETIC_LOOPBACK_FIXED_WORKER_SSH_PEER_ONLY' and peer['binary_sha256'] == binary and peer['full_product_completion'] is False, 'peer scope/binary')
    for key in ['connections', 'authenticated', 'exec_accepted', 'completed']:
        require(type(peer[key]) is int and peer[key] == 4, 'joined peer count '+key)
    for key in ['active', 'rejected_requests']:
        require(type(peer[key]) is int and peer[key] == 0, 'peer remaining activity')
    require(type(peer['worker_exits']) is list and all(type(n) is int for n in peer['worker_exits']) and peer['worker_exits'] == [1, 0, 0, 0], 'worker completion sequence')
    require(type(peer['outcomes']) is list and len(peer['outcomes'])==4,'observed native workers')
    for outcome,code in zip(peer['outcomes'],[1,0,0,0]):
        require(set(outcome)=={'started','normal_exit','exit_code','context_cancelled','forced_join','io_complete'},'closed worker outcome')
        require(all(outcome[k] is True for k in ['started','normal_exit','io_complete']) and all(outcome[k] is False for k in ['context_cancelled','forced_join']),'normally joined actual worker')
        require(type(outcome['exit_code']) is int and outcome['exit_code']==code,'actual native worker status')
    journals = r['journals']; require(type(journals) is list and len(journals) == 3, 'nonce states')
    seen = set(); transactions = set()
    for run in journals:
        require(set(run)=={'nonce','transactions'},'closed journal run')
        require(type(run['nonce']) is str and re.fullmatch('[0-9a-f]{32}', run['nonce']) and run['nonce'] not in seen, 'unique connection nonce'); seen.add(run['nonce'])
        require(type(run['transactions']) is list and len(run['transactions']) in [1, 2], 'transaction bounds')
        for t in run['transactions']:
            require(set(t)==({'transaction','intent_base64','done_value','done'} if backend=='docker' else {'transaction','records','done'}),'closed native transaction')
            transaction = t['transaction']
            require(type(transaction) is str and re.fullmatch('[0-9a-f]{32}', transaction) and transaction not in transactions, 'unique native transaction'); transactions.add(transaction)
            require(t['done'] is True, 'normal transaction completion')
            if backend == 'docker':
                encoded=t['intent_base64']
                require(type(encoded) is str and 0<len(encoded)<=65536*4//3+8,'encoded Docker intent bound')
                raw=base64.b64decode(encoded,validate=True)
                require(0<len(raw)<=65536,'bounded Docker intent')
                def unique(pairs):
                    result=dict(pairs);require(len(result)==len(pairs),'duplicate Docker intent key');return result
                intent=json.loads(raw,object_pairs_hook=unique)
                fields=['version','backend','endpoint','engine_sha256','image','transaction','root_identity','lease_identity']
                require(list(intent)==fields and json.dumps(intent,separators=(',',':')).encode()==raw,'canonical closed V1 intent')
                require(type(intent['version']) is int and intent['version']==1 and intent['backend']=='docker' and intent['endpoint']=='unix:///var/run/docker.sock','Docker intent protocol')
                require(digest(intent['engine_sha256']) and intent['transaction']==transaction and intent['image']==r['image'] and t['done_value']=='observed-absent-v1','Docker original intent/done binding')
                for field in ['root_identity','lease_identity']:
                    value=intent[field]
                    require(type(value) is str and re.fullmatch('unix:(?:0|[1-9][0-9]{0,19}):(?:0|[1-9][0-9]{0,19})',value) and all(int(n)<1<<64 for n in value.split(':')[1:]),'native Docker identity')

            else:
                from podman_cleanup_receipt import _record_chain
                _, records = _record_chain(t['records'])
                require(records[0]['intent']['binding']['transaction'] == transaction and records[0]['intent']['binding']['image'] == r['image'], 'Podman record binding')
                require(records[-1]['kind'] == 'done' and any(x['kind'] == 'exec-terminal-ack' for x in records), 'Podman real terminal completion')
    require(sorted(len(x['transactions']) for x in journals) == [1, 2, 2] and len(transactions) == 5, 'five distinct guarded transactions')
    require(len({c['nonce'] for c in [rows[1],*rows[3:]]}) == 3, 'case/nonces distinct')
    by_nonce = {j['nonce']: j for j in journals}
    for row in [rows[1],*rows[3:]]:
        require(row['nonce'] in by_nonce and len(by_nonce[row['nonce']]['transactions']) == row['transaction_count'], 'case/native transaction binding')
    return r


def verify_files(r, directory, source, binary, backend, git_blob, producer_exit, expected_tree):
    """Bind original public outputs/patches to their report; execute no candidate."""
    require(type(producer_exit) is int and producer_exit == 0, 'successful actual producer required')
    require(r['finite_evidence_publication_verified'] is True, 'checked evidence publication')
    require(type(expected_tree) is str and re.fullmatch('[0-9a-f]{40}',expected_tree) and r['source_tree']==expected_tree,'actual source tree binding')
    validate_report(r, source, binary, backend)
    def read(name, limit):
        p = Path(directory)/name; s = p.lstat()
        require(stat.S_ISREG(s.st_mode) and s.st_nlink == 1 and s.st_size <= limit, 'bounded original artifact')
        with p.open('rb') as f:
            b = f.read(limit+1)
            require(len(b) == s.st_size and f.read(1) == b'', 'complete artifact EOF')
        return b
    require(hashlib.sha256(git_blob(source,'harness/remote_worker.py')).hexdigest() == r['driver_sha256'], 'exact producer source')
    from reviewed_candidate import replay_patch
    for row, code in zip(r['cases'][3:], [0, 7]):
        name = row['case']; patch = read(row['patch_path'], 4 << 20)
        out = read('remote-'+name+'.stdout', 1 << 20); err = read('remote-'+name+'.stderr', 1 << 20)
        require(hashlib.sha256(patch).hexdigest() == row['patch_sha256'], 'original patch hash')
        require(hashlib.sha256(out).hexdigest() == row['stdout_sha256'] and hashlib.sha256(err).hexdigest() == row['stderr_sha256'], 'original stream hashes')
        footer = ('reviewed patch exported (agent exit status '+str(code)+'; text-100644 convention; original modes unverified)\n').encode()
        require(out.endswith(footer) and out.count(footer) == 1, 'final verified owner status')
        for marker in [b'ANV_REVIEWED_CONFINEMENT_OK', b'ANV_REVIEWED_FINITE_STDIN_EOF', b'ANV_REVIEWED_CREATED_TEST', b'PASS']:
            require(marker in out, 'actual public program/test marker')
        require(('ANV_REVIEWED_ARCH='+r['arch']).encode() in out, 'actual guest architecture marker')
        require(b'ANV_REVIEWED_FINITE_STDERR' in err, 'separate guest stderr')
        replay_patch(patch, 'full', 'signed', source, git_blob)
    return r
