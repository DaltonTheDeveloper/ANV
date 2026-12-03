def complete_lines(content):
    return bytes(content).replace(b'\r\n', b'\n').split(b'\n')[:-1]

def authority_modes(shard):
    if shard == 'pty-legacy-authority':
        return ['plan-change']
    if shard == 'pty-signed-authority':
        return ['plan-change', 'signer-change']
    assert shard in ['pty-legacy', 'pty-signed']
    return ['full', 'stream-failure']

def work_classification(shard):
    return 'ACTUAL_NATIVE_PODMAN_POSTRUN_AUTHORITY_REFUSAL_COMPONENT_ONLY' if shard.endswith('-authority') else 'ACTUAL_NATIVE_PODMAN_INTERACTIVE_NORMAL_COMPONENT_ONLY'

def assert_no_owner_result(terminal):
    for marker in [b'PTY session completed;', b'PTY session ended;', b'reviewed patch exported', b'verified agent exit status', b'agent exit status']:
        assert marker not in terminal, 'owner authority refusal exposed success/export/status text'
if shard.endswith('-authority'):
    assert_no_owner_result(terminal)
    assert report['interactions'][0]['authority_mutation']['synced'] is True
    report['owner_result_text_withheld'] = True
else:
    code = 7 if mode == 'stream-failure' else 0
    footer = f'PTY session completed; reviewed patch exported (verified agent exit status {code}; text-100644 convention; original modes unverified)'.encode()
    assert complete_lines(terminal).count(footer) == 1, 'one exact actual CLI verified-status footer'
    report['owner_verified_status_footer_observed'] = True
