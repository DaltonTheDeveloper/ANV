def complete_lines(content):
    return bytes(content).replace(b'\r\n', b'\n').split(b'\n')[:-1]
lines = complete_lines(terminal)
for marker in [b'ANV_REVIEWED_TTY_SUBPROCESS', b'ANV_REVIEWED_DONE']:
    assert marker in lines, 'actual guest subprocess/edit/test completion'
assert any((re.fullmatch(b'[ \\t]+created_test\\.go:[1-9][0-9]*: ANV_REVIEWED_CREATED_TEST', line) for line in lines))
report['interactions'][0]['end_offset'] = len(terminal)
report['interactions'][0]['terminal_sha256'] = hashlib.sha256(terminal).hexdigest()
report['terminal_eof'] = report['owner_stderr_eof'] = True
assert b'synthetic-project-value' not in terminal, 'project secret absent from actual transcript'
report['qualification_pass'] = True
