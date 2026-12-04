diagnostic = base64.b64decode(row['owner_cli_stderr'], validate=True)
assert hashlib.sha256(diagnostic).hexdigest() == row['owner_cli_stderr_sha256'] and len(diagnostic) <= 8192 and (diagnostic.count(b'\n') == 1)
assert diagnostic.startswith(b'ANV: guard refused:') and diagnostic.endswith(('; Podman transaction ' + row['transaction'] + ' returned no result; retain the selected profile/runtime state; guest/resources may remain; automatic Podman recovery unsupported\n').encode())
