"""Actual credential-free Linux product-worker install and owner capability.

Explicit administrator fixture on a fresh disposable native host only. The
product installation remains active and retained; this does not implement or
claim uninstall, worker recovery, VM/no-share or full product acceptance.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import pwd
import re
import stat
import sys

from online_acceptance_platform import bounded_native_run
from online_worker_fixture import create as create_owner_file
from openssh_worker_fixture import canonical_public_key, create, protected_directory, read_regular

SERVICE = 'anv-worker.service'
WORKER_ROOT = Path('/var/lib/anv-worker')
WORKER_BINARY = WORKER_ROOT/'bin/anv'
DESCRIPTION = WORKER_ROOT/'worker-description.json'
CONFIG = Path('/etc/anv/remote-worker.json')
SSH_ROOT = Path('/etc/anv-worker-ssh')
UNIT = Path('/etc/systemd/system')/SERVICE
CHECK_MESSAGE = b'source-free remote Linux worker check passed; VM/WSL2/PTY/online/full-platform acceptance remains separate\n'
DIGEST = re.compile('[0-9a-f]{64}')
STAGES = {'inputs', 'owner-identity', 'owner-primary-group', 'owner-groups', 'owner-transport-key',
          'product-installer', 'administrator-description', 'owner-pinned-profile', 'owner-source-free-check',
          'service-active', 'service-enabled', 'service-fragment', 'installed-file-verification', 'complete'}
COMMAND_STAGES = ['owner-identity', 'owner-primary-group', 'owner-groups', 'owner-transport-key',
                  'product-installer', 'administrator-description', 'owner-pinned-profile', 'owner-source-free-check',
                  'service-active', 'service-enabled', 'service-fragment']
PASS_FACTS = {'ordinary_owner_identity_verified', 'ordinary_owner_transport_key_created', 'product_install_attempted',
              'product_activation_observed', 'trusted_administrator_bindings_transferred', 'ordinary_owner_profile_created',
              'ordinary_owner_source_free_check_passed', 'installed_service_active_after_check',
              'installed_service_enabled_after_check', 'installed_files_current'}
INSTALLER_REFUSAL_STAGES = {'preflight', 'reserve', 'directories', 'files', 'account', 'host-key',
                            'admin-validation', 'description', 'activation', 'final-validation', 'prepared',
                            'preflight-platform', 'preflight-directories', 'preflight-collisions',
                            'preflight-unit-files', 'preflight-unit-loaded', 'preflight-binary', 'preflight-transport-key',
                            'preflight-online-policy', 'preflight-image', 'preflight-post-image-collisions', 'preflight-listen',
                            'preflight-tool-sshd', 'preflight-tool-ssh-keygen', 'preflight-tool-useradd',
                            'preflight-tool-visudo', 'preflight-tool-sudo', 'preflight-tool-env', 'preflight-tool-sh',
                            'preflight-tool-systemctl', 'preflight-tool-docker'}


class Refused(Exception):
    """Fixed failure only; no argv, stream, path or underlying exception text."""


def require(condition):
    if not condition:
        raise Refused('Installer acceptance predicate refused')


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def installer_refusal_stage(code, stdout, stderr):
    # A complete fixed product refusal only. Never search, decode or include a
    # prefix/suffix from arbitrary capture, and never import privileged product
    # source to classify output. This observation cannot change the refusal.
    if type(code) is int and code == 1 and isinstance(stdout, bytes) and stdout == b'' and isinstance(stderr, bytes):
        for stage in INSTALLER_REFUSAL_STAGES:
            expected = ('Worker installation refused at '+stage+
                        '; created resources may remain; no automatic cleanup or worker qualification\n').encode()
            if stderr == expected:
                return stage
    return 'unavailable'


def closed_json(raw, limit=16384):
    require(isinstance(raw, bytes) and 0 < len(raw) <= limit)
    def unique(pairs):
        result = {}
        for key, value in pairs:
            require(key not in result)
            result[key] = value
        return result
    return json.loads(raw, object_pairs_hook=unique)


def validate_install_result(raw, binary_sha, image, port):
    require(raw.endswith(b'\n') and b'\n' not in raw[:-1] and b'\r' not in raw)
    value = closed_json(raw)
    true_fields = {'configuration_prepared', 'activation_requested', 'service_active_observed'}
    false_fields = {'source_free_client_check_passed', 'provider_credentials_received',
                    'vm_no_share_qualified', 'full_product_completion'}
    fields = {'kind', 'description_file', 'description_sha256', 'host_key_wire_base64', 'user',
              'listen_address', 'port', 'image', 'worker_sha256', 'service'} | true_fields | false_fields
    require(isinstance(value, dict) and set(value) == fields)
    require(value['kind'] == 'anv-worker-install-result-1')
    require(all(value[name] is True for name in true_fields))
    require(all(value[name] is False for name in false_fields))
    require(value['description_file'] == str(DESCRIPTION) and DIGEST.fullmatch(value['description_sha256']))
    require(value['user'] == 'anvworker' and value['listen_address'] == '127.0.0.1')
    require(type(value['port']) is int and value['port'] == port)
    require(value['image'] == image and value['worker_sha256'] == binary_sha and value['service'] == SERVICE)
    require(isinstance(value['host_key_wire_base64'], str))
    canonical_public_key(b'ssh-ed25519 '+value['host_key_wire_base64'].encode('ascii'))
    return value


def validate_description(raw, install):
    value = closed_json(raw, 8192)
    fields = {'kind', 'machine', 'boot', 'architecture', 'worker_sha256', 'config_sha256', 'backend', 'image'}
    require(isinstance(value, dict) and set(value) == fields)
    require(raw == json.dumps(value, separators=(',', ':')).encode())
    require(value['kind'] == 'anv-public-worker-description-1' and value['backend'] == 'docker')
    require(value['architecture'] in {'amd64', 'arm64'})
    require(isinstance(value['machine'], str) and re.fullmatch('[0-9a-f]{32}', value['machine']))
    require(isinstance(value['boot'], str) and re.fullmatch('[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}', value['boot']))
    require(isinstance(value['config_sha256'], str) and DIGEST.fullmatch(value['config_sha256']))
    require(value['worker_sha256'] == install['worker_sha256'] and value['image'] == install['image'])
    require(sha(raw) == install['description_sha256'])
    return value


def owner_argv(setpriv, env_tool, uid, gid, environment, command):
    require(type(uid) is int and uid > 0 and type(gid) is int and gid > 0)
    require(set(environment) == {'PATH', 'HOME', 'USER', 'LOGNAME', 'LC_ALL'})
    return [str(setpriv), '--reuid', str(uid), '--regid', str(gid), '--clear-groups', '--no-new-privs', '--',
            str(env_tool), '-i', *[name+'='+value for name, value in environment.items()], *map(str, command)]


def protected_tool(name):
    path = Path(name).resolve(strict=True)
    protected_directory(path.parent)
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022)
    return path


def protected_file(name, mode, limit):
    protected_directory(name.parent)
    raw, identity = read_regular(name, limit)
    require(identity[3] == 0 and stat.S_IMODE(identity[2]) == mode)
    return raw


class Acceptance:
    def __init__(self, output, uid, gid, binary_sha, installer_sha, image, architecture):
        self.output, self.uid, self.gid = output, uid, gid
        self.admin = output/'administrator'
        self.admin.mkdir(mode=0o700)
        protected_directory(self.admin, 0o700)
        self.stage = 'inputs'
        self.commands = []
        self.facts = {'kind': 'anv-product-worker-installer-acceptance-1', 'classification': 'REFUSED_NO_QUALIFICATION',
                      'source_binary_sha256': binary_sha, 'installer_sha256': installer_sha, 'image': image,
                      'native_linux_architecture': architecture, 'owner_uid': uid, 'owner_gid': gid,
                      'ordinary_owner_identity_verified': False, 'ordinary_owner_transport_key_created': False,
                      'product_install_attempted': False, 'product_activation_observed': False,
                      'trusted_administrator_bindings_transferred': False, 'ordinary_owner_profile_created': False,
                      'ordinary_owner_source_free_check_passed': False, 'installed_service_active_after_check': False,
                      'installed_service_enabled_after_check': False, 'installed_files_current': False,
                      'installation_retained': True, 'installation_retirement_attempted': False,
                      'provider_credentials_supplied': False,
                      'project_inputs_supplied': False, 'actual_model_executed': False, 'result_authority': False,
                      'cleanup_authority': False, 'uninstall_qualified': False, 'vm_no_share_qualified': False,
                      'full_product_completion': False}

    def command(self, stage, argv, environment, timeout=30):
        require(stage in STAGES)
        self.stage = stage
        entry = {'stage': stage, 'outcome': 'launch-or-join-unknown', 'exit_code': None}
        self.commands.append(entry)
        try:
            code, streams = bounded_native_run(argv, environment, timeout=timeout, limit=1 << 20)
        except TimeoutError:
            entry['outcome'] = 'deadline-outcome-unknown'
            if stage == 'product-installer':
                entry['installer_stage'] = 'unavailable'
            raise Refused('Installer acceptance command deadline') from None
        except Exception:
            if stage == 'product-installer':
                entry['installer_stage'] = 'unavailable'
            raise Refused('Installer acceptance command outcome unknown') from None
        entry.update(exit_code=code, outcome='exit-refused' if code != 0 else 'stderr-refused' if streams['stderr'] else 'completed')
        if stage == 'product-installer' and (code != 0 or streams['stderr']):
            entry['installer_stage'] = installer_refusal_stage(code, streams['stdout'], streams['stderr'])
        for name in ['stdout', 'stderr']:
            raw = streams[name]
            create(self.admin/(stage+'.'+name), raw, 0o600)
            entry[name+'_bytes'], entry[name+'_sha256'] = len(raw), sha(raw)
        require(code == 0 and not streams['stderr'])
        return streams['stdout']

    def publish(self, passed):
        self.facts['stage'] = self.stage
        self.facts['commands'] = self.commands
        if passed:
            require(self.stage == 'complete')
            require(all(self.facts[name] is True for name in PASS_FACTS))
            require([entry['stage'] for entry in self.commands] == COMMAND_STAGES)
            require(all(entry['outcome'] == 'completed' and entry['exit_code'] == 0 and entry['stderr_bytes'] == 0
                        for entry in self.commands))
            self.facts['classification'] = 'ACTUAL_PRODUCT_INSTALLER_OWNER_SOURCE_FREE_CHECK_PASSED'
        create(self.output/'public-installer-acceptance.json',
               (json.dumps(self.facts, separators=(',', ':'))+'\n').encode(), 0o644)


def main(argv=None):
    require(__debug__ and sys.platform == 'linux' and os.getuid() == os.geteuid() == 0)
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ['binary', 'binary-sha', 'installer', 'installer-sha', 'image', 'owner-uid', 'owner-gid', 'output']:
        parser.add_argument('--'+name, required=True)
    parser.add_argument('--port', type=int, default=2222)
    args = parser.parse_args(argv)
    require(DIGEST.fullmatch(args.binary_sha) and DIGEST.fullmatch(args.installer_sha))
    require(re.fullmatch('sha256:[0-9a-f]{64}', args.image) and 1024 <= args.port <= 65535)
    architecture = {'x86_64': 'amd64', 'aarch64': 'arm64'}.get(platform.machine())
    require(architecture is not None and 'microsoft' not in platform.release().lower())
    uid, gid = int(args.owner_uid), int(args.owner_gid)
    owner = pwd.getpwuid(uid)
    require(uid > 0 and gid > 0 and owner.pw_gid == gid)
    output = Path(args.output)
    require(output.is_absolute() and str(output) == os.path.normpath(str(output)))
    protected_directory(output.parent)
    require(not os.path.lexists(output))
    os.umask(0o077)
    output.mkdir(mode=0o755)
    output.chmod(0o755)
    protected_directory(output, 0o755)
    accepted = Acceptance(output, uid, gid, args.binary_sha, args.installer_sha, args.image, architecture)
    passed = False
    try:
        # Dedicated native job only. Never prune an earlier or unknown service.
        for name in [WORKER_ROOT, CONFIG.parent, SSH_ROOT, UNIT, Path('/etc/sudoers.d/anv-worker')]:
            require(not os.path.lexists(name))
        try:
            pwd.getpwnam('anvworker')
        except KeyError:
            pass
        else:
            raise Refused('Existing worker account retained')
        tools = {name: protected_tool(name) for name in ['/usr/bin/python3', '/usr/bin/setpriv', '/usr/bin/env',
                                                        '/usr/bin/id', '/usr/bin/systemctl']}
        for name in [args.binary, args.installer]:
            require(Path(name).is_absolute() and str(Path(name)) == os.path.normpath(name))
        binary, _ = read_regular(Path(args.binary), 128 << 20)
        installer, _ = read_regular(Path(args.installer), 1 << 20)
        require(sha(binary) == args.binary_sha and sha(installer) == args.installer_sha)
        candidate, installer_copy, client = accepted.admin/'anv', accepted.admin/'install-worker.py', output/'anv-client'
        create(candidate, binary, 0o500)
        create(installer_copy, installer, 0o500)
        create(client, binary, 0o555)
        private = output/'owner'
        private.mkdir(mode=0o700)
        home = private/'home'
        home.mkdir(mode=0o700)
        # Prepare both directories while their parent is still administrator
        # private. No root path-based ownership change enters an owner-writable
        # parent; subsequent public transfers use fchown on the created FD.
        os.chown(home, uid, gid, follow_symlinks=False)
        os.chown(private, uid, gid, follow_symlinks=False)
        root_env = {'PATH': '/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin', 'HOME': str(accepted.admin), 'LC_ALL': 'C'}
        owner_env = {'PATH': root_env['PATH'], 'HOME': str(home), 'USER': owner.pw_name, 'LOGNAME': owner.pw_name, 'LC_ALL': 'C'}
        def owner_command(stage, command, timeout=30):
            return accepted.command(stage, owner_argv(tools['/usr/bin/setpriv'], tools['/usr/bin/env'], uid, gid, owner_env, command), root_env, timeout)
        require(owner_command('owner-identity', [tools['/usr/bin/id'], '-u']) == f'{uid}\n'.encode())
        require(owner_command('owner-primary-group', [tools['/usr/bin/id'], '-g']) == f'{gid}\n'.encode())
        require(owner_command('owner-groups', [tools['/usr/bin/id'], '-G']) == f'{gid}\n'.encode())
        accepted.facts['ordinary_owner_identity_verified'] = True
        # Only the PUBLIC transport key crosses from owner to administrator.
        key = private/'transport.key'
        public = owner_command('owner-transport-key', [client, 'remote-keygen', key])
        require(public == canonical_public_key(public)+b'\n')
        accepted.facts['ordinary_owner_transport_key_created'] = True
        public_input = accepted.admin/'transport.pub'
        create(public_input, public, 0o600)
        accepted.facts['product_install_attempted'] = True
        result = accepted.command('product-installer', [tools['/usr/bin/python3'], '-I', installer_copy,
                                  '--binary', candidate, '--binary-sha', args.binary_sha, '--image', args.image,
                                  '--transport-public-key', public_input, '--listen-address', '127.0.0.1',
                                  '--port', str(args.port), '--activate'], root_env, timeout=180)
        install = validate_install_result(result, args.binary_sha, args.image, args.port)
        accepted.facts['product_activation_observed'] = True
        description = protected_file(DESCRIPTION, 0o600, 8192)
        validate_description(description, install)
        fresh = accepted.command('administrator-description', [WORKER_BINARY, 'remote-describe', CONFIG], root_env)
        require(fresh == description)
        host_public = protected_file(SSH_ROOT/'host_key.pub', 0o644, 1024)
        fields = host_public.split()
        require(len(fields) in {2, 3})
        require(canonical_public_key(b' '.join(fields[:2])).split()[1].decode() == install['host_key_wire_base64'])
        transferred = private/'worker-description.json'
        create_owner_file(transferred, description, 0o600, owner=(uid, gid))
        accepted.facts['trusted_administrator_bindings_transferred'] = True
        profile = private/'remote-profile.json'
        raw = owner_command('owner-pinned-profile', [client, 'remote-profile', profile, key,
                            '127.0.0.1:'+str(args.port), 'anvworker', install['host_key_wire_base64'],
                            transferred, install['description_sha256']])
        match = re.fullmatch(rb'remote profile digest: ([0-9a-f]{64})\n', raw)
        require(match is not None)
        accepted.facts['ordinary_owner_profile_created'] = True
        checked = owner_command('owner-source-free-check', [client, 'remote-check', profile, match[1].decode(), args.image], timeout=180)
        require(checked == CHECK_MESSAGE)
        accepted.facts['ordinary_owner_source_free_check_passed'] = True
        require(accepted.command('service-active', [tools['/usr/bin/systemctl'], 'is-active', SERVICE], root_env) == b'active\n')
        accepted.facts['installed_service_active_after_check'] = True
        require(accepted.command('service-enabled', [tools['/usr/bin/systemctl'], 'is-enabled', SERVICE], root_env) == b'enabled\n')
        accepted.facts['installed_service_enabled_after_check'] = True
        require(accepted.command('service-fragment', [tools['/usr/bin/systemctl'], 'show', '--property=FragmentPath', '--value', SERVICE], root_env) == (str(UNIT)+'\n').encode())
        accepted.stage = 'installed-file-verification'
        require(sha(protected_file(client, 0o555, 128 << 20)) == args.binary_sha)
        require(sha(protected_file(WORKER_BINARY, 0o500, 128 << 20)) == args.binary_sha)
        require(protected_file(DESCRIPTION, 0o600, 8192) == description)
        descriptor = validate_description(description, install)
        require(sha(protected_file(CONFIG, 0o600, 65536)) == descriptor['config_sha256'])
        for name, mode, limit in [(UNIT, 0o644, 16384), (Path('/etc/sudoers.d/anv-worker'), 0o440, 16384),
                                 (SSH_ROOT/'authorized_keys', 0o644, 16384), (SSH_ROOT/'forced-worker', 0o555, 16384),
                                 (SSH_ROOT/'sshd_config', 0o600, 16384)]:
            protected_file(name, mode, limit)
        protected_directory(WORKER_ROOT, 0o700)
        protected_directory(WORKER_ROOT/'state', 0o700)
        protected_directory(SSH_ROOT, 0o755)
        # Observe private host-key geometry without reading its key bytes.
        host_private = (SSH_ROOT/'host_key').lstat()
        require(stat.S_ISREG(host_private.st_mode) and host_private.st_nlink == 1 and host_private.st_uid == 0
                and stat.S_IMODE(host_private.st_mode) == 0o600)
        service = pwd.getpwnam('anvworker')
        require(service.pw_uid > 0 and service.pw_gid > 0 and service.pw_dir == str(SSH_ROOT) and service.pw_shell == '/bin/sh')
        require(set(os.getgrouplist(service.pw_name, service.pw_gid)) == {service.pw_gid})
        accepted.facts['installed_files_current'] = True
        accepted.stage = 'complete'
        passed = True
    finally:
        # There is deliberately no teardown/adoption operation. The product
        # installation is persistent; every unknown/failure remains retained.
        accepted.publish(passed)
    return 0


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except (Exception, KeyboardInterrupt):
        raise SystemExit('Product installer acceptance refused; inspect the fixed public receipt when available; resources retained') from None
