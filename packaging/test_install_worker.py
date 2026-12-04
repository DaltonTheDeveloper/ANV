"""Owned-process/public-input controls, not native root installer acceptance."""
import base64
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

spec=importlib.util.spec_from_file_location('anv_product_worker_install',Path(__file__).with_name('install-worker.py'))
worker=importlib.util.module_from_spec(spec);spec.loader.exec_module(worker)


def key():
    wire=b'\0\0\0\x0bssh-ed25519\0\0\0\x20'+bytes(range(32))
    return b'ssh-ed25519 '+base64.b64encode(wire)


def policy():
    return {'kind':'anv-direct-ip-egress-1','destinations':[{'host':'api.example.com','addresses':['1.1.1.1'],'port':443}]}


def raw(value):return json.dumps(value,separators=(',',':')).encode()


class WorkerInstallerTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        self.base=Path(self.temp.name)

    def args(self):
        return ['--binary',str(self.base/'anv'),'--binary-sha','a'*64,'--image','sha256:'+'b'*64,
                '--transport-public-key',str(self.base/'transport.pub'),'--listen-address','127.0.0.1','--port','2222']

    def test_explicit_closed_arguments_and_no_input_io(self):
        with mock.patch.object(worker,'read_regular',side_effect=AssertionError('input read before preflight')):
            result=worker.parse(self.args());self.assertFalse(result.activate);self.assertIsNone(result.online_policy)
            online=self.args()+['--online-policy',str(self.base/'policy.json'),'--online-policy-sha','c'*64,'--activate']
            self.assertTrue(worker.parse(online).activate)
        bad=[self.args()+['--activate','--activate'],self.args()+['--port=3333'],
             self.args()+['--online-policy-sha','c'*64],self.args()+['--online-policy',str(self.base/'p')],
             self.args()+['--auth-file','sk-private-must-not-print']]
        for index,value in enumerate(bad):
            with self.subTest(index=index),self.assertRaises(worker.Refused):worker.parse(value)
        for flag,value in [('--listen-address','0.0.0.0'),('--listen-address','localhost'),
                           ('--listen-address','::1'),('--listen-address','127.0.0.1\nForceCommand shell'),
                           ('--port','22'),('--port','65536'),('--port','02222'),('--binary','relative'),
                           ('--image','public:latest')]:
            args=self.args();args[args.index(flag)+1]=value
            with self.subTest(flag=flag,value=value),self.assertRaises(worker.Refused):worker.parse(args)

    def test_exact_single_public_key_no_options_comments_or_private_domains(self):
        self.assertEqual(worker.public_key(key()+b'\n'),key())
        self.assertEqual(worker.public_key(key()),key())
        for value in [b'restrict '+key(),key()+b' owner-comment',key()+b'\n'+key(),key()+b'\n\n',
                      key()+b'\r\n',b'sk-private-provider-input',b'{"kind":"anv-remote-worker-transport-key-1"}',
                      b'-----BEGIN OPENSSH PRIVATE KEY-----',key().replace(b'ssh-ed25519',b'ssh-rsa',1)]:
            with self.subTest(sha=hashlib.sha256(value).hexdigest()),self.assertRaises((worker.Refused,ValueError)):
                worker.public_key(value)

    def test_online_public_policy_canonical_shape_and_native_rule_subset(self):
        good=raw(policy());self.assertEqual(worker.online_policy(good,worker.digest(good)),good)
        mutants=[]
        for address in ['127.0.0.1','10.1.2.3','169.254.169.254','100.64.0.1','192.0.2.1','224.0.0.1','::1','1.01.1.1']:
            value=policy();value['destinations'][0]['addresses']=[address];mutants.append(raw(value))
        for name,value in [('port',True),('port',53),('port',853),('port',65536),('host','api.example.com\nlocalhost'),
                           ('host','API.example.com'),('host','1.1.1.1'),('addresses',['1.1.1.1','1.1.1.1'])]:
            value2=policy();value2['destinations'][0][name]=value;mutants.append(raw(value2))
        mutants += [good+b'\n',good.replace(b'"kind":',b'"kind":"hidden","kind":',1),
                    good.replace(b'"host":',b'"extra":false,"host":',1),b'{}']
        for value in mutants:
            with self.subTest(sha=worker.digest(value)),self.assertRaises((worker.Refused,ValueError)):
                worker.online_policy(value,worker.digest(value))
        with self.assertRaises(worker.Refused):worker.online_policy(good,'0'*64)

    def test_native_binary_role_and_machine(self):
        image=bytearray(64);image[:6]=b'\x7fELF\x02\x01';struct.pack_into('<HH',image,16,2,62)
        with mock.patch.object(worker.platform,'machine',return_value='x86_64'):
            worker.native_binary(image)
            for offset,value in [(0,0),(4,1),(5,2),(18,183)]:
                wrong=bytearray(image);wrong[offset]=value
                with self.assertRaises(worker.Refused):worker.native_binary(wrong)

    def test_real_file_bounds_aliases_and_exclusive_existing_output(self):
        source=self.base/'public';source.write_bytes(b'fixed public input')
        saved=worker.read_regular(source,1024);self.assertEqual(saved[0],b'fixed public input')
        with self.assertRaises(worker.Refused):worker.read_regular(source,2)
        alias=self.base/'alias';alias.symlink_to(source)
        with self.assertRaises(OSError):worker.read_regular(alias,1024)
        alias.unlink();os.link(source,alias)
        with self.assertRaises(worker.Refused):worker.read_regular(source,1024)
        alias.unlink()
        fifo=self.base/'fifo';os.mkfifo(fifo)
        with self.assertRaises(worker.Refused):worker.read_regular(fifo,1024)
        state=worker.Installation()
        with mock.patch.object(worker,'protected_directory'),self.assertRaises(FileExistsError):state.write(source,b'overwrite',0o600)
        self.assertEqual(source.read_bytes(),b'fixed public input')

    def test_every_collision_refuses_before_any_administrator_command(self):
        names=['PRIVATE','CONFIG','SSH','SUDOERS','UNIT','WANTS']
        with mock.patch.multiple(worker,**{name:self.base/name for name in names}), \
             mock.patch.object(worker.pwd,'getpwnam',side_effect=KeyError), \
             mock.patch.object(worker.grp,'getgrnam',side_effect=KeyError), \
             mock.patch.object(worker,'command',side_effect=AssertionError('collision reached native command')):
            worker.collisions()
            for name in names:
                path=getattr(worker,name);path.write_bytes(b'retained')
                with self.assertRaises(worker.Refused):worker.collisions()
                self.assertEqual(path.read_bytes(),b'retained');path.unlink()
            with mock.patch.object(worker.pwd,'getpwnam',return_value=object()),self.assertRaises(worker.Refused):worker.collisions()
            with mock.patch.object(worker.grp,'getgrnam',return_value=object()),self.assertRaises(worker.Refused):worker.collisions()

    def test_orphan_overrides_refuse_and_effective_dropins_block_start(self):
        names=['PRIVATE','CONFIG','SSH','SUDOERS','UNIT','WANTS']
        search=self.base/'unit-search';search.mkdir()
        with mock.patch.multiple(worker,**{name:self.base/name for name in names}), \
             mock.patch.object(worker,'UNIT_SEARCH_ROOTS',(search,)), \
             mock.patch.object(worker.pwd,'getpwnam',side_effect=KeyError), \
             mock.patch.object(worker.grp,'getgrnam',side_effect=KeyError):
            worker.collisions()
            for name in [worker.SERVICE+'.d','anv-.service.d','service.d',worker.SERVICE+'.wants',worker.SERVICE+'.requires']:
                path=search/name;path.mkdir()
                with self.assertRaises(worker.Refused):worker.collisions()
                path.rmdir()
        for dropins in [b'/etc/systemd/system/anv-worker.service.d/override.conf\n',
                        b'/usr/lib/systemd/system/service.d/global.conf\n',b' ',b'\n\n']:
            calls=[]
            def command(argv):
                calls.append(list(map(str,argv)))
                return str(worker.UNIT).encode()+b'\n' if '--property=FragmentPath' in argv else dropins
            with self.subTest(dropin=dropins),mock.patch.object(worker,'command',side_effect=command),self.assertRaises(worker.Refused):
                worker.effective_unit_is_ours()
            self.assertEqual(len(calls),2)
            self.assertTrue(all('show' in call and 'start' not in call for call in calls))
        for empty in [b'',b'\n']:
            with mock.patch.object(worker,'command',side_effect=[str(worker.UNIT).encode()+b'\n',empty]):worker.effective_unit_is_ours()
        with mock.patch.object(worker,'command',return_value=b'/unowned/unit.service\n'),self.assertRaises(worker.Refused):worker.effective_unit_is_ours()
        # The actual installation path must apply this predicate after reload
        # and before start; a unit matching only the base fragment is insufficient.
        source=Path(worker.__file__).read_text()
        reload=source.index("command(['/usr/bin/systemctl','daemon-reload'])")
        guard=source.index('effective_unit_is_ours()',reload)
        start=source.index("command(['/usr/bin/systemctl','--quiet','start',SERVICE])",reload)
        self.assertLess(reload,guard);self.assertLess(guard,start)

    def test_fixed_unit_inventory_absence_and_all_other_outcomes_refuse(self):
        empty={'stdout':b'','stderr':b''}
        for kind,code in [('list-unit-files',0),('list-unit-files',1),('list-units',0)]:
            with self.subTest(kind=kind,code=code),mock.patch.object(worker,'bounded_run',return_value=(code,empty)) as run:
                worker.unit_inventory_absent(kind)
                self.assertEqual(run.call_args.args[0],['/usr/bin/systemctl',kind,'--all','--full','--no-legend','--no-pager',worker.SERVICE])
        for kind in ['list-unit-files','list-units']:
            bad=[(2,empty),(-1,empty),(True,empty),(0,{'stdout':b'\n','stderr':b''}),
                 (1,{'stdout':b'foreign.service enabled\n','stderr':b''}),
                 (1,{'stdout':b'','stderr':b'query failed\n'}),(0,{'stdout':b'','stderr':b'warning'})]
            if kind=='list-units':bad.append((1,empty))
            for code,streams in bad:
                with self.subTest(kind=kind,code=code,streams=streams),mock.patch.object(worker,'bounded_run',return_value=(code,streams)),self.assertRaises(worker.Refused):
                    worker.unit_inventory_absent(kind)
        with mock.patch.object(worker,'bounded_run',side_effect=AssertionError('unknown inventory dispatched')),self.assertRaises(worker.Refused):
            worker.unit_inventory_absent('unknown')
        with mock.patch.object(worker,'bounded_run',return_value=(1,empty)),self.assertRaises(worker.Refused):
            worker.command(['/fixed/other-operation'])

    def test_actual_systemctl_absent_unit_files_in_own_empty_root(self):
        if not Path('/usr/bin/systemctl').is_file():self.skipTest('systemctl absent on this unit-test host')
        native=worker.bounded_run
        def local_inventory(argv):
            return native([argv[0],'--root',str(self.base),*argv[1:]])
        observed=local_inventory(['/usr/bin/systemctl','list-unit-files','--all','--full','--no-legend','--no-pager',worker.SERVICE])
        self.assertEqual(observed,(1,{'stdout':b'','stderr':b''}))
        with mock.patch.object(worker,'bounded_run',side_effect=local_inventory):
            worker.unit_inventory_absent('list-unit-files')
        # The old generic-command rule refuses this real, complete absence.
        with mock.patch.object(worker,'bounded_run',return_value=observed),self.assertRaises(worker.Refused):
            worker.command(['/usr/bin/systemctl','list-unit-files'])

    def test_preflight_stage_labels_are_closed_and_hide_causes(self):
        canary='private-error-path-or-input'
        for stage in worker.PREFLIGHT_STAGES:
            with self.subTest(stage=stage),self.assertRaises(worker.Refused) as caught:
                with worker.preflight_at(stage):raise OSError(canary)
            self.assertEqual(caught.exception.stage,stage)
            self.assertNotIn(canary,str(caught.exception))
        with self.assertRaises(worker.Refused) as caught:
            with worker.preflight_at(canary):self.fail('unknown stage entered')
        self.assertEqual(caught.exception.stage,'preflight')
        with worker.preflight_at('preflight-image'):pass

    def test_generated_transport_is_separate_fixed_and_no_ambient_authority(self):
        entry=worker.forced_entry().decode();sshd=worker.sshd_text('127.0.0.1',2222).decode()
        self.assertIn(worker.WORKER_COMMAND,entry);self.assertIn('exec /usr/bin/env -i ',entry)
        self.assertIn('/usr/bin/sudo -n -- '+str(worker.BINARY)+' remote-worker ',entry)
        self.assertEqual(worker.sudoers_text().decode().count('NOPASSWD:'),1)
        for line in ['PermitRootLogin no','PasswordAuthentication no','PermitTTY no','PermitUserRC no',
                     'PermitUserEnvironment no','DisableForwarding yes','UsePAM yes','MaxSessions 1']:
            self.assertIn(line+'\n',sshd)
        self.assertNotIn('Include ',sshd);self.assertNotIn('AcceptEnv ',sshd)
        unit=worker.unit_text().decode();self.assertIn('KillMode=control-group\n',unit)
        self.assertIn('Restart=no\n',unit);self.assertNotIn('PrivateNetwork',unit);self.assertNotIn('PrivateTmp',unit)

    def test_owned_process_complete_output_bound_timeout_and_setup_fault_join(self):
        result=worker.bounded_run([sys.executable,'-I','-c',"import os;os.write(1,b'out');os.write(2,b'err')"],timeout=5)
        self.assertEqual(result,(0,{'stdout':b'out','stderr':b'err'}))
        original=worker.subprocess.Popen;children=[]
        def start(*args,**kwargs):
            child=original(*args,**kwargs);children.append(child);return child
        for mode in ['bound','timeout','setup']:
            program="import os;os.write(1,b'x'*8192)" if mode=='bound' else 'import time;time.sleep(2)'
            with self.subTest(mode=mode),mock.patch.object(worker.subprocess,'Popen',side_effect=start):
                if mode=='setup':
                    with mock.patch.object(worker.selectors,'DefaultSelector',side_effect=RuntimeError('private setup failure')),self.assertRaises(RuntimeError):
                        worker.bounded_run([sys.executable,'-I','-c',program],timeout=.1)
                else:
                    with self.assertRaises(worker.Refused):worker.bounded_run([sys.executable,'-I','-c',program],timeout=.1,limit=1024)
            self.assertIsNotNone(children[-1].poll());self.assertTrue(children[-1].stdout.closed);self.assertTrue(children[-1].stderr.closed)

    def test_nonroot_preflight_never_reads_input_or_runs_admin(self):
        args=worker.parse(self.args())
        with mock.patch.object(worker.os,'getuid',return_value=1000), \
             mock.patch.object(worker.os,'geteuid',return_value=1000), \
             mock.patch.object(worker,'read_regular',side_effect=AssertionError('input opened')), \
             mock.patch.object(worker,'command',side_effect=AssertionError('admin command')),self.assertRaises(worker.Refused):
            worker.preflight(args)

    def test_product_entry_requires_isolated_python_and_refuses_without_echoing_inputs(self):
        path=Path(worker.__file__).resolve()
        for flags in [[],['-I']]:
            value=subprocess.run([sys.executable,*flags,str(path),'--private-unsupported','sk-private-do-not-print'],capture_output=True,timeout=5)
            self.assertNotEqual(value.returncode,0)
            self.assertNotIn(b'sk-private-do-not-print',value.stdout+value.stderr)
            self.assertNotIn(b'Traceback',value.stderr)

    def test_success_output_requires_complete_writer_and_no_native_grant(self):
        class Short(io.StringIO):
            def write(self,value):super().write(value[:1]);return 1
        value={'kind':'anv-worker-install-result-1','configuration_prepared':True,
               'source_free_client_check_passed':False,'provider_credentials_received':False,
               'vm_no_share_qualified':False,'full_product_completion':False}
        with mock.patch.object(worker,'install',return_value=value):
            out=io.StringIO();self.assertEqual(worker.main(self.args(),out),0);self.assertEqual(json.loads(out.getvalue()),value)
            with self.assertRaises(worker.Refused):worker.main(self.args(),Short())


if __name__=='__main__':unittest.main()
