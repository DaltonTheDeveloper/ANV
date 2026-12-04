"""Inert cache/command controls; never execute Node/npm or package code on host."""
import base64
import copy
import hashlib
import importlib.machinery
import importlib.util
import io
import json
import os
from pathlib import Path
import stat
import tarfile
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

ROOT=Path(__file__).resolve().parents[1]
HERE=ROOT/'examples/online-agent'


def module(name,path):
    loader=importlib.machinery.SourceFileLoader(name,str(path))
    spec=importlib.util.spec_from_loader(name,loader)
    value=importlib.util.module_from_spec(spec);loader.exec_module(value)
    return value


builder=module('anv_node_cache_builder',HERE/'build_node_cache.py')
guest=module('anv_node_cache_guest',HERE/'anv-npm-ci')
context=module('anv_node_cache_context',HERE/'build_context.py')
acceptance=module('anv_node_cache_acceptance',ROOT/'harness/online_dependency_acceptance.py')


class CacheControls(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(prefix='anv-npm-inert-');self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)
        self.payload=b'Inert raw bytes; not a tarball or executable package.\n'
        self.pin={'name':'public-test','version':'1.2.3','url':'https://registry.npmjs.org/public-test/-/public-test-1.2.3.tgz',
                  'integrity':'sha512-'+base64.b64encode(hashlib.sha512(self.payload).digest()).decode()}
        self.lock={'kind':'anv-approved-public-npm-cache-1','node_base':'node:22-bookworm-slim@sha256:'+'0'*64,'packages':[self.pin]}
        self.lock_path=self.root/'approved.json';self.lock_path.write_text(json.dumps(self.lock))
        self.archives=self.root/'archives';self.archives.mkdir()
        self.filename=hashlib.sha512(self.payload).hexdigest()+'.tgz'
        (self.archives/self.filename).write_bytes(self.payload)

    def test_explicit_bounded_list_raw_copy_and_integrity(self):
        # Non-archive bytes are deliberately accepted as raw pinned data: no
        # extraction, package parsing or executable dependency step occurs.
        record=builder.prepare_cache(self.lock_path,self.root/'cache',self.archives)
        self.assertEqual((self.root/'cache'/self.filename).read_bytes(),self.payload)
        self.assertEqual(stat.S_IMODE((self.root/'cache'/self.filename).stat().st_mode),0o444)
        self.assertEqual(record['packages'][0]['sha256'],hashlib.sha256(self.payload).hexdigest())
        second=dict(self.pin,name='@scope/other',url='https://registry.npmjs.org/@scope/other/-/other-1.2.3.tgz')
        self.lock['packages'].append(second);self.lock_path.write_text(json.dumps(self.lock))
        with mock.patch.object(Path,'read_bytes',side_effect=AssertionError('Unbounded duplicate cache read')):
            self.assertEqual(len(builder.prepare_cache(self.lock_path,self.root/'multi',self.archives)['packages']),2)

    def test_duplicate_namespace_refuses_linked_oversized_or_fifo_objects(self):
        self.lock['packages'].append(dict(self.pin,name='other',url='https://registry.npmjs.org/other/-/other-1.2.3.tgz'))
        self.lock_path.write_text(json.dumps(self.lock))
        original=builder.regular_bytes
        for kind in ['symlink','hardlink','oversized',*(['fifo'] if hasattr(os,'mkfifo') else [])]:
            output=self.root/('duplicate-'+kind);calls=0
            def raced_read(path,limit):
                nonlocal calls
                data=original(path,limit)
                if Path(path)==self.archives/self.filename:
                    calls+=1
                    if calls==2:
                        target=output/self.filename;target.unlink()
                        outside=self.root/('outside-'+kind);outside.write_bytes(self.payload)
                        if kind=='symlink':target.symlink_to(outside)
                        elif kind=='hardlink':os.link(outside,target)
                        elif kind=='fifo':os.mkfifo(target,0o600)
                        else:target.write_bytes(b'x'*65)
                return data
            with self.subTest(kind=kind),mock.patch.object(builder,'PACKAGE_LIMIT',64),\
                 mock.patch.object(builder,'regular_bytes',side_effect=raced_read),\
                 mock.patch.object(Path,'read_bytes',side_effect=AssertionError('Unbounded duplicate cache read')),\
                 self.assertRaises((ValueError,OSError)):
                builder.prepare_cache(self.lock_path,output,self.archives)

    def test_unknown_duplicate_private_redirect_and_hostile_pins_refused(self):
        mutations=[lambda x:x.update(unexpected=True),lambda x:x['packages'].append(copy.deepcopy(x['packages'][0])),
                   lambda x:x['packages'][0].update(url='https://private.example/public-test.tgz'),
                   lambda x:x['packages'][0].update(name='../secret'),lambda x:x['packages'][0].update(version='file:../secret'),
                   lambda x:x['packages'][0].update(integrity='sha1-'+base64.b64encode(b'x'*20).decode())]
        for mutate in mutations:
            value=copy.deepcopy(self.lock);mutate(value)
            with self.subTest(value=value),self.assertRaises(ValueError):builder.approved(json.dumps(value).encode())
        with self.assertRaises(ValueError):builder.approved(b'{"kind":1,"kind":2,"packages":[]}')
        with self.assertRaises(ValueError):builder.NoRedirect().redirect_request(None,None,None,None,None,None,None)
        value=copy.deepcopy(self.lock);value['packages']*=17
        with self.assertRaises(ValueError):builder.approved(json.dumps(value).encode())

    def test_missing_corrupt_linked_and_total_bounds_refuse_before_publication(self):
        (self.archives/self.filename).unlink()
        with self.assertRaises(OSError):builder.prepare_cache(self.lock_path,self.root/'missing',self.archives)
        (self.archives/self.filename).write_bytes(b'wrong')
        with self.assertRaises(ValueError):builder.prepare_cache(self.lock_path,self.root/'corrupt',self.archives)
        (self.archives/self.filename).unlink();outside=self.root/'outside';outside.write_bytes(self.payload)
        (self.archives/self.filename).symlink_to(outside)
        with self.assertRaises(OSError):builder.prepare_cache(self.lock_path,self.root/'link',self.archives)
        (self.archives/self.filename).unlink();os.link(outside,self.archives/self.filename)
        with self.assertRaises(ValueError):builder.prepare_cache(self.lock_path,self.root/'hardlink',self.archives)
        (self.archives/self.filename).unlink();(self.archives/self.filename).write_bytes(self.payload)
        with mock.patch.object(builder,'TOTAL_LIMIT',len(self.payload)-1),self.assertRaises(ValueError):
            builder.prepare_cache(self.lock_path,self.root/'total',self.archives)


class GuestControls(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(prefix='anv-npm-guest-inert-');self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)
        self.package=(HERE/'project-node/package.json').read_bytes()
        self.lock=(HERE/'project-node/package-lock.json').read_bytes()
        pin=json.loads((HERE/'npm-cache.lock.json').read_bytes())['packages'][0]
        self.approved={(pin['name'],pin['version']):dict(pin,file='0'*128+'.tgz')}

    def test_lock_exact_urls_integrity_flat_registry_scope(self):
        guest.validate_lock(self.package,self.lock,self.approved)
        mutations=[lambda x:x['packages']['node_modules/semver'].update(resolved='https://private.example/semver.tgz'),
                   lambda x:x['packages']['node_modules/semver'].update(integrity='sha512-'+base64.b64encode(b'x'*64).decode()),
                   lambda x:x['packages']['node_modules/semver'].update(version='7.7.2'),
                   lambda x:x['packages']['node_modules/semver'].update(link=True),
                   lambda x:x['packages'].update({'node_modules/a/node_modules/semver':x['packages']['node_modules/semver']})]
        for mutate in mutations:
            value=json.loads(self.lock);mutate(value)
            with self.subTest(value=value),self.assertRaises(ValueError):guest.validate_lock(self.package,json.dumps(value).encode(),self.approved)
        for spec in ['file:../secret','git+https://example/repo','workspace:*','npm:other@1.2.3','../local']:
            package=json.loads(self.package);package['dependencies']['semver']=spec
            with self.subTest(spec=spec),self.assertRaises(ValueError):guest.validate_lock(json.dumps(package).encode(),self.lock,self.approved)

    def run_guest(self,allow_scripts=False,test=False):
        work=self.root/('allow' if allow_scripts else 'default');work.mkdir()
        (work/'.anv-home').mkdir(mode=0o700)
        (work/'package.json').write_bytes(self.package);(work/'package-lock.json').write_bytes(self.lock)
        calls=[]
        def child(argv,**kwargs):
            calls.append((argv,kwargs));return SimpleNamespace(returncode=0)
        with mock.patch.object(guest,'WORK',work),mock.patch.object(guest.Path,'cwd',return_value=work),\
             mock.patch.object(guest.os,'getuid',return_value=65534),mock.patch.object(guest.os,'geteuid',return_value=65534),\
             mock.patch.object(guest,'approved_cache',return_value=self.approved),mock.patch.object(guest,'protected_directory'),\
             mock.patch.object(guest.subprocess,'run',side_effect=child),mock.patch.object(guest.os,'write'):
            self.assertEqual(guest.run(allow_scripts,test),0)
        return calls

    def test_default_script_and_environment_configuration_is_closed(self):
        calls=self.run_guest(test=True)
        self.assertEqual(len(calls),3)
        self.assertEqual(calls[0][0][1:3],['cache','add'])
        self.assertIn('--ignore-scripts',calls[0][0])
        self.assertIn('--ignore-scripts=true',calls[1][0]);self.assertIn('--ignore-scripts=true',calls[2][0])
        self.assertEqual(calls[2][0][1:3],['run','test'])
        for argv,kwargs in calls:
            for flag in ['--offline','--no-audit','--no-fund','--registry=https://registry.npmjs.org/','--script-shell=/bin/sh']:
                self.assertIn(flag,argv)
            self.assertEqual(set(kwargs['env']),{'PATH','HOME','TMPDIR','LC_ALL'})
            self.assertEqual(kwargs['stdin'],guest.subprocess.DEVNULL);self.assertTrue(kwargs['close_fds'])
            for prefix in ['--cache=','--userconfig=','--globalconfig=']:
                path=Path(next(a[len(prefix):] for a in argv if a.startswith(prefix)))
                self.assertIn(self.root,path.parents)
            self.assertGreater(kwargs['timeout'],0);self.assertLessEqual(kwargs['timeout'],75)

    def test_explicit_scripts_opt_in_never_changes_cache_offline_policy(self):
        calls=self.run_guest(allow_scripts=True,test=True)
        self.assertIn('--ignore-scripts',calls[0][0])
        for argv,_ in calls[1:]:self.assertIn('--ignore-scripts=false',argv);self.assertIn('--offline',argv)

    def test_hostile_project_npmrc_refuses_before_any_package_command(self):
        (self.root/'.npmrc').write_text('offline=false\nignore-scripts=false\ncache=/outside\nregistry=https://private.example/\n')
        with mock.patch.object(guest,'WORK',self.root),mock.patch.object(guest.Path,'cwd',return_value=self.root),\
             mock.patch.object(guest.os,'getuid',return_value=65534),mock.patch.object(guest.os,'geteuid',return_value=65534),\
             mock.patch.object(guest.subprocess,'run',side_effect=AssertionError('package command reached')),self.assertRaises(ValueError):
            guest.run()

    def test_immutable_manifest_archive_binding_refuses_missing_or_changed_bytes(self):
        root=self.root/'image';root.mkdir();archives=root/'npm-archives';archives.mkdir()
        payload=b'raw inert public archive fixture\n'
        digest=hashlib.sha512(payload).digest();filename=digest.hex()+'.tgz'
        row={'name':'public-test','version':'1.2.3','url':'https://registry.npmjs.org/public-test/-/public-test-1.2.3.tgz',
             'integrity':'sha512-'+base64.b64encode(digest).decode(),'file':filename,
             'bytes':len(payload),'sha256':hashlib.sha256(payload).hexdigest()}
        manifest={'kind':'anv-immutable-public-npm-cache-1','node_base':'node:22-bookworm-slim@sha256:'+'0'*64,
                  'approved_lock_sha256':'1'*64,'packages':[row],'archive_bytes':len(payload),
                  'max_packages':16,'max_archive_bytes':8<<20,'max_total_archive_bytes':32<<20}
        (root/'npm-cache.json').write_text(json.dumps(manifest));(archives/filename).write_bytes(payload)
        original=guest.read_file
        # Ownership is deliberately mocked: this is a content-binding unit
        # control, not a native root-ownership qualification.
        with mock.patch.object(guest,'ROOT',root),mock.patch.object(guest,'protected_directory'),\
             mock.patch.object(guest,'read_file',side_effect=lambda p,n,trusted=False:original(p,n)):
            self.assertEqual(guest.approved_cache()[('public-test','1.2.3')],row)
            (archives/filename).write_bytes(b'changed')
            with self.assertRaises(ValueError):guest.approved_cache()
            (archives/filename).unlink()
            with self.assertRaises(OSError):guest.approved_cache()

    def test_optimized_guest_refuses_without_npm_or_project_access(self):
        result=guest.subprocess.run([os.sys.executable,'-O',str(HERE/'anv-npm-ci'),'--test'],
            stdin=guest.subprocess.DEVNULL,capture_output=True,timeout=5)
        self.assertEqual(result.returncode,77)
        self.assertEqual(result.stdout,b'');self.assertEqual(result.stderr,b'ANV_APPROVED_OFFLINE_NPM_REFUSED\n')


class IntegrationControls(unittest.TestCase):
    def test_default_context_preserves_original_image_and_node_mode_is_explicit(self):
        with tempfile.TemporaryDirectory(prefix='anv-context-inert-') as temporary:
            root=Path(temporary);inputs=root/'inputs';inputs.mkdir()
            target='x86_64-unknown-linux-musl'
            archive=root/'codex.tgz'
            with tarfile.open(archive,'w:gz') as tar:
                for name in ['package/package.json','package/README.md',*['package/vendor/'+target+'/'+name for name in context.SELECTED]]:
                    raw=b'inert public input\n';info=tarfile.TarInfo(name);info.size=len(raw);tar.addfile(info,io.BytesIO(raw))
            lock={'codex_version':'inert','python_base':'public-test@sha256:'+'0'*64,
                  'packages':{'amd64':{'target':target,'sha512':base64.b64encode(hashlib.sha512(archive.read_bytes()).digest()).decode()}}}
            (inputs/'codex.lock.json').write_text(json.dumps(lock))
            for name in ['anv-codex-agent','anv-codex-agent-pty','anv-codex-tui-bootstrap','anv-online-verify','anv_codex_terminal.py']:
                (inputs/name).write_text('inert wrapper\n')
            with mock.patch.object(context,'HERE',inputs):record=context.prepare('amd64',root/'plain',archive)
            docker=(root/'plain/Dockerfile').read_text()
            self.assertNotIn('node_tooling',docker);self.assertNotIn('npm-cache',docker);self.assertNotIn('public_npm_cache',record)
            with mock.patch.object(context,'HERE',inputs),self.assertRaises(ValueError):
                context.prepare('amd64',root/'invalid',archive,npm_archives=root)
            (inputs/'anv-npm-ci').write_text('inert guest helper\n')
            payload=b'inert dependency archive, never extracted\n'
            integrity='sha512-'+base64.b64encode(hashlib.sha512(payload).digest()).decode()
            npm=root/'npm';npm.mkdir();filename=hashlib.sha512(payload).hexdigest()+'.tgz'
            (npm/filename).write_bytes(payload)
            approved=root/'approved.json';approved.write_text(json.dumps({'kind':'anv-approved-public-npm-cache-1',
                'node_base':'node:22-bookworm-slim@sha256:'+'0'*64,
                'packages':[{'name':'inert','version':'1.0.0','url':'https://registry.npmjs.org/inert/-/inert-1.0.0.tgz','integrity':integrity}]}))
            with mock.patch.object(context,'HERE',inputs):node=context.prepare('amd64',root/'node',archive,node_cache=approved,npm_archives=npm)
            self.assertIn('FROM node:22-bookworm-slim@sha256:'+'0'*64+' AS node_tooling',(root/'node/Dockerfile').read_text())
            self.assertIn('COPY --from=node_tooling / /\nCOPY --from=runtime / /',(root/'node/Dockerfile').read_text())
            self.assertEqual((root/'node/npm-archives'/filename).read_bytes(),payload)
            self.assertEqual(node['public_npm_cache']['packages'][0]['integrity'],integrity)
            self.assertEqual(stat.S_IMODE((root/'node/npm-cache.json').stat().st_mode),0o444)

    def test_native_receipt_oracles_require_exact_cache_miss_hooks_and_guard_success(self):
        finite=b'reviewed patch exported (agent exit status 0; text-100644 convention; original modes unverified)\n'
        streams={'stdout':b'ANV_LOCKED_NODE_APPLICATION_TEST_PASS\nANV_APPROVED_OFFLINE_NPM_INSTALL_AND_TEST_PASS\n'+finite,'stderr':b''}
        acceptance.validate_case('default-install-test',streams,b'',False)
        acceptance.validate_case('explicit-scripts',streams,acceptance.hook_patch(),False)
        with self.assertRaises(ValueError):acceptance.validate_case('default-install-test',streams,acceptance.hook_patch(),False)
        miss={'stdout':b'ANV_LOCKED_NODE_EMPTY_CACHE_ENOTCACHED_PASS\n'+finite,'stderr':b''}
        acceptance.validate_case('empty-cache',miss,b'',False)
        with self.assertRaises(ValueError):acceptance.validate_case('empty-cache',streams,b'',False)
        changed=dict(streams,stderr=b'warning\n')
        with self.assertRaises(ValueError):acceptance.validate_case('default-install-test',changed,b'',False)
        for bad in [streams['stdout']+b'late output\n',streams['stdout'].replace(b'agent exit status 0;',b'agent exit status 7;'),
                    b'agent exit status 0\n'+streams['stdout'].replace(b'agent exit status 0;',b'agent exit status 7;'),
                    b'ANV_LOCKED_NODE_APPLICATION_TEST_PASS\n'+streams['stdout'],
                    b'prefix\r'+streams['stdout'],
                    streams['stdout'].replace(b'ANV_LOCKED_NODE_APPLICATION_TEST_PASS\n',b'prefix ANV_LOCKED_NODE_APPLICATION_TEST_PASS\n')]:
            with self.subTest(bad=bad),self.assertRaises(ValueError):
                acceptance.validate_case('default-install-test',dict(streams,stdout=bad),b'',False)

    def test_change_plan_cli_create_and_delete_operands_match_absent_hooks(self):
        argv=acceptance.change_plan_arguments(Path('/owner/pub'),Path('/snapshot'),'a'*64,Path('/changes'))
        self.assertEqual(argv[:5],['project-change-plan',Path('/owner/pub'),Path('/snapshot'),'a'*64,Path('/changes')])
        self.assertEqual(len(argv),7)
        # Independently model the current CLI's two CSV operands. Both hooks
        # must be creates; no absent fixture file may enter DELETE_CSV.
        creates=[] if argv[5]=='-' else argv[5].split(',')
        deletes=[] if argv[6]=='-' else argv[6].split(',')
        selected={p.name for p in (HERE/'project-node').iterdir()}
        self.assertEqual(set(creates),{'install-hook-ran.txt','pretest-hook-ran.txt'})
        self.assertEqual(deletes,[])
        self.assertTrue(set(creates).isdisjoint(selected))


if __name__=='__main__':unittest.main()
