"""Real Git/ZIP transport controls; synthetic binaries are never executed."""
import copy
import gzip
import hashlib
import json
import os
from pathlib import Path, PurePosixPath, PureWindowsPath
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
import zipfile

import native_inspection as inspection

ROOT=Path(__file__).resolve().parents[1]


class NativeInspectionTests(unittest.TestCase):
    def setUp(self):
        self.temporary=tempfile.TemporaryDirectory(prefix='anv-inspection-fixture-')
        self.addCleanup(self.temporary.cleanup)
        self.root=Path(self.temporary.name)
        self.repo=self.root/'repo';self.repo.mkdir()
        self.git('init','-q')
        self.git('config','core.autocrlf','false')
        (self.repo/'harness').mkdir()
        self.driver=b'# synthetic cross-filesystem driver\n'
        (self.repo/'harness/migration_filesystems.py').write_bytes(self.driver)
        (self.repo/'crlf.txt').write_bytes(b'exact\r\nsource\r\n')
        (self.repo/'binary.dat').write_bytes(bytes(range(256)))
        for name,raw in {'LICENSE':b'synthetic MIT\n','THIRD_PARTY_NOTICES.md':b'synthetic notices\n',
                         **{'packaging/'+name:b'synthetic packaging fixture; never executed\n' for name in
                            ['install.sh','uninstall.sh','Install-Anv.ps1','Uninstall-Anv.ps1','README.md']}}.items():
            file=self.repo/name;file.parent.mkdir(parents=True,exist_ok=True);file.write_bytes(raw)
        self.git('add','.')
        self.git('-c','user.name=ANV synthetic fixture','-c','user.email=synthetic@invalid','commit','-qm','synthetic')
        self.commit=self.git('rev-parse','HEAD').decode().strip()
        self.source=self.root/'source.tar.gz'
        subprocess.run([sys.executable,str(ROOT/'scripts/source-archive.py'),str(self.source)],cwd=self.repo,check=True,capture_output=True)

    def git(self,*args):
        return subprocess.check_output(['git','-c','core.hooksPath='+str(self.root/'no-hooks'),'-c','commit.gpgsign=false',*args],cwd=self.repo,stderr=subprocess.PIPE)

    def native_input(self,target='linux/amd64',suffix=''):
        directory=self.root/('native-'+target.replace('/','-')+suffix);directory.mkdir()
        binary=b'synthetic nonexecutable candidate '+target.encode()
        name=inspection.binary_name(target)
        metadata={'SOURCE_COMMIT':(self.commit+'\n').encode(),'TOOLCHAIN':b'go version synthetic\n',
                  'BUILD_PROFILE':('native='+target+'\nCGO_ENABLED='+('1' if target.startswith('darwin/') else '0')+'\n').encode(),
                  'LICENSE':b'synthetic MIT\n','THIRD_PARTY_NOTICES.md':b'synthetic notices\n'}
        for label in ['build-a','build-b']:
            build=directory/label;build.mkdir()
            files=dict(metadata);files[name]=binary;source=bytearray(self.source.read_bytes())
            if target=='darwin/amd64':source[9]=3 # different gzip OS header, identical raw tar
            files['anv-source.tar.gz']=bytes(source)
            for filename,raw in files.items():(build/filename).write_bytes(raw)
            checksum_bytes=''.join(inspection.digest(raw)+'  '+filename+'\n' for filename,raw in sorted(files.items())).encode()
            if target.startswith('windows/'):
                checksum_bytes=checksum_bytes.replace(b'\n',b'\r\n')
            (build/'SHA256SUMS').write_bytes(checksum_bytes)
        (directory/('anv.exe' if target.startswith('windows/') else 'anv')).write_bytes(binary)
        system,arch=target.split('/')
        report={k:True for k in inspection.FLAGS}
        report.update(source_commit=self.commit,target=target,runner_identity='synthetic fixture',
                      candidate_sha256=inspection.digest(binary),
                      runner_observations={'system':system,'architecture':arch,'kernel':'synthetic','execution_method':'native','translated':False},
                      commands=[{'argv':['go','test','-count=1','-v','./...'],'exit_code':0,'expected_exit_code':0}])
        (directory/'native-core.json').write_bytes(json.dumps(report,indent=2).encode())
        if system=='linux':
            cross={k:True for k in ['source_checkout_clean','different_filesystems_verified','original_bytes_identity_mode_mtime_preserved','real_kernel_write_failure_preserves_original_and_no_completion']}
            cross.update(source_commit=self.commit,binary_sha256=inspection.digest(binary),driver_sha256=inspection.digest(self.driver))
            (directory/'migration-cross-filesystem.json').write_bytes(json.dumps(cross).encode())
        return directory

    def zip_directory(self,directory,path):
        with zipfile.ZipFile(path,'x',zipfile.ZIP_DEFLATED) as archive:
            for item in sorted(directory.iterdir()):archive.writestr(item.name,item.read_bytes())
        return inspection.digest(path.read_bytes())

    def package(self,target='linux/amd64',suffix='',parts=False):
        original=self.native_input(target,suffix)
        output=self.root/('inspection-'+target.replace('/','-')+suffix)
        partdir=self.root/('parts'+suffix) if parts else None
        index=inspection.package_native(original,output,target,self.commit,partdir,self.repo)
        archive=self.root/(output.name+'.zip');api_sha=self.zip_directory(output,archive)
        return original,output,index,archive,api_sha,partdir

    def test_six_bundles_and_complete_git_source_positive(self):
        bundles={};parts=[]
        for target in sorted(inspection.TARGETS):
            original,output,index,archive,sha,partdir=self.package(target,parts=target=='linux/amd64')
            self.assertEqual(inspection.verify_bundle(archive,target,self.commit,sha,self.repo),index)
            self.assertEqual((output/'candidate.bin').read_bytes(),(original/('anv.exe' if target.startswith('windows/') else 'anv')).read_bytes())
            self.assertLess(archive.stat().st_size,inspection.ZIP_LIMIT)
            bundles[target]={'zip':str(archive),'api_sha256':sha}
            if partdir:
                for item in sorted(partdir.iterdir()):
                    partzip=self.root/(item.stem+'.zip')
                    with zipfile.ZipFile(partzip,'x',zipfile.ZIP_DEFLATED) as z:z.writestr(item.name,item.read_bytes())
                    parts.append({'zip':str(partzip),'api_sha256':inspection.digest(partzip.read_bytes())})
        checked=inspection.verify_six(bundles,self.commit,self.repo,parts)
        self.assertEqual(set(checked),inspection.TARGETS)
        self.assertGreater(len({c['source']['sha256'] for c in checked.values()}),1)
        # A self-consistent index with a different raw source hash cannot be
        # substituted even when every file digest and API fixture digest agrees.
        altered=dict(bundles);target='darwin/arm64'
        path=Path(altered[target]['zip'])
        with zipfile.ZipFile(path) as z:contents={i.filename:z.read(i) for i in z.infolist()}
        manifest=json.loads(contents['inspection.json']);manifest['source']['tar_sha256']='e'*64
        contents['inspection.json']=inspection.canonical(manifest)
        forged=self.root/'wrong-source-target.zip'
        with zipfile.ZipFile(forged,'x') as z:
            for name,raw in contents.items():z.writestr(name,raw)
        altered[target]={'zip':str(forged),'api_sha256':inspection.digest(forged.read_bytes())}
        with self.assertRaises(ValueError):inspection.verify_six(altered,self.commit,self.repo,parts)
        with self.assertRaises(ValueError):inspection.verify_six({k:v for k,v in bundles.items() if k!='windows/arm64'},self.commit,self.repo,parts)

    def test_producer_rejects_changed_copies_or_reports_before_outputs(self):
        for mode in ['cli','build-b','metadata','checksum','component','driver','target','source']:
            with self.subTest(mode=mode):
                original=self.native_input(suffix='-'+mode)
                if mode=='cli':(original/'anv').write_bytes(b'changed')
                elif mode=='build-b':(original/'build-b'/inspection.binary_name('linux/amd64')).write_bytes(b'changed')
                elif mode=='metadata':(original/'build-b/LICENSE').write_bytes(b'changed')
                elif mode=='checksum':(original/'build-b/SHA256SUMS').write_bytes(b'changed')
                elif mode=='driver':
                    path=original/'migration-cross-filesystem.json';value=json.loads(path.read_bytes());value['driver_sha256']='e'*64;path.write_bytes(json.dumps(value).encode())
                else:
                    path=original/'native-core.json';value=json.loads(path.read_bytes())
                    if mode=='component':value[inspection.FLAGS[3]]=False
                    elif mode=='target':value['target']='linux/arm64'
                    else:value['source_commit']='e'*40
                    path.write_bytes(json.dumps(value).encode())
                output=self.root/('refused-'+mode)
                with self.assertRaises(ValueError):inspection.package_native(original,output,'linux/amd64',self.commit,repo=self.repo)
                self.assertFalse(output.exists())

    def test_windows_original_checksum_newlines_are_exact(self):
        for target in ['windows/amd64','windows/arm64','linux/amd64']:
            for ending in ['LF','CRLF','mixed','bare-CR','mismatch','extra']:
                with self.subTest(target=target,ending=ending):
                    original=self.native_input(target,'-'+ending)
                    first=original/'build-a/SHA256SUMS';second=original/'build-b/SHA256SUMS'
                    normal=first.read_bytes().replace(b'\r\n',b'\n')
                    changed={'LF':normal,'CRLF':normal.replace(b'\n',b'\r\n'),
                             'mixed':normal.replace(b'\n',b'\r\n',1),'bare-CR':normal.replace(b'\n',b'\r'),
                             'mismatch':normal,'extra':normal+b'\n'}[ending]
                    first.write_bytes(changed);second.write_bytes(changed)
                    if ending=='mismatch':second.write_bytes(changed.replace(b'\n',b'\r\n'))
                    output=self.root/('output-'+target.replace('/','-')+'-'+ending)
                    accepts=ending=='LF' or ending=='CRLF' and target.startswith('windows/')
                    if accepts:
                        inspection.package_native(original,output,target,self.commit,repo=self.repo)
                        self.assertEqual((output/'build-a.SHA256SUMS').read_bytes(),changed)
                    else:
                        with self.assertRaises(ValueError):inspection.package_native(original,output,target,self.commit,repo=self.repo)
                        self.assertFalse(output.exists())

    def test_full_primary_assembly_requires_exact_work_plan_proof(self):
        inputs=self.root/'primary-inputs';inputs.mkdir()
        for target in sorted(inspection.TARGETS):
            original=self.native_input(target,'-primary')
            original.rename(inputs/('native-core-'+target.replace('/','-')))
        report=inputs/'native-core-windows-arm64/native-core.json'
        original_raw=report.read_bytes();original=json.loads(original_raw)
        for flag in ['owner_work_plan_native_cli_verified', 'owner_work_plan_preflight_native_cli_verified', 'owner_native_application_bundle_cli_verified', 'remote_worker_transport_and_key_cli_components_verified', 'remote_worker_explicit_profile_cli_component_verified']:
            for name,value in [('missing',None),('false',False),('integer',1)]:
                with self.subTest(flag=flag,name=name):
                    changed=dict(original)
                    if value is None:del changed[flag]
                    else:changed[flag]=value
                    report.write_bytes(json.dumps(changed).encode());output=self.root/('assembly-refused-'+flag+'-'+name)
                    result=subprocess.run([sys.executable,str(ROOT/'scripts/assemble-candidate.py'),str(inputs),str(output)],cwd=self.repo,capture_output=True,timeout=20)
                    self.assertNotEqual(result.returncode,0);self.assertFalse(output.exists())
        report.write_bytes(original_raw);output=self.root/'assembly-positive'
        result=subprocess.run([sys.executable,str(ROOT/'scripts/assemble-candidate.py'),str(inputs),str(output)],cwd=self.repo,capture_output=True,timeout=20)
        self.assertEqual(result.returncode,0,result.stderr)
        manifest=json.loads((output/'NATIVE_PROVENANCE.json').read_bytes())
        self.assertEqual(len(manifest['targets']),6)
        self.assertTrue(all(row['owner_work_plan_native_cli_verified'] is True for row in manifest['targets']))
        self.assertTrue(all(row['owner_work_plan_preflight_native_cli_verified'] is True for row in manifest['targets']))
        self.assertTrue(all(row['owner_native_application_bundle_cli_verified'] is True for row in manifest['targets']))
        self.assertTrue(all(row['remote_worker_transport_and_key_cli_components_verified'] is True for row in manifest['targets']))
        self.assertTrue(all(row['remote_worker_explicit_profile_cli_component_verified'] is True for row in manifest['targets']))
        self.assertFalse(manifest['full_product_completion']);self.assertFalse(manifest['publication_authorized'])

    def test_actual_checksum_producer_has_platform_independent_order_and_lf(self):
        # Execute the actual build stanza on real fixture files. PureWindowsPath
        # demonstrates the earlier native Path ordering without claiming native
        # Windows execution here; native_core also runs this suite on all6 hosts.
        names=['anv-windows-amd64.exe','SOURCE_COMMIT','BUILD_PROFILE','anv-source.tar.gz','LICENSE','THIRD_PARTY_NOTICES.md','TOOLCHAIN']
        self.assertNotEqual([p.name for p in sorted(map(PurePosixPath,names))],
                            [p.name for p in sorted(map(PureWindowsPath,names))])
        directory=self.root/'actual-checksums';directory.mkdir()
        for name in reversed(names):(directory/name).write_bytes(('synthetic '+name+'\n').encode())
        code=(ROOT/'scripts/build-release.sh').read_text().split("<<'CHECKSUMS'\n",1)[1].split('\nCHECKSUMS',1)[0]
        with mock.patch.object(sys,'argv',['checksum-fixture',str(directory)]):
            exec(compile(code,'scripts/build-release.sh:CHECKSUMS','exec'),{})
        expected=''.join(inspection.digest((directory/name).read_bytes())+'  '+name+'\n' for name in sorted(names)).encode('utf-8')
        self.assertEqual((directory/'SHA256SUMS').read_bytes(),expected)
        self.assertNotIn(b'\r',expected)

    def test_zip_and_external_binding_refusals(self):
        _,output,index,archive,sha,_=self.package()
        for invalid in [None,'','e'*64]:
            with self.assertRaises(ValueError):inspection.verify_bundle(archive,'linux/amd64',self.commit,invalid,self.repo)
        with self.assertRaises(ValueError):inspection.verify_bundle(archive,'windows/arm64',self.commit,sha,self.repo)
        for mode in ['duplicate','traversal','symlink','extra','coherent-report','coherent-candidate','release-claim','duplicate-json']:
            with self.subTest(mode=mode):
                data={p.name:p.read_bytes() for p in output.iterdir()}
                manifest=copy.deepcopy(index)
                if mode=='extra':data['extra.txt']=b'extra'
                elif mode=='coherent-report':
                    report=json.loads(data['native-core.json']);report[inspection.FLAGS[2]]=False;data['native-core.json']=json.dumps(report).encode()
                elif mode=='coherent-candidate':data['candidate.bin']=b'changed'
                elif mode=='release-claim':manifest['full_product_completion']=True
                for name in ['native-core.json','candidate.bin']:
                    manifest['files'][name]={'bytes':len(data[name]),'sha256':inspection.digest(data[name])}
                data['inspection.json']=inspection.canonical(manifest)
                if mode=='duplicate-json':data['inspection.json']=data['inspection.json'][:-2]+b',"schema_version":1}\n'
                forged=self.root/(mode+'.zip')
                with zipfile.ZipFile(forged,'x',zipfile.ZIP_DEFLATED) as z:
                    for name,raw in data.items():z.writestr(name,raw)
                    if mode=='duplicate':z.writestr('candidate.bin',data['candidate.bin'])
                    elif mode=='traversal':z.writestr('../outside',b'not extracted')
                    elif mode=='symlink':
                        link=zipfile.ZipInfo('link');link.create_system=3;link.external_attr=(stat.S_IFLNK|0o777)<<16;z.writestr(link,b'candidate.bin')
                with self.assertRaises(ValueError):inspection.verify_bundle(forged,'linux/amd64',self.commit,inspection.digest(forged.read_bytes()),self.repo)
        self.assertFalse((self.root/'outside').exists())

    def test_parts_complete_and_exact_commit_not_head(self):
        _,_,index,_,_,partdir=self.package(parts=True)
        part=next(partdir.iterdir());archive=self.root/'part.zip'
        with zipfile.ZipFile(archive,'x') as z:z.writestr(part.name,part.read_bytes())
        # The verifier must use the explicitly selected original commit even
        # after HEAD advances. It must reject a tree object with a40hex name.
        (self.repo/'crlf.txt').write_bytes(b'new HEAD\n');self.git('add','.');self.git('-c','user.name=ANV synthetic fixture','-c','user.email=synthetic@invalid','commit','-qm','next')
        inspection.verify_source_parts([{'zip':str(archive),'api_sha256':inspection.digest(archive.read_bytes())}],index['source'],self.commit,self.repo)
        with self.assertRaises(ValueError):inspection.verify_source_parts([{'zip':str(archive),'api_sha256':'e'*64}],index['source'],self.commit,self.repo)
        with self.assertRaises(ValueError):inspection.verify_source_parts([{'zip':str(archive),'api_sha256':None}],index['source'],self.commit,self.repo)
        for parts in [[],[{'zip':str(archive),'api_sha256':inspection.digest(archive.read_bytes())}]*2]:
            with self.assertRaises(ValueError):inspection.verify_source_parts(parts,index['source'],self.commit,self.repo)
        tree=self.git('rev-parse',self.commit+'^{tree}').decode().strip()
        with self.assertRaises(AssertionError):inspection.verify_source_parts([{'zip':str(archive),'api_sha256':inspection.digest(archive.read_bytes())}],index['source'],tree,self.repo)
        changed=self.root/'changed-part.zip'
        with zipfile.ZipFile(changed,'x') as z:z.writestr(part.name,part.read_bytes()+b'changed')
        with self.assertRaises(ValueError):inspection.verify_source_parts([{'zip':str(changed),'api_sha256':inspection.digest(changed.read_bytes())}],index['source'],self.commit,self.repo)

    def test_descriptor_bounds_and_optimized_mode_refusal(self):
        _,_,index,_,_,_=self.package()
        for mode in ['bool-size','part-name','part-size','tar-size','whole-size']:
            source=copy.deepcopy(index['source'])
            if mode=='bool-size':source['bytes']=True
            elif mode=='part-name':source['parts'][0]['name']='../part'
            elif mode=='part-size':source['parts'][0]['bytes']=inspection.PART+1
            elif mode=='tar-size':source['tar_bytes']=inspection.SOURCE_LIMIT+1
            else:source['bytes']+=1
            with self.assertRaises(ValueError):inspection.validate_source_description(source)
        run=subprocess.run([sys.executable,'-O',str(ROOT/'harness/native_inspection.py'),'--help'],capture_output=True)
        self.assertNotEqual(run.returncode,0)

    def test_actual_multiple_parts_and_reordering_refused(self):
        # Incompressible synthetic public bytes force the real16MiB transport
        # boundary. They are never keys, executable input or external data.
        (self.repo/'large.dat').write_bytes(os.urandom(inspection.PART+1024))
        self.git('add','.');self.git('-c','user.name=ANV synthetic fixture','-c','user.email=synthetic@invalid','commit','-qm','large source')
        self.commit=self.git('rev-parse','HEAD').decode().strip()
        self.source.unlink()
        subprocess.run([sys.executable,str(ROOT/'scripts/source-archive.py'),str(self.source)],cwd=self.repo,check=True,capture_output=True)
        _,_,index,_,_,partdir=self.package(parts=True)
        self.assertEqual(len(index['source']['parts']),2)
        paths=[]
        for part in sorted(partdir.iterdir()):
            path=self.root/(part.stem+'-large.zip')
            with zipfile.ZipFile(path,'x') as z:z.writestr(part.name,part.read_bytes())
            paths.append({'zip':str(path),'api_sha256':inspection.digest(path.read_bytes())})
        inspection.verify_source_parts(paths,index['source'],self.commit,self.repo)
        with self.assertRaises(ValueError):inspection.verify_source_parts(list(reversed(paths)),index['source'],self.commit,self.repo)
        with self.assertRaises(ValueError):inspection.verify_source_parts(paths[:1],index['source'],self.commit,self.repo)

    def test_zip_decompression_has_explicit_budget(self):
        archive=self.root/'budget.zip';payload=b'A'*100000
        with zipfile.ZipFile(archive,'x',zipfile.ZIP_DEFLATED) as z:z.writestr('payload.bin',payload)
        original=zipfile._get_decompressor;requests=[]
        def bounded(kind):
            decompressor=original(kind)
            class Budget:
                def decompress(self,raw,max_length=0):
                    self_check=0<max_length<=inspection.PART+1
                    if not self_check:raise RuntimeError('unbounded ZIP decompression')
                    requests.append(max_length)
                    return decompressor.decompress(raw,max_length)
                def __getattr__(self,name):return getattr(decompressor,name)
            return Budget()
        with mock.patch.object(zipfile,'_get_decompressor',bounded):
            self.assertEqual(inspection.zip_contents(archive,inspection.PART,inspection.digest(archive.read_bytes())),{'payload.bin':payload})
        self.assertTrue(requests)


if __name__=='__main__':unittest.main()
