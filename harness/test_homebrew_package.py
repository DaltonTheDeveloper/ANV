"""Offline package/recipe controls with inert Mach-O headers; never execute them."""
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import sys
import shlex
import tarfile
import tempfile
import unittest
from types import SimpleNamespace
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent/'packaging'))
import build_homebrew
import homebrew_fixture


class HomebrewPackageTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix='anv-brew-controls-')
        self.addCleanup(self.temporary.cleanup)
        self.base = Path(self.temporary.name)
        raw = bytearray(128)
        raw[:4] = b'\xcf\xfa\xed\xfe'
        raw[4:8] = (0x01000007).to_bytes(4, 'little')
        raw[12:16] = (2).to_bytes(4, 'little')
        self.raw = bytes(raw)
        self.binary = self.base/'inert-header'
        self.binary.write_bytes(self.raw)
        self.digest = hashlib.sha256(self.raw).hexdigest()
        self.source = '1'*40

    def build(self, output='new', **changes):
        args = dict(binary=self.binary, expected=self.digest, architecture='amd64',
                    source=self.source, output=self.base/output)
        args.update(changes)
        return build_homebrew.build(**args)

    def test_deterministic_archive_and_local_recipe(self):
        old = os.umask(0o077)
        try:
            first = self.build('first')
            os.umask(0o022)
            second = self.build('second')
        finally:
            os.umask(old)
        self.assertEqual(first, second)
        a = self.base/'first/anv-development-darwin-amd64.tar.gz'
        b = self.base/'second/anv-development-darwin-amd64.tar.gz'
        self.assertEqual(a.read_bytes(), b.read_bytes())
        recipe = (a.parent/'anv-development.rb').read_bytes()
        self.assertEqual(recipe, build_homebrew.formula(a, first, 'amd64'))
        self.assertIn(b"depends_on arch: :x86_64", recipe)
        self.assertIn(b"url 'file:///", recipe)

    def test_bad_input_checksum_architecture_source_and_existing_paths(self):
        for changes in ({'expected': '0'*64}, {'architecture': 'arm64'},
                        {'architecture': 'mips'}, {'source': '../bad'}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                self.build(**changes)
            self.assertFalse((self.base/'new').exists())
        alias = self.base/'alias'
        alias.symlink_to(self.binary)
        with self.assertRaises(OSError):
            self.build(binary=alias)
        if hasattr(os, 'mkfifo'):
            fifo = self.base/'fifo'
            os.mkfifo(fifo)
            with self.assertRaises(ValueError):
                self.build(binary=fifo)
        output = self.base/'new'
        output.mkdir()
        retained = output/'retained'
        retained.write_bytes(b'retained')
        with self.assertRaises(ValueError):
            self.build()
        self.assertEqual(retained.read_bytes(), b'retained')

    def test_archive_rejects_extra_links_setid_duplicates_and_changed_bytes(self):
        files = build_homebrew.contents(self.raw, self.digest, 'amd64', self.source)
        for attack in ['extra', 'link', 'setid', 'duplicate', 'changed']:
            with self.subTest(attack=attack):
                output = io.BytesIO()
                with tarfile.open(fileobj=output, mode='w', format=tarfile.USTAR_FORMAT) as tar:
                    root = tarfile.TarInfo(build_homebrew.PREFIX)
                    root.type, root.mode = tarfile.DIRTYPE, 0o755
                    tar.addfile(root)
                    for name, (raw, mode) in files.items():
                        member = tarfile.TarInfo(build_homebrew.PREFIX+'/'+name)
                        member.mode, member.size = mode, len(raw)
                        if name == 'anv':
                            if attack == 'link':
                                member.type, member.linkname, member.size = tarfile.SYMTYPE, '/outside', 0
                            elif attack == 'setid':
                                member.mode = 0o4755
                            elif attack == 'changed':
                                raw = b'x'*len(raw)
                        tar.addfile(member, io.BytesIO(raw) if member.isreg() else None)
                        if name == 'anv' and attack == 'duplicate':
                            tar.addfile(member, io.BytesIO(raw))
                    if attack == 'extra':
                        tar.addfile(tarfile.TarInfo('unreviewed'))
                bad = gzip.compress(output.getvalue(), mtime=0)
                with self.assertRaises(ValueError):
                    build_homebrew.inspect(bad, files)

    def test_local_uri_cannot_inject_ruby(self):
        path = self.base/"#{system('unexpected')}'\\\narchive.tar.gz"
        recipe = build_homebrew.formula(path, self.digest, 'arm64').decode()
        self.assertNotIn("#{system", recipe)
        self.assertNotIn("'unexpected'", recipe)
        self.assertIn('%23%7B', recipe)
        self.assertIn('depends_on arch: :arm64', recipe)
        self.assertEqual(recipe.count('  def install\n'), 1)
        self.assertEqual(recipe.count('  test do\n'), 1)


class HomebrewFixtureCopyTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix='anv-brew-cache-controls-')
        self.addCleanup(self.temporary.cleanup)
        self.base = Path(self.temporary.name)
        self.cache = self.base/'cache'
        self.cache.mkdir()

    def test_internal_links_copy_without_shared_original_inodes(self):
        version = self.cache/'version'
        version.mkdir()
        (version/'ruby').write_bytes(b'synthetic-never-executed-ruby-cache')
        (self.cache/'current').symlink_to('version',target_is_directory=True)
        destination = self.base/'copy'
        first = homebrew_fixture.copy_cache(self.cache,destination)
        self.assertEqual(len(first),64)
        self.assertEqual(homebrew_fixture.inventory(self.cache),homebrew_fixture.inventory(destination))
        self.assertNotEqual((version/'ruby').stat().st_ino,(destination/'version/ruby').stat().st_ino)
        self.assertEqual((destination/'current').readlink(),Path('version'))
        (destination/'version/ruby').write_bytes(b'changed-only-copy')
        self.assertEqual((version/'ruby').read_bytes(),b'synthetic-never-executed-ruby-cache')

    def test_external_absolute_dangling_links_and_special_files_refused_before_copy(self):
        outside = self.base/'retained'
        outside.write_bytes(b'original-retained')
        for target in ['../retained',str(outside),'missing']:
            link = self.cache/'alias'
            link.symlink_to(target)
            with self.subTest(target=target),self.assertRaises((AssertionError,OSError)):
                homebrew_fixture.copy_cache(self.cache,self.base/'copy')
            self.assertFalse((self.base/'copy').exists())
            link.unlink()
        fifo = self.cache/'fifo'
        os.mkfifo(fifo)
        with self.assertRaises(AssertionError):
            homebrew_fixture.copy_cache(self.cache,self.base/'copy')
        self.assertFalse((self.base/'copy').exists())
        self.assertEqual(outside.read_bytes(),b'original-retained')

    def test_hardlinks_setid_budget_and_existing_destination_refused(self):
        leaf = self.cache/'ruby'
        leaf.write_bytes(b'public-cache')
        alias = self.cache/'other'
        os.link(leaf,alias)
        with self.assertRaises(AssertionError):
            homebrew_fixture.inventory(self.cache)
        alias.unlink()
        leaf.chmod(0o4755)
        with self.assertRaises(AssertionError):
            homebrew_fixture.inventory(self.cache)
        leaf.chmod(0o755)
        with mock.patch.object(homebrew_fixture,'CACHE_LIMIT',1),self.assertRaises(AssertionError):
            homebrew_fixture.copy_cache(self.cache,self.base/'copy')
        destination = self.base/'copy'
        destination.mkdir()
        (destination/'retained').write_bytes(b'keep')
        with self.assertRaises(AssertionError):
            homebrew_fixture.copy_cache(self.cache,destination)
        self.assertEqual((destination/'retained').read_bytes(),b'keep')

    def test_changed_cache_copy_never_accepted(self):
        leaf = self.cache/'ruby'
        leaf.write_bytes(b'before')
        original_copy = homebrew_fixture.shutil.copytree
        def mutate(source,destination,**kwargs):
            result = original_copy(source,destination,**kwargs)
            leaf.write_bytes(b'after')
            return result
        with mock.patch.object(homebrew_fixture.shutil,'copytree',side_effect=mutate),self.assertRaises(AssertionError):
            homebrew_fixture.copy_cache(self.cache,self.base/'copy')

    def test_tracked_bundle_subset_only_accepts_matching_entries_without_overwrite(self):
        lib = self.cache/'lib'
        lib.mkdir()
        (lib/'tracked.rb').write_bytes(b'exact-commit-source')
        (lib/'cached.rb').write_bytes(b'cached-public-input')
        destination = self.base/'copy'
        destination.mkdir()
        (destination/'lib').mkdir(mode=lib.stat().st_mode & 0o777)
        tracked = destination/'lib/tracked.rb'
        tracked.write_bytes((lib/'tracked.rb').read_bytes())
        stamp = tracked.stat()
        homebrew_fixture.copy_cache(self.cache,destination,merge_existing=True)
        self.assertEqual(homebrew_fixture.inventory(self.cache),homebrew_fixture.inventory(destination))
        self.assertEqual((tracked.stat().st_ino,tracked.stat().st_mtime_ns),(stamp.st_ino,stamp.st_mtime_ns))
        tracked.write_bytes(b'changed-tracked')
        with self.assertRaises(AssertionError):
            homebrew_fixture.copy_cache(self.cache,destination,merge_existing=True)
        self.assertEqual(tracked.read_bytes(),b'changed-tracked')
        tracked.write_bytes(b'exact-commit-source')
        (destination/'unexpected').write_bytes(b'keep')
        with self.assertRaises(AssertionError):
            homebrew_fixture.copy_cache(self.cache,destination,merge_existing=True)
        self.assertEqual((destination/'unexpected').read_bytes(),b'keep')


class HomebrewFixtureGroupTests(unittest.TestCase):
    def setUp(self):
        self.user='anvbrew012345abcdef'
        self.gid=40001
        self.roles = {self.user:self.gid,'staff':20,'everyone':12,'localaccounts':61,'admin':80,'wheel':0,'sudo':27}
        def by_name(name):
            if name not in self.roles:
                raise KeyError(name)
            return SimpleNamespace(gr_name=name,gr_gid=self.roles[name],gr_mem=[self.user] if name==self.user else [])
        def by_id(gid):
            for name,value in self.roles.items():
                if value==gid:
                    return SimpleNamespace(gr_name=name,gr_gid=gid,gr_mem=[self.user] if name==self.user else [])
            raise KeyError(gid)
        self.addCleanup(mock.patch.stopall)
        mock.patch.object(homebrew_fixture.grp,'getgrnam',side_effect=by_name).start()
        mock.patch.object(homebrew_fixture.grp,'getgrgid',side_effect=by_id).start()

    def test_directory_membership_is_distinct_and_unknown_privileged_or_ambiguous_groups_refuse(self):
        for values in [[self.gid],[12,self.gid,61]]:
            qualified = homebrew_fixture.checked_directory_groups(values,self.gid,self.user)
            self.assertEqual(qualified['directory_groups'],sorted(values))
            self.assertEqual(qualified['directory_group_roles'],homebrew_fixture.DARWIN_DIRECTORY_GROUPS | {self.user:self.gid})
        for values in [[],[12,61],[self.gid,self.gid],[self.gid,80],[self.gid,0],[self.gid,27],[self.gid,20],[self.gid,62],[self.gid,True],[self.gid,'12'],[self.gid,-1]]:
            with self.subTest(values=values),self.assertRaises(AssertionError):
                homebrew_fixture.checked_directory_groups(values,self.gid,self.user)
        self.roles['everyone']=80
        with self.assertRaises((AssertionError,KeyError)):
            homebrew_fixture.checked_directory_groups([self.gid,12],self.gid,self.user)

    def test_directory_diagnostics_and_exact_optional_role_qualification(self):
        self.roles.update({'_lpoperator':100,'com.apple.sharepoint.group.1':701})
        groups=[self.gid,12,61,100,701]
        rows=homebrew_fixture.directory_group_records(groups,self.gid,self.user)
        self.assertEqual([row['gid'] for row in rows],groups)
        self.assertEqual([row['status'] for row in rows],['matched']*5)
        self.assertEqual(rows[-2]['name'],'_lpoperator')
        self.assertTrue(rows[-2]['in_existing_directory_policy'])
        self.assertTrue(rows[-1]['in_existing_directory_policy'])
        checked=homebrew_fixture.checked_directory_groups(groups,self.gid,self.user)
        self.assertEqual(checked['directory_group_roles'],homebrew_fixture.DARWIN_DIRECTORY_GROUPS | homebrew_fixture.DARWIN_OPTIONAL_DIRECTORY_GROUPS | {self.user:self.gid})
        for extra in [702,700,101,80,0]:
            with self.subTest(extra=extra),self.assertRaises(AssertionError):
                homebrew_fixture.checked_directory_groups([self.gid,12,61,100,701,extra],self.gid,self.user)
        self.roles['com.apple.sharepoint.group.2']=self.roles.pop('com.apple.sharepoint.group.1')
        self.assertEqual(homebrew_fixture.checked_directory_groups(groups[:-1],self.gid,self.user)['directory_group_roles'],homebrew_fixture.DARWIN_DIRECTORY_GROUPS | {'_lpoperator':100,self.user:self.gid})
        with self.assertRaises((AssertionError,KeyError)):
            homebrew_fixture.checked_directory_groups(groups,self.gid,self.user)
        self.assertEqual(homebrew_fixture.directory_group_records([999]),[{'gid':999,'status':'unresolved'}])
        with mock.patch.object(homebrew_fixture.grp,'getgrgid',return_value=SimpleNamespace(gr_gid=20,gr_name='admin')):
            self.assertEqual(homebrew_fixture.directory_group_records([20])[0]['status'],'mismatched')
        self.assertEqual(homebrew_fixture.directory_group_records([True]),[{'status':'invalid-native-group-list'}])

    def test_kernel_drop_checks_use_legacy_process_list_not_python_directory_list(self):
        with mock.patch.object(homebrew_fixture.platform,'system',return_value='Darwin'), \
             mock.patch.object(homebrew_fixture,'darwin_kernel_groups',return_value=[self.gid]), \
             mock.patch.object(homebrew_fixture.os,'getgroups',side_effect=AssertionError('directory list is not a kernel oracle')), \
             mock.patch.object(homebrew_fixture.os,'getuid',return_value=40001), \
             mock.patch.object(homebrew_fixture.os,'geteuid',return_value=40001), \
             mock.patch.object(homebrew_fixture.os,'getgid',return_value=self.gid), \
             mock.patch.object(homebrew_fixture.os,'getegid',return_value=self.gid):
            actual=homebrew_fixture.require_unprivileged()
            self.assertEqual(actual['kernel_supplementary_groups'],[self.gid])
            self.assertEqual(actual['groups'],[self.gid])
            with mock.patch.object(homebrew_fixture,'darwin_kernel_groups',return_value=[self.gid,80]),self.assertRaises(AssertionError):
                homebrew_fixture.require_unprivileged()
            with mock.patch.object(homebrew_fixture,'darwin_kernel_groups',return_value=[self.gid,20]),self.assertRaises(AssertionError):
                homebrew_fixture.require_unprivileged()

    def test_fresh_group_record_and_collision_checks_do_not_adopt_existing_roles(self):
        listing=b'wheel 0\nstaff 20\nnogroup -1\nrole-without-posix-id\n'
        homebrew_fixture.check_fresh_group_listing(listing,self.user,self.gid)
        for extra in [(self.user+' 49999\n').encode(),('other '+str(self.gid)+'\n').encode(),b'other 30 40\n',b'other malformed\n']:
            with self.subTest(extra=extra),self.assertRaises(AssertionError):
                homebrew_fixture.check_fresh_group_listing(listing+extra,self.user,self.gid)
        identity='11111111-2222-4333-8444-555555555555'
        raw=('GeneratedUID: '+identity+'\nGroupMembership: '+self.user+'\nPrimaryGroupID: '+str(self.gid)+'\n').encode()
        self.assertEqual(homebrew_fixture.check_private_group_record(raw,self.user,self.gid,identity),{'name':self.user,'gid':self.gid,'generated_uid':identity})
        for bad in [raw.replace(self.user.encode(),b'other-user'),raw.replace(str(self.gid).encode(),b'20'),raw+b'GroupMembership: extra\n',raw.replace(identity.encode(),b'00000000-2222-4333-8444-555555555555')]:
            with self.subTest(bad=bad),self.assertRaises(AssertionError):
                homebrew_fixture.check_private_group_record(bad,self.user,self.gid,identity)

    def test_legacy_kernel_abi_refuses_failed_changed_oversized_or_duplicate_lists(self):
        class Function:
            def __init__(self,count,result,values):self.count,self.result,self.values=count,result,values
            def __call__(self,count,storage):
                if storage is None:return self.count
                for i,value in enumerate(self.values):storage[i]=value
                return self.result
        for count,result,values,passes in [(1,1,[20],True),(0,0,[],True),(-1,-1,[],False),(17,17,[],False),(1,-1,[],False),(1,0,[],False),(2,2,[20,20],False)]:
            function=Function(count,result,values)
            with self.subTest(count=count,result=result,values=values), \
                 mock.patch.object(homebrew_fixture.ctypes,'CDLL',return_value=SimpleNamespace(getgroups=function)) as library:
                if passes:
                    self.assertEqual(homebrew_fixture.darwin_kernel_groups(),values)
                    library.assert_called_once_with('/usr/lib/libSystem.B.dylib',use_errno=True)
                else:
                    with self.assertRaises(AssertionError):homebrew_fixture.darwin_kernel_groups()
        with mock.patch.object(homebrew_fixture.ctypes,'CDLL',return_value=SimpleNamespace()),self.assertRaises(AttributeError):
            homebrew_fixture.darwin_kernel_groups()

    def test_sudo_list_receipt_requires_exact_denial_not_one_exit_code(self):
        user='anvbrew012345abcdef'
        denied=('User '+user+' is not allowed to run sudo on synthetic-host.\n').encode()
        for code in [0,1]:
            self.assertTrue(homebrew_fixture.sudo_listing_denied(code,denied,b'',user))
        for code,stdout,stderr,name in [
            (2,denied,b'',user),(-1,denied,b'',user),(False,denied,b'',user),
            (0,b'',b'',user),(0,b'(ALL) NOPASSWD: ALL\n',b'',user),
            (0,denied+b'(ALL) NOPASSWD: ALL\n',b'',user),(1,denied,b'warning',user),
            (0,denied.replace(user.encode(),b'anvbrewffffffffffff'),b'',user),
            (0,denied,b'',user+'\n'),(0,b'\xff',b'',user)]:
            with self.subTest(code=code,stdout=stdout,stderr=stderr,name=name):
                self.assertFalse(homebrew_fixture.sudo_listing_denied(code,stdout,stderr,name))


class HomebrewFormulaTestGemTests(unittest.TestCase):
    def setUp(self):
        self.temporary=tempfile.TemporaryDirectory(prefix='anv-public-gem-controls-')
        self.addCleanup(self.temporary.cleanup)
        self.base=Path(self.temporary.name)
        self.payloads={'core':b'opaque-public-core-archive','formula-test':b'opaque-public-test-archive','native':b'opaque-public-native-archive'}
        self.gemfile=b'source "https://rubygems.org"\nruby ">= 4.0.0"\ngroup :formula_test, optional: true do\n  gem "formula-test", require: false\nend\ngroup :style, optional: true do\n  gem "style", require: false\nend\ngem "core"\n'
        self.lock=('GEM\n  remote: https://rubygems.org/\n  specs:\n    core (1.0.0)\n    formula-test (1.2.3)\n      native (>= 2, < 3)\n    native (2.1.0)\n    style (1.0.0)\n\nPLATFORMS\n  arm64-darwin\n\nDEPENDENCIES\n  core\n  formula-test\n  style\n\nCHECKSUMS\n'+''.join('  '+name+' ('+version+') sha256='+hashlib.sha256(self.payloads.get(name,b'style')).hexdigest()+'\n' for name,version in [('core','1.0.0'),('formula-test','1.2.3'),('native','2.1.0'),('style','1.0.0')])+'\nRUBY VERSION\n  ruby 4.0.10\n\nBUNDLED WITH\n  4.0.20\n').encode()
        roots,archives=homebrew_fixture.formula_test_gem_closure(self.gemfile,self.lock)
        self.manifest={'version':1,'homebrew_commit':'a'*40,'gemfile_sha256':hashlib.sha256(self.gemfile).hexdigest(),'lock_sha256':hashlib.sha256(self.lock).hexdigest(),'roots':roots,'archives':archives}

    def test_exact_default_and_formula_test_closure_excludes_other_optional_groups(self):
        roots,archives=homebrew_fixture.formula_test_gem_closure(self.gemfile,self.lock)
        self.assertEqual(roots,['core','formula-test'])
        self.assertEqual([row['name'] for row in archives],['core','formula-test','native'])
        self.assertEqual(archives[-1]['sha256'],hashlib.sha256(self.payloads['native']).hexdigest())

    def test_unknown_dsl_sources_ambiguous_versions_missing_checksums_and_constraints_refuse(self):
        for bad in [self.gemfile+b'system("unexpected")\n',self.gemfile.replace(b'gem "core"',b'gem "core", path: "/tmp"'),self.gemfile.replace(b'https://rubygems.org',b'http://rubygems.org'),self.gemfile.replace(b'optional: true',b'optional: false')]:
            with self.subTest(gemfile=bad),self.assertRaises(AssertionError):
                homebrew_fixture.formula_test_gem_closure(bad,self.lock)
        digest=hashlib.sha256(self.payloads['native']).hexdigest().encode()
        for bad in [self.lock.replace(b'https://rubygems.org/',b'https://other.invalid/'),self.lock.replace(b'PLATFORMS',b'GIT'),self.lock.replace(b'    native (2.1.0)',b'    native (2.1.0)\n    native (2.2.0)'),self.lock.replace(b'  native (2.1.0) sha256='+digest+b'\n',b''),self.lock.replace(b'native (>= 2, < 3)',b'native (>= 3)'),self.lock.replace(b'native (>= 2, < 3)',b'native (wildcard)'),self.lock.replace(b'    native (2.1.0)',b'    native (2.1.0-arm64-darwin)')]:
            with self.subTest(lock=bad),self.assertRaises(AssertionError):
                homebrew_fixture.formula_test_gem_closure(self.gemfile,bad)
        for version,constraint in [('2.0.9','~> 2.0.1'),('2.9','~> 2.0'),('3','~> 3'),('2.1','!= 2.0, <= 2.1')]:
            homebrew_fixture.checked_gem_constraint(version,constraint)
        for version,constraint in [('2.1','~> 2.0.1'),('3','~> 2.0'),('2.0','!= 2'),('2.0.pre','>= 0'),('2','*')]:
            with self.subTest(version=version,constraint=constraint),self.assertRaises(AssertionError):
                homebrew_fixture.checked_gem_constraint(version,constraint)

    def test_fetch_is_fixed_https_opaque_data_only_and_immutable_after_exact_checksums(self):
        destination=self.base/'archives'
        destination.mkdir()
        calls=[]
        payloads=self.payloads
        class Connection:
            def __init__(self,host,port,timeout,context):
                calls.append((host,port,timeout,context is not None))
            def request(self,method,path,headers):
                calls.append((method,path,headers))
                name=next(name for name in payloads if path.startswith('/downloads/'+name+'-'))
                self.response=io.BytesIO(payloads[name])
                self.size=len(payloads[name])
            def getresponse(self):
                return SimpleNamespace(status=200,getheader=lambda name: str(self.size) if name=='Content-Length' else None,read=self.response.read)
            def close(self):
                pass
        with mock.patch.object(homebrew_fixture.http.client,'HTTPSConnection',Connection):
            result=homebrew_fixture.fetch_public_gem_archives(self.manifest,destination)
        self.assertEqual(result['count'],3)
        self.assertEqual(result['bytes'],sum(map(len,payloads.values())))
        self.assertEqual(destination.stat().st_mode & 0o777,0o555)
        for item in self.manifest['archives']:
            path=destination/(item['name']+'-'+item['version']+'.gem')
            self.assertEqual(path.read_bytes(),payloads[item['name']])
            self.assertEqual(path.stat().st_mode & 0o777,0o444)
        for call in calls[::2]:
            self.assertEqual(call,('rubygems.org',443,15,True))
        for call in calls[1::2]:
            self.assertEqual(call[0],'GET')
            self.assertTrue(call[1].startswith('/downloads/') and call[1].endswith('.gem'))

    def test_fetch_refuses_redirect_encoding_bad_checksum_size_collision_and_deadline(self):
        first=self.manifest['archives'][0]
        raw=self.payloads[first['name']]
        for case in ['redirect','encoded','checksum','length','oversize','total','collision','deadline']:
            with self.subTest(case=case):
                target=self.base/case
                target.mkdir()
                if case=='collision':
                    (target/'retained').write_bytes(b'unchanged')
                response=SimpleNamespace(status=302 if case=='redirect' else 200,
                    getheader=lambda name: ('gzip' if case=='encoded' else None) if name=='Content-Encoding' else (str(len(raw)+1) if case=='length' else None),
                    read=io.BytesIO(b'changed' if case=='checksum' else raw).read)
                connection=SimpleNamespace(request=mock.Mock(),getresponse=lambda:response,close=mock.Mock())
                with mock.patch.object(homebrew_fixture.http.client,'HTTPSConnection',return_value=connection), \
                     mock.patch.object(homebrew_fixture,'GEM_LIMIT',len(raw)-1 if case=='oversize' else 16<<20), \
                     mock.patch.object(homebrew_fixture,'GEM_TOTAL_LIMIT',len(raw)-1 if case=='total' else 64<<20), \
                     mock.patch.object(homebrew_fixture.time,'monotonic',side_effect=[0,121] if case=='deadline' else None,return_value=0), \
                     self.assertRaises(AssertionError):
                    homebrew_fixture.fetch_public_gem_archives(self.manifest,target)
                if case=='collision':
                    self.assertEqual((target/'retained').read_bytes(),b'unchanged')
                self.assertTrue(target.exists())

    def test_manifest_cannot_choose_urls_paths_duplicate_or_unbounded_archives(self):
        for change in [{'url':'https://other.invalid/'},{'version':True},{'archives':self.manifest['archives']*6},{'roots':['../escape']},{'archives':[dict(self.manifest['archives'][0],name='../escape')]},{'archives':[dict(self.manifest['archives'][0],version='1?token=secret')]}]:
            with self.subTest(change=change),self.assertRaises(AssertionError):
                homebrew_fixture.checked_gem_manifest(self.manifest|change)

    def test_optimized_entrypoints_refuse_before_arguments_paths_or_network(self):
        for arguments in [[],['--fetch-public-gems'],['--fetch-public-gems',str(self.base/'missing'),str(self.base/'uncreated')],
                          ['--prepare-core-source'],['--prepare-core-source',str(self.base/'missing'),str(self.base/'uncreated')]]:
            with self.subTest(arguments=arguments):
                result=homebrew_fixture.subprocess.run([sys.executable,'-O',homebrew_fixture.__file__,*arguments],
                    stdin=homebrew_fixture.subprocess.DEVNULL,capture_output=True,timeout=5,env={'PATH':os.defpath})
                self.assertNotEqual(result.returncode,0)
                self.assertEqual(result.stdout,b'')
                self.assertIn(b'RuntimeError: Optimized validation refused',result.stderr)
                self.assertFalse((self.base/'uncreated').exists())

    def test_only_exact_pinned_ruby_version_conditional_is_recognized_without_evaluation(self):
        branch=(b'if ENV.fetch("HOMEBREW_USE_RUBY_FROM_PATH", "").empty?\n'
                b'  ruby "~> 4.0.0"\nelse\n  ruby ">= 4.0.0"\nend')
        known=self.gemfile.replace(b'ruby ">= 4.0.0"',branch)
        self.assertEqual(homebrew_fixture.formula_test_gem_closure(known,self.lock),
                         homebrew_fixture.formula_test_gem_closure(self.gemfile,self.lock))
        for bad in [known.replace(b'HOMEBREW_USE_RUBY_FROM_PATH',b'OTHER_SELECTOR'),known.replace(b'.empty?',b'== ""'),
                    known.replace(b'~> 4.0.0',b'~> 3.4.0'),known.replace(b'else\n',b'else\n  gem "extra"\n'),
                    known.replace(branch,branch+b'\n'+branch),known.replace(branch,b'group :style, optional: true do\n'+branch+b'\nend'),
                    self.gemfile.replace(b'ruby ">= 4.0.0"',b'ruby "~> 4.0.0"')]:
            with self.subTest(gemfile=bad),self.assertRaises(AssertionError):
                homebrew_fixture.formula_test_gem_closure(bad,self.lock)
        for value in ['', '1']:
            with mock.patch.dict(os.environ,{'HOMEBREW_USE_RUBY_FROM_PATH':value}),self.assertRaisesRegex(AssertionError,'selector must be absent'):
                homebrew_fixture.formula_test_gem_closure(known,self.lock)

    def test_bundle_mapping_requires_exact_private_install_and_verified_archive_cache_namespaces(self):
        gem_home=self.base/'copied-prefix/Library/Homebrew/vendor/bundle/ruby/4.0.0'
        gem_cache=gem_home/'cache'
        files=sorted(item['name']+'-'+item['version']+'.gem' for item in self.manifest['archives'])
        good={'bundle_path':str(gem_home),'app_cache':str(gem_cache),'bundler_version':'4.0.20','cache_files':files}
        self.assertEqual(homebrew_fixture.checked_bundle_mapping(good,gem_home,gem_cache,self.manifest['archives']),good)
        for bad in [good|{'bundle_path':'/opt/homebrew/Library/Homebrew/vendor/bundle/ruby/4.0.0'},
                    good|{'bundle_path':'vendor/bundle/ruby/4.0.0'},good|{'app_cache':str(self.base/'other/cache')},
                    good|{'app_cache':str(gem_cache/'../cache')},good|{'app_cache':'/usr/local/Homebrew/vendor/cache'},
                    good|{'app_cache':'vendor/cache'},good|{'cache_files':files[1:]},good|{'cache_files':files+files},
                    good|{'cache_files':files+['../outside-1.gem']},good|{'cache_files':files*50},
                    good|{'bundler_version':'5.0.0'},good|{'source':'https://other.invalid/'}]:
            with self.subTest(mapping=bad),self.assertRaises(AssertionError):
                homebrew_fixture.checked_bundle_mapping(bad,gem_home,gem_cache,self.manifest['archives'])

    def test_ruby_selector_environment_refuses_fetch_entry_before_paths_or_platform(self):
        for value in ['', '1']:
            result=homebrew_fixture.subprocess.run([sys.executable,homebrew_fixture.__file__,'--fetch-public-gems'],
                stdin=homebrew_fixture.subprocess.DEVNULL,capture_output=True,timeout=5,
                env={'PATH':os.defpath,'HOMEBREW_USE_RUBY_FROM_PATH':value})
            self.assertNotEqual(result.returncode,0)
            self.assertEqual(result.stdout,b'')
            self.assertIn(b'Cached Homebrew Ruby selector must be absent',result.stderr)


class HomebrewCoreSourceTests(unittest.TestCase):
    def setUp(self):
        self.temporary=tempfile.TemporaryDirectory(prefix='anv-core-source-controls-')
        self.addCleanup(self.temporary.cleanup)
        self.base=Path(self.temporary.name)
        self.prefix='homebrew-core-'+homebrew_fixture.CORE_COMMIT
        self.data=b'raise "source stays opaque data"\n'
        self.rows={'Aliases':['directory',0o555],'Aliases/foo':['link','../Formula/foo.rb'],
                   'Formula':['directory',0o555],
                   'Formula/foo.rb':['file',0o444,len(self.data),hashlib.sha256(self.data).hexdigest()]}
        self.digest=lambda value:hashlib.sha256(json.dumps(value,sort_keys=True,separators=(',',':')).encode()).hexdigest()

    def members(self):
        rows=[]
        for name in ['', 'Aliases', 'Formula']:
            item=tarfile.TarInfo(self.prefix+('/'+name if name else ''))
            item.type,item.mode=tarfile.DIRTYPE,0o755
            rows.append(item)
        regular=tarfile.TarInfo(self.prefix+'/Formula/foo.rb')
        regular.mode,regular.size=0o644,len(self.data)
        rows.append(regular)
        link=tarfile.TarInfo(self.prefix+'/Aliases/foo')
        link.type,link.mode,link.linkname=tarfile.SYMTYPE,0o777,'../Formula/foo.rb'
        rows.append(link)
        return rows

    def fixture_archive(self):
        stream=io.BytesIO()
        with tarfile.open(fileobj=stream,mode='w',format=tarfile.USTAR_FORMAT) as archive:
            for member in self.members():
                archive.addfile(member,io.BytesIO(self.data) if member.isreg() else None)
        return gzip.compress(stream.getvalue(),mtime=0)

    def pin(self,archive):
        return {'commit':homebrew_fixture.CORE_COMMIT,'archive_sha256':hashlib.sha256(archive).hexdigest(),
                'tree_sha256':self.digest(self.rows),'formula_names_sha256':self.digest(['foo']),
                'formula_count':1,'entries':4}

    def test_real_entry_graph_extracts_only_opaque_immutable_source_and_internal_links(self):
        raw=self.fixture_archive()
        path=self.base/'source.tar.gz'
        path.write_bytes(raw)
        expected=self.pin(raw)
        target=self.base/'core-source'
        with mock.patch.object(homebrew_fixture,'CORE_ARCHIVE_SHA256',expected['archive_sha256']), \
             mock.patch.object(homebrew_fixture,'CORE_PIN',expected):
            self.assertEqual(homebrew_fixture.extract_core_source(path,target),expected)
        self.assertEqual(homebrew_fixture.inventory(target),self.rows)
        self.assertEqual((target/'Formula/foo.rb').read_bytes(),self.data)
        self.assertEqual((target/'Aliases/foo').readlink(),Path('../Formula/foo.rb'))
        self.assertEqual(target.stat().st_mode & 0o777,0o555)

    def test_archive_graph_rejects_escaping_aliases_special_duplicate_case_and_unbounded_entries(self):
        for case in ['escape','absolute','case','duplicate','hardlink','fifo','sparse','link-ancestor','link-chain','external-link','directory-link','oversized','total','count']:
            with self.subTest(case=case):
                rows=self.members()
                member=tarfile.TarInfo(self.prefix+'/Formula/bad.rb')
                member.mode=0o644
                if case=='escape':member.name=self.prefix+'/../outside'
                elif case=='absolute':member.name='/absolute'
                elif case=='case':member.name=self.prefix+'/Formula/FOO.rb'
                elif case=='duplicate':member.name=rows[-2].name
                elif case=='hardlink':member.type,member.linkname=tarfile.LNKTYPE,rows[-2].name
                elif case=='fifo':member.type=tarfile.FIFOTYPE
                elif case=='sparse':member.sparse=[]
                elif case=='link-ancestor':member.name=self.prefix+'/Aliases/foo/child'
                elif case in ['link-chain','external-link','directory-link']:
                    member.type=tarfile.SYMTYPE
                    member.linkname={'link-chain':'../Aliases/foo','external-link':'../../outside','directory-link':'../Formula'}[case]
                elif case=='oversized':member.size=homebrew_fixture.CORE_FILE_LIMIT+1
                rows.append(member)
                with mock.patch.object(homebrew_fixture,'CORE_TOTAL_LIMIT',1 if case=='total' else 64<<20), \
                     mock.patch.object(homebrew_fixture,'CORE_ENTRY_LIMIT',2 if case=='count' else 16000), \
                     self.assertRaises(AssertionError):
                    homebrew_fixture.checked_core_archive_entries(rows)

    def test_cached_source_requires_exact_git_blob_bytes_and_no_symlink_ancestor(self):
        source=self.base/'cached'
        (source/'Formula').mkdir(parents=True)
        (source/'Aliases').mkdir()
        (source/'Formula/foo.rb').write_bytes(self.data)
        (source/'Aliases/foo').symlink_to('../Formula/foo.rb')
        blob=lambda data:hashlib.sha1(b'blob '+str(len(data)).encode()+b'\0'+data).hexdigest()
        listing=('100644 blob '+blob(self.data)+'\tFormula/foo.rb\0'+
                 '120000 blob '+blob(b'../Formula/foo.rb')+'\tAliases/foo\0').encode()
        expected=self.pin(self.fixture_archive())
        with mock.patch.object(homebrew_fixture,'CORE_ARCHIVE_SHA256',expected['archive_sha256']), \
             mock.patch.object(homebrew_fixture,'CORE_PIN',expected):
            self.assertEqual(homebrew_fixture.copy_pinned_cached_core(source,listing,self.base/'copied'),expected)
        for bad in [listing.replace(blob(self.data).encode(),b'0'*40),listing.replace(b'Formula/foo.rb',b'../outside')]:
            with self.assertRaises(AssertionError):
                homebrew_fixture.copy_pinned_cached_core(source,bad,self.base/'uncreated')
            self.assertFalse((self.base/'uncreated').exists())
        (source/'Formula').rename(source/'real-formula')
        (source/'Formula').symlink_to(source/'real-formula',target_is_directory=True)
        with self.assertRaises(AssertionError):
            homebrew_fixture.copy_pinned_cached_core(source,listing,self.base/'uncreated')
        self.assertFalse((self.base/'uncreated').exists())

    def test_core_fetch_has_fixed_origin_checksum_bounds_and_no_collision_adoption(self):
        raw=self.fixture_archive()
        expected=self.pin(raw)
        requests=[]
        class Connection:
            def __init__(self,host,port,timeout,context):
                requests.append((host,port,timeout,context is not None))
            def request(self,method,path,headers):
                requests.append((method,path))
            def getresponse(self):
                return SimpleNamespace(status=200,getheader=lambda name:None,read=io.BytesIO(raw).read)
            def close(self):
                pass
        with mock.patch.object(homebrew_fixture.http.client,'HTTPSConnection',Connection), \
             mock.patch.object(homebrew_fixture,'CORE_ARCHIVE_SHA256',expected['archive_sha256']), \
             mock.patch.object(homebrew_fixture,'CORE_PIN',expected):
            self.assertEqual(homebrew_fixture.fetch_pinned_core_source(self.base/'public.tar.gz',self.base/'core-source'),expected)
        self.assertEqual(requests,[('codeload.github.com',443,15,True),('GET','/Homebrew/homebrew-core/tar.gz/'+homebrew_fixture.CORE_COMMIT)])
        for case in ['redirect','checksum','size','collision']:
            with self.subTest(case=case):
                archive=self.base/(case+'.tar.gz')
                target=self.base/case
                if case=='collision':target.mkdir()
                response=SimpleNamespace(status=302 if case=='redirect' else 200,getheader=lambda name:None,read=io.BytesIO(raw).read)
                connection=SimpleNamespace(request=mock.Mock(),getresponse=lambda:response,close=mock.Mock())
                with mock.patch.object(homebrew_fixture.http.client,'HTTPSConnection',return_value=connection), \
                     mock.patch.object(homebrew_fixture,'CORE_ARCHIVE_LIMIT',1 if case=='size' else 16<<20), \
                     self.assertRaises(AssertionError):
                    homebrew_fixture.fetch_pinned_core_source(archive,target)
                if case!='collision':self.assertFalse(target.exists())

    def test_core_registration_requires_exact_readonly_source_and_locator_identities(self):
        frame=self.base/'source'
        frame.mkdir()
        source=self.base/'core-source'
        source.mkdir(mode=0o555)
        prefix=self.base/'prefix'
        parent=prefix/'Library/Taps/homebrew'
        parent.mkdir(parents=True)
        link=parent/'homebrew-core'
        link.symlink_to(source)
        parent.chmod(0o555)
        identity=lambda path:[path.lstat().st_dev,path.lstat().st_ino]
        value={'pin':homebrew_fixture.CORE_PIN,'source_identity':identity(source),'parent_identity':identity(parent),
               'link_identity':identity(link),'method':'FETCHED_PINNED_OFFICIAL_CORE_ARCHIVE',
               'cached_observation':{'present':False,'layout_qualified':False,'revision':None,'tracked_bytes_verified':False,'reused':False}}
        context={'core_source':value}
        original=Path.lstat
        def root_stat(path,*args,**kwargs):
            s=original(path,*args,**kwargs)
            return SimpleNamespace(st_mode=s.st_mode,st_uid=0,st_dev=s.st_dev,st_ino=s.st_ino)
        with mock.patch.object(homebrew_fixture,'ROOT',frame),mock.patch.object(Path,'lstat',root_stat):
            self.assertEqual(homebrew_fixture.check_core_registration(context,prefix),value)
            for key in ['source_identity','parent_identity','link_identity']:
                with self.subTest(key=key),self.assertRaises(AssertionError):
                    homebrew_fixture.check_core_registration({'core_source':value|{key:[0,0]}},prefix)
            parent.chmod(0o777)
            with self.assertRaises(AssertionError):
                homebrew_fixture.check_core_registration(context,prefix)
            parent.chmod(0o755)
            link.unlink()
            link.symlink_to(self.base/'outside')
            parent.chmod(0o555)
            changed=value|{'link_identity':identity(link)}
            with self.assertRaises(AssertionError):
                homebrew_fixture.check_core_registration({'core_source':changed},prefix)

    def test_complete_expanded_tar_bound_precedes_metadata_parsing_and_framing_is_closed(self):
        stream=io.BytesIO()
        with tarfile.open(fileobj=stream,mode='w',format=tarfile.PAX_FORMAT) as archive:
            item=tarfile.TarInfo(self.prefix+'/Formula/foo.rb')
            item.size=1
            item.pax_headers={'comment':'x'*16000}
            archive.addfile(item,io.BytesIO(b'x'))
        raw=gzip.compress(stream.getvalue(),mtime=0)
        path=self.base/'metadata.tar.gz'
        path.write_bytes(raw)
        with mock.patch.object(homebrew_fixture,'CORE_ARCHIVE_SHA256',hashlib.sha256(raw).hexdigest()), \
             mock.patch.object(homebrew_fixture,'CORE_TOTAL_LIMIT',1024), \
             mock.patch.object(homebrew_fixture.tarfile,'open') as parser, \
             self.assertRaisesRegex(AssertionError,'Expanded core tar exceeds bound'):
            homebrew_fixture.extract_core_source(path,self.base/'uncreated')
        parser.assert_not_called()
        self.assertFalse((self.base/'uncreated').exists())
        good=gzip.decompress(self.fixture_archive())
        with tarfile.open(fileobj=io.BytesIO(good),mode='r:') as archive:
            homebrew_fixture.checked_core_archive_entries(archive)
            end=archive.offset
        for bad in [good+b'nonzero trailing bytes',good[:end]+b'\0'*512]:
            raw=gzip.compress(bad,mtime=0)
            path=self.base/('bad-'+hashlib.sha256(raw).hexdigest()+'.tar.gz')
            path.write_bytes(raw)
            with mock.patch.object(homebrew_fixture,'CORE_ARCHIVE_SHA256',hashlib.sha256(raw).hexdigest()),self.assertRaisesRegex(AssertionError,'Invalid core tar end framing'):
                homebrew_fixture.extract_core_source(path,self.base/'uncreated')
            self.assertFalse((self.base/'uncreated').exists())

    def test_same_size_cached_mutation_rejects_without_executing_git_clean_filter(self):
        source=self.base/'filter-cache'
        source.mkdir()
        (source/'Formula').mkdir()
        (source/'Formula/foo.rb').write_bytes(self.data)
        env={'PATH':os.defpath,'HOME':str(self.base),'GIT_CONFIG_NOSYSTEM':'1','GIT_CONFIG_GLOBAL':'/dev/null'}
        def git(*args):
            return homebrew_fixture.subprocess.run(['/usr/bin/git','-c','core.hooksPath=/dev/null','-c','core.fsmonitor=false','-C',str(source),*args],
                env=env,stdin=homebrew_fixture.subprocess.DEVNULL,capture_output=True,check=True,timeout=5).stdout
        git('init','--quiet')
        git('config','user.email','synthetic@invalid')
        git('config','user.name','ANV synthetic fixture')
        git('add','Formula/foo.rb')
        git('commit','--quiet','-m','synthetic source fixture')
        revision=git('rev-parse','HEAD').decode().strip()
        marker=self.base/'filter-executed'
        program=self.base/'filter.py'
        program.write_text('import pathlib,sys\npathlib.Path(sys.argv[1]).write_text("unexpected")\nsys.stdout.buffer.write(sys.stdin.buffer.read())\n')
        command=' '.join(map(shlex.quote,[sys.executable,str(program),str(marker)]))
        git('config','filter.anv-core-test.clean',command)
        (source/'.git/info/attributes').write_text('Formula/foo.rb filter=anv-core-test\n')
        changed=self.data.replace(b'opaque',b'mutant')
        self.assertEqual(len(changed),len(self.data))
        (source/'Formula/foo.rb').write_bytes(changed)
        calls=[]
        def run(args,**unused):
            calls.append([str(value) for value in args])
            return homebrew_fixture.subprocess.run([str(value) for value in args],env=env,
                stdin=homebrew_fixture.subprocess.DEVNULL,capture_output=True,check=True,timeout=5).stdout
        with mock.patch.object(homebrew_fixture,'CORE_COMMIT',revision):
            observed,listing=homebrew_fixture.pinned_core_cache_listing(source,run)
            self.assertEqual(observed,revision)
            with self.assertRaises(AssertionError):
                homebrew_fixture.copy_pinned_cached_core(source,listing,self.base/'uncreated')
        self.assertEqual(len(calls),2)
        self.assertEqual(calls[0][-2:],['rev-parse','HEAD'])
        self.assertEqual(calls[1][-5:],['ls-tree','-r','-z','--full-tree',revision])
        self.assertFalse(marker.exists())
        self.assertFalse((self.base/'uncreated').exists())


if __name__ == '__main__':
    unittest.main()
