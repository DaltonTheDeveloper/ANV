"""Offline package/recipe controls with inert Mach-O headers; never execute them."""
import gzip
import hashlib
import io
import os
from pathlib import Path
import sys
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


if __name__ == '__main__':
    unittest.main()
