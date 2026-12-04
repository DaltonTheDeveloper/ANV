"""Supplemental native artifact transport. Never executes or extracts binaries.

Full native uploads/assembly remain authoritative independent checks. Callers
pin the official API ZIP SHA externally; self-consistent data is not native proof.
"""
if not __debug__:
    raise RuntimeError('optimized native inspection refused')

import argparse
import gzip
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile
import zipfile

PART = 16 << 20
SOURCE_LIMIT = 256 << 20
CORE_LIMIT = 30 << 20
ZIP_LIMIT = 32 << 20
TARGETS = {system+'/'+arch for system in ['linux','darwin','windows'] for arch in ['amd64','arm64']}
ROOT = Path(__file__).resolve().parents[1]
META = {'SOURCE_COMMIT','TOOLCHAIN','BUILD_PROFILE','LICENSE','THIRD_PARTY_NOTICES.md'}
FLAGS = ['two_clean_native_builds_identical','install_uninstall_and_tamper_refusal_verified',
         'migration_archive_lifecycle_and_signed_projection_verified',
         'multi_original_migration_lifecycle_and_union_projection_verified',
         'workspace_journal_native_storage_lease_and_cli_verified',
         'manual_reviewed_changes_native_cli_verified','reviewed_workspace_cli_and_metadata_controls_verified',
         'owner_work_plan_native_cli_verified', 'owner_work_plan_preflight_native_cli_verified',
         'owner_native_application_bundle_cli_verified', 'remote_worker_transport_and_key_cli_components_verified',
         'remote_worker_explicit_profile_cli_component_verified']


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',',':')).encode()+b'\n'


def json_object(raw):
    def pairs(items):
        result = {}
        for key, value in items:
            require(key not in result, 'duplicate JSON key')
            result[key] = value
        return result
    result = json.loads(raw, object_pairs_hook=pairs)
    require(type(result) is dict, 'JSON object required')
    return result


def hex_digest(value, length=64):
    require(type(value) is str and re.fullmatch('[0-9a-f]{'+str(length)+'}', value), 'canonical digest required')


def read_file(path, limit):
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and 0 < info.st_size <= limit, 'regular bounded input required')
    with path.open('rb') as stream:
        opened = os.fstat(stream.fileno())
        require((opened.st_dev,opened.st_ino)==(info.st_dev,info.st_ino), 'input identity changed')
        raw = stream.read(limit+1)
        after = os.fstat(stream.fileno())
        require((opened.st_size,opened.st_mtime_ns,opened.st_ctime_ns)==(after.st_size,after.st_mtime_ns,after.st_ctime_ns), 'input changed')
    require(len(raw)==info.st_size, 'input read bound')
    return raw


def source_description(path):
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and 0 < info.st_size <= SOURCE_LIMIT, 'source input bound')
    whole = hashlib.sha256()
    parts = []
    with path.open('rb') as stream:
        opened = os.fstat(stream.fileno())
        require((opened.st_dev,opened.st_ino)==(info.st_dev,info.st_ino), 'source identity changed')
        for i in range(17):
            raw = stream.read(PART)
            if not raw:
                break
            require(i<16, 'source part count')
            whole.update(raw)
            parts.append({'name':f'{i:03d}.bin','bytes':len(raw),'sha256':digest(raw)})
        after = os.fstat(stream.fileno())
        require((opened.st_size,opened.st_mtime_ns,opened.st_ctime_ns)==(after.st_size,after.st_mtime_ns,after.st_ctime_ns), 'source changed')
    require(sum(p['bytes'] for p in parts)==info.st_size, 'source length changed')
    total, tar_hash = 0, hashlib.sha256()
    with gzip.open(path, 'rb') as stream:
        while True:
            raw = stream.read(min(PART, SOURCE_LIMIT-total+1))
            if not raw:
                break
            total += len(raw)
            require(total<=SOURCE_LIMIT, 'inflated source bound')
            tar_hash.update(raw)
    return {'bytes':info.st_size,'sha256':whole.hexdigest(),'tar_bytes':total,'tar_sha256':tar_hash.hexdigest(),'parts':parts}


def validate_source_description(value):
    require(type(value) is dict and set(value)=={'bytes','sha256','tar_bytes','tar_sha256','parts'}, 'source descriptor schema')
    for field in ['bytes','tar_bytes']:
        require(type(value[field]) is int and 0<value[field]<=SOURCE_LIMIT, 'source size bound')
    for field in ['sha256','tar_sha256']:
        hex_digest(value[field])
    parts = value['parts']
    require(type(parts) is list and 1<=len(parts)<=16, 'source parts bound')
    for i, item in enumerate(parts):
        require(type(item) is dict and set(item)=={'name','bytes','sha256'} and item['name']==f'{i:03d}.bin', 'closed source part name/order')
        require(type(item['bytes']) is int and 0<item['bytes']<=PART and (i==len(parts)-1 or item['bytes']==PART), 'source part size')
        hex_digest(item['sha256'])
    require(sum(p['bytes'] for p in parts)==value['bytes'], 'source part completeness')


def binary_name(target):
    return 'anv-'+target.replace('/','-')+('.exe' if target.startswith('windows/') else '')


def validate_report(report, target, commit, candidate):
    require(target in TARGETS and report['target']==target and report['source_commit']==commit, 'report source/target mismatch')
    require(all(report[k] is True for k in FLAGS), 'missing native component proof')
    require(type(report['runner_identity']) is str and 0<len(report['runner_identity'])<=1024, 'runner identity required')
    require(report.get('full_product_completion',False) is False and report.get('publication_authorized',False) is False, 'native component scope required')
    system, arch = target.split('/')
    observed = report['runner_observations']
    require(observed['system']==system and observed['architecture']==arch and observed['execution_method']=='native' and observed['translated'] is False, 'native runner binding')
    require(type(report['commands']) is list and len(report['commands'])<=10000, 'command receipt bound')
    require(all(type(c['exit_code']) is int and type(c['expected_exit_code']) is int and c['exit_code']==c['expected_exit_code'] for c in report['commands']), 'command failure')
    require(any(c['argv']==['go','test','-count=1','-v','./...'] and c['exit_code']==0 for c in report['commands']), 'uncached native suite required')
    require(report['candidate_sha256']==digest(candidate), 'native candidate mismatch')


def validate_payload(files, target, commit, source, repo=None):
    hex_digest(commit,40)
    require(target in TARGETS, 'six native target required')
    required = META | {'native-core.json','candidate.bin','build-a.SHA256SUMS','build-b.SHA256SUMS'}
    if target.startswith('linux/'):
        required.add('migration-cross-filesystem.json')
    require(set(files)==required, 'closed core payload inventory')
    validate_source_description(source)
    validate_report(json_object(files['native-core.json']),target,commit,files['candidate.bin'])
    require(files['SOURCE_COMMIT']==(commit+'\n').encode(), 'source marker mismatch')
    cgo = '1' if target.startswith('darwin/') else '0'
    require(files['BUILD_PROFILE'].decode().splitlines()==['native='+target,'CGO_ENABLED='+cgo], 'native build profile')
    require(files['TOOLCHAIN'].startswith(b'go version '), 'toolchain receipt')
    sums = {name:digest(files[name]) for name in META}
    sums[binary_name(target)] = digest(files['candidate.bin'])
    sums['anv-source.tar.gz'] = source['sha256']
    expected = ''.join(sha+'  '+name+'\n' for name,sha in sorted(sums.items())).encode()
    # The unchanged native build producer uses Path.write_text. Native Windows
    # translates LF to CRLF; preserve original table bytes and exact A/B equality.
    # No generic whitespace normalization, mixed endings or Unix CRLF admission.
    encodings = [expected]
    if target.startswith('windows/'):
        encodings.append(expected.replace(b'\n',b'\r\n'))
    require(files['build-a.SHA256SUMS']==files['build-b.SHA256SUMS'] and
            files['build-a.SHA256SUMS'] in encodings, 'original build checksum membership/equality')
    if target.startswith('linux/'):
        cross = json_object(files['migration-cross-filesystem.json'])
        require(cross['source_commit']==commit and cross['binary_sha256']==digest(files['candidate.bin']) and cross['source_checkout_clean'] is True, 'cross-filesystem source binding')
        require(all(cross[k] is True for k in ['different_filesystems_verified','original_bytes_identity_mode_mtime_preserved','real_kernel_write_failure_preserves_original_and_no_completion']), 'cross-filesystem checks')
        driver = commit+':harness/migration_filesystems.py'
        size = int(subprocess.check_output(['git','cat-file','-s',driver],cwd=repo or ROOT))
        require(0<size<=1<<20, 'cross-filesystem driver bound')
        require(cross['driver_sha256']==digest(subprocess.check_output(['git','cat-file','blob',driver],cwd=repo or ROOT)), 'cross-filesystem driver source mismatch')


def package_native(input_dir, output_dir, target, commit, source_parts=None, repo=None):
    require(target in TARGETS, 'native target required')
    hex_digest(commit,40)
    require(subprocess.check_output(['git','cat-file','-t',commit],cwd=repo or ROOT).strip()==b'commit', 'commit object required')
    require(not output_dir.exists() and (source_parts is None or not source_parts.exists()), 'new output required')
    require(source_parts is None or output_dir.resolve()!=source_parts.resolve(), 'distinct output directories required')
    first, second = input_dir/'build-a', input_dir/'build-b'
    require(all(stat.S_ISDIR(p.lstat().st_mode) and not p.is_symlink() for p in [input_dir,first,second]), 'real native input directories required')
    candidate_name = binary_name(target)
    expected = META | {candidate_name,'anv-source.tar.gz','SHA256SUMS'}
    require(set(p.name for p in first.iterdir())==set(p.name for p in second.iterdir())==expected, 'closed build inventory')
    source = source_description(first/'anv-source.tar.gz')
    require(source_description(second/'anv-source.tar.gz')==source, 'actual source build pairs differ')
    files = {name:read_file(first/name,1<<20) for name in META}
    for name in META:
        require(read_file(second/name,1<<20)==files[name], 'actual metadata build pairs differ')
    candidate = read_file(input_dir/('anv.exe' if target.startswith('windows/') else 'anv'),PART)
    require(read_file(first/candidate_name,PART)==read_file(second/candidate_name,PART)==candidate, 'actual CLI/build-A/build-B bytes differ')
    files.update({'candidate.bin':candidate,'native-core.json':read_file(input_dir/'native-core.json',8<<20),
                  'build-a.SHA256SUMS':read_file(first/'SHA256SUMS',1<<20),'build-b.SHA256SUMS':read_file(second/'SHA256SUMS',1<<20)})
    if target.startswith('linux/'):
        files['migration-cross-filesystem.json']=read_file(input_dir/'migration-cross-filesystem.json',1<<20)
    validate_payload(files,target,commit,source,repo)
    manifest = {'schema_version':1,'classification':'DEVELOPMENT_NATIVE_INSPECTION_ONLY','target':target,'source_commit':commit,
                'full_product_completion':False,'publication_authorized':False,'source':source,
                'files':{name:{'bytes':len(raw),'sha256':digest(raw)} for name,raw in sorted(files.items())}}
    index = canonical(manifest)
    require(len(index)<=128<<10 and sum(map(len,files.values()))+len(index)<=CORE_LIMIT, 'inspection payload bound')
    output_dir.mkdir(mode=0o700)
    for name, raw in files.items():
        with (output_dir/name).open('xb') as stream:
            stream.write(raw)
    if source_parts is not None:
        source_parts.mkdir(mode=0o700)
        with (first/'anv-source.tar.gz').open('rb') as stream:
            for part in source['parts']:
                raw = stream.read(part['bytes'])
                require(len(raw)==part['bytes'] and digest(raw)==part['sha256'], 'source changed during part copy')
                with (source_parts/part['name']).open('xb') as output:
                    output.write(raw)
            require(stream.read(1)==b'', 'source grew during part copy')
    with (output_dir/'inspection.json').open('xb') as stream:
        stream.write(index) # complete manifest last; incomplete outputs cannot verify
    return manifest


def zip_contents(path, limit, expected_sha=None):
    raw = read_file(path,ZIP_LIMIT)
    if expected_sha is not None:
        hex_digest(expected_sha)
        require(digest(raw)==expected_sha, 'external API ZIP digest mismatch')
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        entries = archive.infolist()
        require(0<len(entries)<=32 and len({p.filename for p in entries})==len(entries), 'ZIP duplicate/count bound')
        require(sum(p.file_size for p in entries)<=limit, 'ZIP inflated bound')
        for p in entries:
            require(re.fullmatch('[A-Za-z0-9_.-]+',p.filename) and p.filename not in ['.','..'] and not p.is_dir(), 'flat regular ZIP entry required')
            require(stat.S_IFMT(p.external_attr>>16) in [0,stat.S_IFREG] and not (p.flag_bits&1), 'ZIP link/special/encryption refused')
            require(p.compress_type in [zipfile.ZIP_STORED,zipfile.ZIP_DEFLATED], 'ZIP codec refused')
            require(0<p.file_size<=PART, 'ZIP member bound')
        files={}
        for p in entries:
            with archive.open(p,'r') as stream:
                data=stream.read(p.file_size+1)
                require(len(data)==p.file_size and stream.read(1)==b'', 'ZIP member length/EOF')
            files[p.filename]=data
        return files


def verify_bundle(path, target, commit, api_sha256, repo=None):
    hex_digest(api_sha256)
    hex_digest(commit,40)
    require(subprocess.check_output(['git','cat-file','-t',commit],cwd=repo or ROOT).strip()==b'commit', 'commit object required')
    files = zip_contents(path,CORE_LIMIT,api_sha256)
    raw = files.pop('inspection.json')
    require(len(raw)<=128<<10, 'inspection index bound')
    manifest = json_object(raw)
    require(canonical(manifest)==raw and set(manifest)=={'schema_version','classification','target','source_commit','full_product_completion','publication_authorized','source','files'}, 'canonical index schema')
    require(type(manifest['schema_version']) is int and manifest['schema_version']==1 and manifest['classification']=='DEVELOPMENT_NATIVE_INSPECTION_ONLY', 'index version/classification')
    require(manifest['target']==target and manifest['source_commit']==commit and manifest['full_product_completion'] is False and manifest['publication_authorized'] is False, 'index source/target/scope')
    require(type(manifest['files']) is dict and set(manifest['files'])==set(files), 'index inventory')
    for name, item in manifest['files'].items():
        require(type(item) is dict and set(item)=={'bytes','sha256'} and type(item['bytes']) is int and item['bytes']==len(files[name]), 'indexed file size')
        require(item['sha256']==digest(files[name]), 'indexed file digest')
    validate_payload(files,target,commit,manifest['source'],repo)
    return manifest


def verify_source_parts(parts, source, commit, repo):
    validate_source_description(source)
    require(type(parts) is list and len(parts)==len(source['parts']), 'all source parts required')
    spec=importlib.util.spec_from_file_location('anv_full_source_verifier',Path(__file__).resolve().parents[1]/'scripts/assemble-candidate.py')
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
    with tempfile.TemporaryDirectory(prefix='anv-inspection-source-') as temporary:
        assembled=Path(temporary)/'source.tar.gz'
        total,whole=0,hashlib.sha256()
        with assembled.open('xb') as output:
            for received,part in zip(parts,source['parts']):
                require(type(received) is dict and set(received)=={'zip','api_sha256'}, 'source part API descriptor required')
                hex_digest(received['api_sha256'])
                files=zip_contents(Path(received['zip']),PART,received['api_sha256'])
                require(set(files)=={part['name']}, 'source part ZIP name/order')
                raw=files[part['name']]
                require(len(raw)==part['bytes'] and digest(raw)==part['sha256'], 'source part digest/size')
                total+=len(raw);whole.update(raw);output.write(raw)
        require(total==source['bytes'] and whole.hexdigest()==source['sha256'], 'complete source gzip mismatch')
        require(source_description(assembled)==source, 'source tar/index mismatch')
        tar_sha=module.verify_source(assembled,commit,repo)
        require(tar_sha==source['tar_sha256'], 'full Git source mismatch')
    return tar_sha


def verify_six(bundles, commit, repo, parts):
    require(set(bundles)==TARGETS, 'all six native bundles required')
    checked={target:verify_bundle(Path(value['zip']),target,commit,value['api_sha256'],repo) for target,value in bundles.items()}
    sources=[item['source'] for item in checked.values()]
    require(len({(s['tar_bytes'],s['tar_sha256']) for s in sources})==1, 'cross-target raw source tar mismatch')
    # Native compressors may produce different gzip bytes for the same exact
    # tar. Inspect the complete Linux/AMD64 gzip; compare all six raw tar hashes.
    verify_source_parts(parts,checked['linux/amd64']['source'],commit,repo)
    return checked


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    sub=parser.add_subparsers(dest='command',required=True)
    pack=sub.add_parser('pack');pack.add_argument('input',type=Path);pack.add_argument('output',type=Path);pack.add_argument('target',choices=sorted(TARGETS));pack.add_argument('--source-parts',type=Path)
    for name in ['verify','source']:
        command=sub.add_parser(name);command.add_argument('zip',type=Path);command.add_argument('api_sha256');command.add_argument('target',choices=sorted(TARGETS));command.add_argument('commit')
        if name=='source':command.add_argument('repo',type=Path);command.add_argument('parts',type=Path)
        else:command.add_argument('--repo',type=Path,default=ROOT)
    six=sub.add_parser('six');six.add_argument('commit');six.add_argument('repo',type=Path);six.add_argument('bundles',type=Path);six.add_argument('parts',type=Path)
    args=parser.parse_args()
    if args.command=='pack':
        commit=subprocess.check_output(['git','rev-parse','HEAD'],text=True).strip()
        require(not subprocess.check_output(['git','status','--porcelain','--untracked-files=normal']), 'clean checkout required for native packaging')
        result=package_native(args.input,args.output,args.target,commit,args.source_parts,Path.cwd())
        print('Supplementary native inspection prepared; full native packages and release gates remain required.')
    elif args.command=='six':
        bundles=json_object(read_file(args.bundles,128<<10))
        parts=json_object(read_file(args.parts,128<<10));require(set(parts)=={'parts'}, 'parts manifest required')
        result=verify_six(bundles,args.commit,args.repo,parts['parts'])
        print(json.dumps({'classification':'DEVELOPMENT_NATIVE_INSPECTION_ONLY','source_commit':args.commit,'targets':sorted(result),'full_source_checked':True,'full_product_completion':False,'publication_authorized':False}))
    else:
        result=verify_bundle(args.zip,args.target,args.commit,args.api_sha256,args.repo)
        if args.command=='source':
            parts=json_object(read_file(args.parts,128<<10));require(set(parts)=={'parts'}, 'parts manifest required')
            verify_source_parts(parts['parts'],result['source'],args.commit,args.repo)
        print(json.dumps({'classification':result['classification'],'target':args.target,'source_commit':args.commit,'full_product_completion':False,'binary_sha256':result['files']['candidate.bin']['sha256'],'full_source_checked':args.command=='source'}))


if __name__=='__main__':
    main()
