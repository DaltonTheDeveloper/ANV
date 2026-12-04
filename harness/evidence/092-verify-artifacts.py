"""Replay this checkpoint's downloaded artifact proof, without network access.

Usage: python3 harness/evidence/092-verify-artifacts.py ZIP_DIRECTORY
Files must be named github-actions-artifact-ID.zip; see092-verification.md.
This verifies development evidence only, never release readiness.
"""
import hashlib
import importlib.util
import json
import pathlib
import stat
import subprocess
import sys
import tempfile
import zipfile

if not __debug__:
    raise SystemExit('Optimized Python cannot verify artifact evidence')
ROOT = pathlib.Path(__file__).resolve().parents[2]
EVIDENCE = pathlib.Path(__file__).resolve().parent
PROOF = json.loads((EVIDENCE / '092-api-observation-artifacts.json').read_text())
ZIPS = pathlib.Path(sys.argv[1])
spec = importlib.util.spec_from_file_location('assemble', ROOT / 'scripts/assemble-candidate.py')
assemble = importlib.util.module_from_spec(spec)
spec.loader.exec_module(assemble)
# verify_source intentionally reads its repository's HEAD. Use a private local
# clone pinned to the historical source, so replay still works after doc commits.
# The push and recorded PR merge have the same full Git tree; only the archive's
# explicit ANV-SOURCE-COMMIT marker differs.
SOURCE_VIEW = tempfile.TemporaryDirectory(prefix='anv-git-proof-')
SOURCE_REPO = pathlib.Path(SOURCE_VIEW.name) / 'repo'
subprocess.run(['git', 'clone', '--quiet', '--shared', '--no-checkout', str(ROOT), str(SOURCE_REPO)], check=True)
subprocess.run(['git', '-C', str(SOURCE_REPO), 'update-ref', '--no-deref', 'HEAD', PROOF['source_commit']], check=True)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def archive(item):
    p = ZIPS / f"github-actions-artifact-{item['id']}.zip"
    assert 'sha256:' + sha(p.read_bytes()) == item['digest'], item['id']
    z = zipfile.ZipFile(p)
    names = z.namelist()
    assert len(names) == len(set(names))
    assert sum(e.file_size for e in z.infolist()) < 150 * 1024 * 1024
    for e in z.infolist():
        assert not stat.S_ISLNK(e.external_attr >> 16)
        assert not e.filename.startswith('/') and '\\' not in e.filename
        assert all(x not in ['', '..'] for x in pathlib.PurePosixPath(e.filename).parts)
    return z


def checksums(z, prefix=''):
    listed = set()
    for line in z.read(prefix + 'SHA256SUMS').decode().splitlines():
        digest, name = line.split(None, 1)
        # Per-target build manifests contain flat files. The combined candidate
        # also checksums its packaging/ directory; archive() validates all paths.
        if prefix:
            assert pathlib.PurePosixPath(name).name == name
        assert name not in listed
        listed.add(name)
        assert sha(z.read(prefix + name)) == digest, name
    return listed


def source(z, prefix, commit):
    with tempfile.TemporaryDirectory(prefix='anv-source-proof-') as d:
        p = pathlib.Path(d) / 'source.tar.gz'
        p.write_bytes(z.read(prefix + 'anv-source.tar.gz'))
        assemble.verify_source(p, commit, SOURCE_REPO)


assert PROOF['all_eight_death_boundaries_verified_on_all_six_native_targets'] is True
assert len(PROOF['artifacts']) == PROOF['verified_zip_count'] == 12
assert len({x['id'] for x in PROOF['artifacts']}) == 12
expected_targets = {'linux/amd64','linux/arm64','darwin/amd64','darwin/arm64','windows/amd64','windows/arm64'}
assert len(PROOF['native_reports']) == 6 and {x['target'] for x in PROOF['native_reports']} == expected_targets
assert sum(x['name'].startswith('native-core-') for x in PROOF['artifacts']) == 6
assert {x['name'].removeprefix('native-core-').replace('-','/') for x in PROOF['artifacts'] if x['name'].startswith('native-core-')} == expected_targets
assert sorted(x['name'] for x in PROOF['artifacts'] if x['name'].startswith('podman-discovery-')) == ['podman-discovery-amd64']*2 + ['podman-discovery-arm64']*2
expected_commits = {PROOF['source_commit'], PROOF['pr_merge_source_commit']}
assert len(expected_commits) == 2
backend_sources = {46853807352:PROOF['source_commit'],46853818128:PROOF['pr_merge_source_commit']}
assert all(sum(x['run_id']==rid and x['name']==name for x in PROOF['artifacts'])==1 for rid in backend_sources for name in ['podman-discovery-amd64','podman-discovery-arm64'])
assert subprocess.check_output(['git','-C',str(ROOT),'rev-parse',PROOF['source_commit']+'^{tree}'],text=True).strip() == PROOF['push_and_pr_full_git_tree']
commit_bytes = (ROOT / PROOF['pr_merge_commit_object']['path']).read_bytes()
assert sha(commit_bytes) == PROOF['pr_merge_commit_object']['sha256']
assert hashlib.sha1(b'commit '+str(len(commit_bytes)).encode()+b'\0'+commit_bytes).hexdigest() == PROOF['pr_merge_source_commit']
assert commit_bytes.split(b'\n',1)[0] == ('tree '+PROOF['push_and_pr_full_git_tree']).encode()
combined = [x for x in PROOF['artifacts'] if x['name'] == 'anv-six-native-development-candidate']
assert len(combined) == 2 and {x['source_commit'] for x in combined} == expected_commits
assert next(x['source_commit'] for x in combined if x['run_id']==46853807356) == PROOF['source_commit']
assert next(x['source_commit'] for x in combined if x['run_id']==46853818115) == PROOF['pr_merge_source_commit']
reference = {}
def validate_api(operation,token,lifecycle_volume,image):
 api = operation['api_observations']
 assert set(api) == {'unallocated_reference_container', 'derived_volume_before_allocation', 'wrong_label_derived_volume', 'created', 'volume_created', 'running', 'wrong_image', 'wrong_transaction', 'changed_binding_refusals_without_resource_request', 'paused', 'administrator_stop', 'exited', 'volume_after_stop', 'removed_between_reads', 'container_removed', 'volume_after_verified_unmount', 'volume_removed'}
 import base64
 for phase in ['created', 'running', 'paused', 'exited']:
     row = api[phase]
     assert row['presence'] == 'present' and row['state'] == phase
     raw = base64.b64decode(row['inspect_bytes'], validate=True)
     assert hashlib.sha256(raw).hexdigest() == row['inspect_sha256'] and json.loads(raw) == row['inspect']
     assert row['inspect']['Id'] == operation['container'] and row['inspect']['Name'] == 'anv-'+token
     assert row['inspect']['Image'] == image and row['inspect']['State']['Status'] == phase
 for phase in ['volume_created', 'volume_after_stop', 'volume_after_verified_unmount']:
     row = api[phase]
     assert row['presence'] == 'present' and row['inspect']['Name'] == lifecycle_volume
     raw = base64.b64decode(row['inspect_bytes'], validate=True)
     assert hashlib.sha256(raw).hexdigest() == row['inspect_sha256'] and json.loads(raw) == row['inspect']
 for phase in ['unallocated_reference_container', 'derived_volume_before_allocation', 'container_removed', 'volume_removed']:
     row = api[phase]
     assert row['presence'] == 'absent' and row['state'] == ''
     cause = 'no such container' if phase in ['unallocated_reference_container', 'container_removed'] else 'no such volume'
     assert row['absence_schema']['cause'] == cause and row['absence_schema']['response'] == 404
     assert row['absence_schema']['exact_fields'] is True and row['absence_schema']['nonblank_message'] is True
     assert 0 < row['absence_schema']['message_bytes'] <= 4096
 for phase in ['wrong_label_derived_volume', 'wrong_image', 'wrong_transaction', 'removed_between_reads']:
     row = api[phase]
     assert row['presence'] == 'unknown' and row['state'] == '' and 'inspect' not in row and 'absence_schema' not in row
 assert api['wrong_label_derived_volume']['distinct_control_transaction'] is True and api['wrong_label_derived_volume']['create_only_collision_refused'] is True and api['wrong_label_derived_volume']['administrator_exact_cleanup'] is True
 assert api['wrong_label_derived_volume']['observer_submitted_delete'] is False and api['removed_between_reads']['observer_submitted_delete'] is False
 assert api['removed_between_reads']['administrator_acknowledged_delete_between_reads'] is True
 assert [x['wire_status'] for x in api['removed_between_reads']['requests']] == [204, 404]
 assert set(api['changed_binding_refusals_without_resource_request']) == {'service', 'boot', 'root', 'graph'} and all(api['changed_binding_refusals_without_resource_request'].values())
 assert api['administrator_stop'] == {'scope': 'fixture-only', 'method': 'POST', 'resource': 'containers/'+operation['container']+'/stop?timeout=0', 'acknowledged': True, 'controller_data_handles_closed': True}
 cid_exists = 'containers/'+operation['container']+'/exists?external=false'
 cid_inspect = 'containers/'+operation['container']+'/json'
 vol_exists = 'volumes/'+lifecycle_volume+'/exists'
 vol_inspect = 'volumes/'+lifecycle_volume+'/json'
 reference_cid = hashlib.sha256(('ANV-API-UNALLOCATED-REFERENCE-1/'+token).encode()).hexdigest()
 control_tx = hashlib.sha256(('ANV-OBSERVATION-WRONG-LABEL-1/'+token).encode()).hexdigest()[:32]
 required_sequences = {phase: ([cid_exists, cid_inspect, cid_exists], [204, 200, 204]) for phase in ['created', 'running', 'paused', 'exited']}
 required_sequences.update({phase: ([vol_exists, vol_inspect, vol_exists], [204, 200, 204]) for phase in ['volume_created', 'volume_after_stop', 'volume_after_verified_unmount']})
 required_sequences.update({'unallocated_reference_container': (['containers/'+reference_cid+'/exists?external=false'], [404]), 'derived_volume_before_allocation': ([vol_exists], [404]), 'container_removed': ([cid_exists], [404]), 'volume_removed': ([vol_exists], [404]), 'removed_between_reads': ([cid_exists, cid_inspect], [204, 404]), 'wrong_label_derived_volume': (['volumes/anv-work-'+control_tx+'/exists', 'volumes/anv-work-'+control_tx+'/json'], [204, 200])})
 for phase, (resources, statuses) in required_sequences.items():
     requests = api[phase]['requests']
     assert requests is not None and [x['resource'] for x in requests] == resources
     assert [x['status'] for x in requests] == statuses and [x['wire_status'] for x in requests] == statuses
     assert [x['exchange_succeeded'] for x in requests] == ([True, False] if phase == 'removed_between_reads' else [True]*len(requests))
 for phase, row in api.items():
     if phase in ['administrator_stop', 'changed_binding_refusals_without_resource_request']:
         continue
     assert row['api_snapshot_only'] is True and row['native_custody_claim'] is False and row['cleanup_authority'] is False
     if phase in ['wrong_image', 'wrong_transaction']:
         assert row['requests'] is None  # Ordinary wrapper negatives, intentionally untraced.
     else:
         assert phase in required_sequences and row['requests']
     for request in row['requests'] or []:
         assert request['method'] == 'GET' and request['authenticated_request_dials'] == 1 and request['serialized_request_verified'] is True
         assert request['content_encoding_values'] == 0
         if request['wire_status'] in [200, 404]:
             assert request['json_content_type'] is True and request['content_type_values'] == 1

for item in combined:
    with archive(item) as z:
        assert checksums(z) == set(z.namelist()) - {'SHA256SUMS'}
        commit = z.read('SOURCE_COMMIT').decode().strip()
        assert commit == item['source_commit']
        source(z, '', commit)
        binaries = {n: z.read(n) for n in PROOF['binary_checksums']}
        for name, data in binaries.items():
            assert sha(data) == PROOF['binary_checksums'][name]
        if reference:
            assert reference == binaries
        else:
            reference = binaries

for item in PROOF['artifacts']:
    if item['name'].startswith('native-core-'):
        target = item['name'].removeprefix('native-core-')
        binary = 'anv-' + target + ('.exe' if target.startswith('windows-') else '')
        with archive(item) as z:
            report = json.loads(z.read('native-core.json'))
            expected = next(x for x in PROOF['native_reports'] if x['target'] == target.replace('-', '/'))
            assert sha(z.read('native-core.json')) == expected['log_sha256']
            assert report['source_commit'] == PROOF['source_commit']
            assert report['target'] == target.replace('-','/')
            assert report['runner_observations']['system']+'/'+report['runner_observations']['architecture'] == report['target']
            assert report['runner_observations']['execution_method'] == 'native'
            assert report['runner_observations']['translated'] is False
            tests = [x for x in report['commands'] if x['argv'] == ['go', 'test', '-count=1', '-v', './...'] and x['exit_code'] == 0]
            assert len(tests) == 1
            for name in expected['required_native_tests_pass']:
                assert '--- PASS: ' + name + ' (' in tests[0]['stdout'], name
            for stage in ['before-open','created','partial','complete-unsynced','file-synced','file-closed','directory-synced','published']:
                assert '--- PASS: TestV2NativeStartProcessDeathBoundaries/'+stage+' (' in tests[0]['stdout'], stage
            assert 'differential_created_cases=3355' in tests[0]['stdout']
            assert report['workspace_journal_native_storage_lease_and_cli_verified']
            assert report['two_clean_native_builds_identical']
            assert any(len(x['argv']) == 3 and x['argv'][1] == 'runtime-init' and x['exit_code'] == 0 for x in report['commands'])
            for prefix in ['build-a/', 'build-b/']:
                checksums(z, prefix)
                source(z, prefix, PROOF['source_commit'])
                assert z.read(prefix + binary) == reference[binary]
            assert z.read('anv' + ('.exe' if target.startswith('windows-') else '')) == reference[binary]
    elif item['name'].startswith('podman-discovery-'):
        with archive(item) as z:
            unmanaged = json.loads(z.read('backend-out/discovery.json'))
            managed = json.loads(z.read('backend-managed-out/discovery.json'))
            life = json.loads(z.read('service-lifecycle-out/lifecycle.json'))
            assert all(x['qualification_pass'] for x in [unmanaged, managed, life])
            assert managed['source_commit'] == item['source_commit']
            assert unmanaged['source_commit'] == managed['source_commit']
            assert 'source_commit' not in life  # Same checked workflow job/bundle, no self-reported source field.
            assert managed['source_commit'] == backend_sources[item['run_id']]
            assert not managed['production_backend_enabled'] and not life['production_workspace_admission']
            assert all(managed['required_capabilities'].values()) and all(life['checks'].values())
            assert managed['authenticated_service_api']['same_authenticated_request_connection']
            assert managed['authenticated_service_api']['changed_authority_refused']
            phases = managed['host_kernel_measurements']
            assert [x['phase'] for x in phases] == ['running', 'permissive', 'observer-namespace', 'frozen', 'volume-mode', 'running', 'frozen']
            positives = [x for x in phases if 'measurement' in x]
            assert [x['measurement']['frozen'] for x in positives] == [False, True, False, True]
            for x in positives:
                assert len(x['measurement']['checks']) == 8 and all(x['measurement']['checks'].values())
                assert x['measurement']['identity'] == positives[0]['measurement']['identity']
                assert x['changed_expected_identity_refused'] and x['wrong_actual_frozen_phase_refused']
            assert phases[1]['actual_host_measurement_refused']
            assert phases[2]['actual_native_fault_refused'] and phases[4]['actual_native_fault_refused']
            assert all(x['workspace_admission'] is False for x in phases)
            ops = managed['authenticated_source_free_lifecycle']
            assert ops['workspace_admission'] is False and ops['unknown_create_retained'] is False
            assert len(ops['checks']) == 18 and all(ops['checks'].values())
            measurements = ops['kernel_measurements']
            assert [x['frozen'] for x in measurements] == [False, False, True, False, True]
            assert all(x['identity'] == measurements[0]['identity'] and len(x['checks']) == 8 and all(x['checks'].values()) for x in measurements)


# Compare preserved reports to their digest-verified ZIP bytes and validate the
# finite command outcomes independently of the nine fixture check booleans.
for item in PROOF['artifacts']:
    if item['name'].startswith('native-core-'):
        target = item['name'].removeprefix('native-core-').replace('-', '/')
        saved = next(x for x in PROOF['native_reports'] if x['target'] == target)
        with archive(item) as z:
            assert (ROOT / saved['log_path']).read_bytes() == z.read('native-core.json')
            report = json.loads(z.read('native-core.json'))
            output = next(x['stdout'] for x in report['commands'] if x['argv'] == ['go','test','-count=1','-v','./...'])
            diagnostics = [line.strip() for line in output.splitlines() if 'synthetic-empty-lease' in line or 'synthetic-live-root' in line]
            assert diagnostics == saved['native_diagnostics']
            if target.startswith('windows/'):
                assert any('lock_violation=true' in line for line in diagnostics)
                assert any('unchanged_custody=true' in line and 'quiescent_rename_succeeded=true' in line for line in diagnostics)
    elif item['name'].startswith('podman-discovery-'):
        with archive(item) as z:
            managed = json.loads(z.read('backend-managed-out/discovery.json'))
            ops = managed['authenticated_source_free_lifecycle']
            assert ops['exec_unresolved'] is False
            assert ops['classification'] == 'AUTHENTICATED_SYNTHETIC_API_OBSERVATIONS_ONLY'
            assert ops['provider_order_qualified'] is False
            validate_api(ops,ops['transaction'],ops['volume'],managed['image']['Id'])
            native_metadata = ops['native_locator_metadata']
            assert set(native_metadata) == {'actual_original_live_capture','same_known_cid_parent_and_binding','exclusive_private_publication','exact_locator_reopened_after_writer_close','recovered_work_and_native_ack_refused','synthetic_model_prefix_not_provider_order'} and all(native_metadata.values())
            retirement = ops['native_retirement']
            locator = retirement['locator']
            assert locator['container_id'] == ops['container']
            assert locator['init'] == ops['kernel_measurements'][0]['identity']
            assert locator['binding']['transaction'] == ops['transaction']
            assert locator['binding']['image'] == 'sha256:'+managed['image']['Id']
            assert locator['cgroup_mount_id'] > 0
            assert retirement['running'] == {'init_retired':False,'domain':'populated','retired_snapshot':False}
            retired = retirement['after_normal_acknowledged_delete']
            assert retired['init_retired'] is True and retired['retired_snapshot'] is True
            assert retired['domain'] in ['empty','absent']
            refusals = retirement['changed_identity_refusals']
            assert set(refusals) == {'boot','service','profile','root','mount','ancestor','leaf'} and all(refusals.values())
            controls = retirement['separate_synthetic_kernel_tree_controls']
            assert set(controls) == {'separate_synthetic_tree_not_captured_container','direct_empty_but_descendant_populated_refused','whole_domain_empty_snapshot','exact_final_leaf_absence_snapshot','replaced_leaf_refused','missing_ancestor_refused','replaced_ancestor_refused','exact_synthetic_tree_cleanup'} and all(controls.values())
            assert retirement['action_barrier'] is False and retirement['cleanup_authority'] is False
            metadata = ops['v2_intent_metadata']
            assert set(metadata) == {'actual_service_and_native_epoch_binding','distinct_metadata_transaction','active_lease_refused','common_v1_reservation_refused','changed_epoch_refused','v1_authority_refused','reopened_intent_cleanup_only','no_resource_started_record_published'} and all(metadata.values())
            custody = ops['retained_custody']
            assert custody['parent_identity'] == custody['parent_identity_after_unmount']
            assert all(custody[k] is True for k in ['changed_parent_mode_refused_permanently','closed_session_refused','live_data_identity_changed_after_unmount','removed_parent_refused'])
            commands = ops['finite_exec']
            assert len(commands) == 14 and all(x['terminal_verified'] for x in commands)
            assert [x['exit_code'] for x in commands] == [0,0,0,1,124,125,126,127,0,1,0,0,0,127]
            assert [x['refused'] for x in commands] == [False,False,False,False,False,True,True,True,False,False,False,False,False,True]
            assert [x['input_bytes'] for x in commands[:3]] == [0,16,64005]
            assert all(x['wire'] == {'status':101,'content_type':'tcp','upgrade':'application/vnd.docker.multiplexed-stream','connection':'Upgrade'} for x in commands)
            saved = next(x for x in PROOF['managed_service_artifacts'] if x['artifact_id'] == item['id'])
            path = ROOT / saved['path']
            assert sha(path.read_bytes()) == saved['sha256']
            record = json.loads(path.read_bytes())
            assert record['managed'] == managed
            assert record['unmanaged'] == json.loads(z.read('backend-out/discovery.json'))
            assert record['lifecycle'] == json.loads(z.read('service-lifecycle-out/lifecycle.json'))

print('Verified12ZIP digests, two exact-Git candidate archives, six native reports/build pairs/cross-run binaries and four actual native service-bound API-observation/native-start-locator-storage/retirement/custody/exec/archive bundles. Full release remains BLOCKED.')
