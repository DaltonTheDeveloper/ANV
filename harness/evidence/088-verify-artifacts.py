"""Replay this checkpoint's downloaded artifact proof, without network access.

Usage: python3 harness/evidence/088-verify-artifacts.py ZIP_DIRECTORY
Files must be named github-actions-artifact-ID.zip; see088-verification.md.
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
PROOF = json.loads((EVIDENCE / '088-native-start-artifacts.json').read_text())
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
combined = [x for x in PROOF['artifacts'] if x['name'] == 'anv-six-native-development-candidate']
assert len(combined) == 2
reference = {}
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
            assert report['runner_observations']['execution_method'] == 'native'
            assert report['runner_observations']['translated'] is False
            tests = [x for x in report['commands'] if x['argv'] == ['go', 'test', '-count=1', '-v', './...'] and x['exit_code'] == 0]
            assert len(tests) == 1
            for name in expected['required_native_tests_pass']:
                assert '--- PASS: ' + name + ' (' in tests[0]['stdout'], name
            for stage in ['before-open','created','partial','complete-unsynced','file-synced','file-closed','directory-synced','published']:
                assert '--- PASS: TestV2NativeStartProcessDeathBoundaries/'+stage+' (' in tests[0]['stdout'], stage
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
            assert len(ops['checks']) == 15 and all(ops['checks'].values())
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
            assert ops['classification'] == 'AUTHENTICATED_SYNTHETIC_DURABLE_LOCATOR_STORAGE_ONLY'
            assert ops['provider_order_qualified'] is False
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

print('Verified12ZIP digests, two exact-Git candidate archives, six native reports/build pairs/cross-run binaries and four actual native service-bound native-start-locator-storage/retirement/custody/exec/archive bundles. Full release remains BLOCKED.')
