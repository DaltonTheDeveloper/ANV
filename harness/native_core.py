"""Actual native CLI/core storage smoke driver; never full-product evidence.

Invoke with EXPECTED_OS/ARCH OUTPUT_DIR. Requires Go on PATH and native hardware.
Only synthetic data is used. Does not satisfy unimplemented lifecycle/agent gates.
"""
import argparse
import ctypes
import hashlib
import json
import os
import pathlib
import platform
import subprocess
import tempfile
import shutil
import sys


def main():
    if not __debug__:
        raise RuntimeError('Optimized Python cannot verify native execution')
    parser = argparse.ArgumentParser()
    parser.add_argument('target')
    parser.add_argument('output')
    args = parser.parse_args()
    expected_os, expected_arch = args.target.split('/')
    system = {'Linux': 'linux', 'Darwin': 'darwin', 'Windows': 'windows'}[platform.system()]
    machine = platform.machine().lower()
    arch = {'aarch64': 'arm64', 'arm64': 'arm64', 'x86_64': 'amd64', 'amd64': 'amd64'}[machine]
    if system == 'windows':
        info = ctypes.create_string_buffer(64)
        ctypes.windll.kernel32.GetNativeSystemInfo(ctypes.byref(info))
        arch = {9: 'amd64', 12: 'arm64'}[ctypes.c_ushort.from_buffer(info).value]
    translated = False
    if system == 'darwin':
        p = subprocess.run(['/usr/sbin/sysctl', '-n', 'sysctl.proc_translated'], capture_output=True, text=True)
        translated = p.returncode == 0 and p.stdout.strip() == '1'
    assert not translated, 'translated execution is not native proof'
    assert system == ('linux' if expected_os == 'wsl2' else expected_os) and arch == expected_arch
    if expected_os == 'wsl2':
        assert 'wsl2' in platform.release().lower(), 'actual WSL2 kernel required'
    output = pathlib.Path(args.output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    records = []
    native_env = dict(os.environ, GOOS=system, GOARCH=expected_arch, GOFLAGS='', GOENV='off', GOWORK='off', GOTOOLCHAIN='local', CGO_ENABLED='1' if system == 'darwin' else '0')
    native_env['ANV_BUILD_PYTHON'] = sys.executable
    # System32/bash.exe is a WSL launcher, not the native Git Bash build helper.
    build_bash = r'C:\Program Files\Git\bin\bash.exe' if system == 'windows' else '/bin/bash'
    assert pathlib.Path(build_bash).is_file(), 'native build shell prerequisite missing'
    def command(argv, stdin=None, expected=0, execution_env=None):
        p = subprocess.run(list(map(str, argv)), input=stdin, capture_output=True, env=native_env if execution_env is None else execution_env)
        # Key bytes remain only on stdin and are never included in records.
        records.append({'argv': list(map(str, argv)), 'exit_code': p.returncode,
                        'expected_exit_code': expected, 'stdout': p.stdout.decode(errors='replace'),
                        'stderr': p.stderr.decode(errors='replace')})
        assert p.returncode == expected, records[-1]
        return p.stdout
    assert command(['go', 'env', 'GOHOSTOS', 'GOHOSTARCH', 'GOOS', 'GOARCH']).decode().split() == [system, expected_arch, system, expected_arch], 'Go toolchain/target is not native'
    command([sys.executable, '-m', 'unittest', 'discover', '-s', 'harness', '-p', 'test_source_archive.py'])
    command([sys.executable, '-m', 'unittest', 'discover', '-s', 'harness', '-p', 'test_native_inspection.py'])
    native_tests = command(['go', 'test', '-count=1', '-v', './...']).decode(errors='replace')
    for test in ['TestMigrationManyRetainsEveryOriginalThroughLifecycle',
                 'TestMigrationManyConflictsRefuseBeforeOutputs',
                 'TestMigrationManyAuthenticatedArchiveMutationsRefused',
                 'TestMigrationManyPublicationFailureRemainsPending',
                 'TestMigrationManyAllRawClearAndEncodedBound',
                 'TestMigrateManyOwnerCLI', 'TestMigrateManyKeySelectorAndCountRefusals']:
        assert '--- PASS: '+test+' (' in native_tests, 'multi-original control did not execute: '+test
    if system == 'linux':
        assert '--- PASS: TestMigrationManyInvalidUTF8PathRefusesBeforeOutputs (' in native_tests
    print('Native multi-original migration/lifecycle/union projection and owner CLI controls executed=true')
    for test in ['TestOwnerWorkPlanStaticSaveExactDispatch', 'TestOwnerWorkPlanClosedGrammarAndBounds',
                 'TestOwnerWorkPlanCanonicalDigestAndReadRefusals',
                 'TestOwnerWorkPlanRevalidatesCurrentChangeAuthority',
                 'TestOwnerWorkPlanNoOuterKeyOrRuntimeOverrides',
                 'TestOwnerWorkPlanCurrentInputPreflight',
                 'TestOwnerWorkPlanPreflightRefusalsAndNoAuthorityCache',
                 'TestOwnerWorkPlanPreflightClosedCommandAndOutput',
                 'TestOwnerOnlineWorkPlanStaticExactReentry',
                 'TestOwnerOnlineWorkPlanClosedGrammarAndDomains',
                 'TestOwnerOnlineWorkPlanCheckAndDispatcherRefuseWithoutResult']:
        assert '--- PASS: '+test+' (' in native_tests, 'owner work-plan control did not execute: '+test
    print('Native public owner work-plan canonical/dispatch/current-authority controls executed=true')
    terminal_tests = ['TestOnlineAgentPTYProfileDomainIsExplicitAndFiniteBytesRemainUnchanged',
                      'TestOnlineAgentPTYFinishAndFinalAuthorityWithholdPatch',
                      'TestOnlineAgentPTYRejectsFiniteProfileAndNonterminalBeforeAuth',
                      'TestOnlineAgentPTYSavedFinitePlansAndSelectorsRemainClosed',
                      'TestScreenFilterRefusesQueryClipboardAndEnvelopesAtEverySplit',
                      'TestSessionRefusalAndResetFailureStillRestoreAndClose']
    terminal_tests += {
        'linux': ['TestLinuxOwnedTerminalRoundTripResizeCancelAndRestore',
                  'TestLinuxOwnerTerminalRefusesRedirectedAndInvalidGeometry'],
        'darwin': ['TestDarwinOwnedTerminalRoundTripResizeCancelAndRestore',
                   'TestDarwinOwnerTerminalRefusesRedirectedAndInvalidGeometry'],
        'windows': ['TestOwnerTerminalWindowsOwnedConPTY',
                    'TestOwnerTerminalWindowsKeyRecordsAndViewport',
                    'TestOwnerTerminalWindowsRefusesPipeAndFileWithoutGlobalStdioSubstitution'],
    }[system]
    for test in terminal_tests:
        assert '--- PASS: '+test+' (' in native_tests, 'native owner terminal control did not execute: '+test
    print('Native owner terminal/profile/display component controls executed=true; guarded/real-agent acceptance separate')
    for test in ['TestRemoteCanonicalFramesAndCaptureBounds', 'TestRemotePinnedSSHAndOrderedFiniteResult',
                 'TestRemoteSSHRefusalsWithholdPayloadAndResult', 'TestRemoteTransportKeyDomainAndSourceFreeCheck',
                 'TestRemoteOwnerClosedGrammarAndSavedPlan', 'TestRemoteOwnerKeygenIgnoresStdinAndRetainsOnOutputFailure',
                 'TestRemoteFinalBindingBeforePatchPublication',
                 'TestRemoteProfileExplicitPrivatePublicationAndRetention',
                 'TestRemoteProfileRejectsUnapprovedDescriptionAndGrammarBeforePublication',
                 'TestRemoteProfileRefusesOtherKeyDomainsAndAliases',
                 'TestRemoteSetupProfileClosedGrammarAndOutputFailureRetention']:
        assert '--- PASS: '+test+' (' in native_tests, 'remote transport component control did not execute: '+test
    for test in ['TestPodmanCapabilityFixedPublicInputsAndResult', 'TestPodmanCapabilityPreflightRejectsBeforeWork',
                 'TestPodmanCapabilityCommandExactDispatchAndOutcome', 'TestPodmanCapabilityClosedOwnerGrammar']:
        assert '--- PASS: '+test+' (' in native_tests, 'source-free capability control did not execute: '+test
    for test in ['TestNativeApplicationBundleCopiesActualBinaryAndRetainsOriginal',
                 'TestNativeApplicationBundleRefusesUnsafeObjects',
                 'TestNativeApplicationBundleRevalidatesOriginalObjects',
                 'TestNativeApplicationImageMachineAndFormatRefusals',
                 'TestNativeApplicationPEImportsAreClosedAndBounded',
                 'TestNativeApplicationMachOSystemCodeClosure',
                 'TestNativeApplicationStageClosedDiagnostics',
                 'TestNativeApplicationAttributeRefusalRetainsSource',
                 'TestOwnerApplicationBundleCLI', 'TestOwnerApplicationBundleClosedAuthorityAndOutput']:
        assert '--- PASS: '+test+' (' in native_tests, 'keyless application bundle control did not execute: '+test
    if system == 'windows':
        assert '--- PASS: TestWindowsNativeApplicationFilePrimitives (' in native_tests, 'actual Windows file primitive control did not execute'
        assert '--- PASS: TestWindowsNativeApplicationStreamBufferAlignment (' in native_tests, 'actual Windows aligned stream query control did not execute'
    for test in ['TestJournalPrivateCanonicalLifecycle', 'TestJournalRequiresDistinctExplicitInitialization',
                 'TestJournalRefusesCorruptOrNoncanonicalRecords', 'TestJournalNativeProcessDeathReleasesLease',
                 'TestRuntimeStateCLIInitializationAndScope']:
        assert '--- PASS: '+test+' (' in native_tests, 'native journal control did not execute: '+test
    print('Native private journal and process-death lease controls executed=true')
    for test in ['TestReviewedChangePlanAuthorityAndAliases', 'TestReviewedChangesGitRoundTripAndEmptyPresence',
                 'TestReviewedChangesManualRefusals', 'TestReviewedChangesCLIManualAndProjection']:
        assert '--- PASS: '+test+' (' in native_tests, 'reviewed manual change control did not execute: '+test
    if system != 'windows':
        assert '--- PASS: TestReviewedChangesSocketIsNotAbsence (' in native_tests, 'actual socket/candidate refusal control did not execute'
    print('Native reviewed manual plan/patch and closed CLI controls executed=true; experimental rootful Linux Docker sandbox changes require separate actual acceptance')
    for test in ['TestReviewedChangePathsAreCopiedAndBound', 'TestReviewedWorkspaceDockerMetadata',
                 'TestReviewedWorkspaceListenerAndMounts', 'TestReviewedWorkspaceCandidateEnvelope',
                 'TestReviewedWorkspaceCLIFlowAndRevalidation', 'TestReviewedWorkspaceCLIRejectsUnlockInput']:
        assert '--- PASS: '+test+' (' in native_tests, 'new reviewed-workspace core control did not execute: '+test
    if system == 'linux':
        for test in ['TestPIDFDPollInterruptedMeasurementBounds', 'TestPIDFDLiveAndTerminatedOwnedProcess', 'TestPodmanCapabilityCaptureBounds']:
            assert '--- PASS: '+test+' (' in native_tests, 'owned pidfd poll control did not execute: '+test
        for test in ['TestReviewedWorkspaceNativeCandidateRead', 'TestReviewedWorkspaceNativeNoInheritance',
                     'TestReviewedWorkspaceNativePIDAndClose', 'TestReviewedWorkspaceClosedStandardInput']:
            assert '--- PASS: '+test+' (' in native_tests, 'native capability/handle control did not execute: '+test
    print('Reviewed workspace CLI/metadata/capability controls executed=true; root Docker workflow is qualified separately')
    for child in ['symlink', 'hardlink', 'parent-link']:
        assert '--- PASS: TestReviewedChangesManualRefusals/'+child+' (' in native_tests, 'native link refusal was skipped/unrun: '+child
    if system != 'windows':
        for child in ['hello.txt', 'added.txt']:
            assert '--- PASS: TestReviewedChangesSocketIsNotAbsence/'+child+' (' in native_tests, 'actual candidate socket refusal was skipped/unrun: '+child
    for test in ['TestPodmanOperationRoutesAndWire', 'TestPodmanOperationBoundsStatusesAndIdentity',
                 'TestPodmanDelayedCreateRemainsUnresolved', 'TestPodmanImageAndWorkspaceProfileVariants']:
        assert '--- PASS: '+test+' (' in native_tests, 'native operation protocol control did not execute: '+test
    print('Native resource-operation protocol controls executed=true; actual privileged lifecycle is separate')
    for test in ['TestWorkFileRequiresCompletePhysicalFraming', 'TestWorkFilePOSIXMetadataAndExtensionRefusals',
                 'TestWorkFilePhysicalPAXPaddingAndRecords', 'TestPodmanExecRequiresBoundTerminalState',
                 'TestPodmanExecFrameBoundsAndClosure', 'TestPodmanExecUpgradeRetainsBufferedFirstFrame',
                 'TestPodmanExecCancellationAndInputScope', 'TestPodmanFiniteInputHalfCloseAndBlockedPumpCancellation',
                 'TestPodmanArchiveClosedPathAndBoundedResponse', 'TestFrozenFileOwnerPolicy']:
        assert '--- PASS: '+test+' (' in native_tests, 'native finite-exec/archive control did not execute: '+test
    if system == 'linux':
        assert '--- PASS: TestFrozenNativePathMetadataAndAliasRefusals (' in native_tests, 'native Linux path control did not execute'
    print('Native finite-exec/archive protocol controls executed=true; actual privileged backend acceptance is separate')
    assert '--- PASS: TestRetainedCustodyPoliciesAndClosedSession (' in native_tests, 'native retained-custody role/session control did not execute'
    if system == 'linux':
        assert '--- PASS: TestNativeParentDirectoryNoFollowAndReplacement (' in native_tests, 'native Linux parent directory control did not execute'
    print('Native retained-custody model controls executed=true; actual mount/process lifetime proof is separate')
    for test in ['TestV2JournalCanonicalStorageLifecycle', 'TestV2JournalUnknownAllocationsAndCleanupOnlyLoading',
                 'TestV2JournalPublicationFailuresPermanentlyPoison', 'TestV2JournalCanonicalAndNativeCustodyRefusals',
                 'TestV2JournalV1V2ConcurrentReservation', 'TestV2JournalNativeProcessDeathLease',
                 'TestV2JournalNativeReplacementAndTailLimits', 'TestV2JournalRecordBudgetPreservesExactCleanup',
                 'TestV2JournalSharedDirectoryCapacityRefuses', 'TestV2JournalPendingKnownCIDIsCleanupOnly']:
        assert '--- PASS: '+test+' (' in native_tests, 'native V2 metadata control did not execute: '+test
    if system == 'linux':
        assert '--- PASS: TestV2JournalNativeBootEpoch (' in native_tests, 'native procfs boot epoch control did not execute'
    if system == 'windows':
        assert '--- PASS: TestV2JournalNativeLockedLeaseMetadata (' in native_tests, 'native Windows locked-lease metadata control did not execute'
    print('Native V2 private metadata controls executed=true; actual provider journaling/recovery is separate')
    for test in ['TestRetirementCanonicalLocatorAndBounds', 'TestRetirementProcessBirthAndRecursiveEvents', 'TestRetirementProcVisibilityMapping']:
        assert '--- PASS: '+test+' (' in native_tests, 'native retirement parser control did not execute: '+test
    if system == 'linux':
        assert '--- PASS: TestRetirementNativeKnownChildAndNoFollow (' in native_tests, 'native Linux known-child/no-follow control did not execute'
    print('Native retirement parser controls executed=true; actual cgroup snapshots and action barriers are separate')
    for test in ['TestV2NativeStartGoldenLegacyBytes', 'TestV2NativeStartStorageCopiesAndLegacyExclusion',
                 'TestV2NativeStartCanonicalTransitionRefusals', 'TestV2NativeStartPublicationFailures',
                 'TestV2NativeStartBoundsAndReservedCleanup', 'TestV2NativeStartProcessDeathBoundaries',
                 'TestV2NativeStartFailedReturnAndRecordIdentity']:
        assert '--- PASS: '+test+' (' in native_tests, 'native locator metadata control did not execute: '+test
    print('Native locator metadata controls executed=true; captured provenance/provider order/barriers are separate')
    for test in ['TestPodmanObservationClosedWireAndErrorSchema', 'TestPodmanObservationSequencesAndSnapshotLimits',
                 'TestPodmanObservationStateAndStaticPolicyRefusals', 'TestPodmanObservationCreatedGateDifferential',
                 'TestPodmanObservationRequestIdentityAndCancellation',
                 'TestV2ProviderProtocolMetadataAndLegacyExclusion',
                 'TestV2ProviderProtocolClosedTransitions',
                 'TestV2ProviderProtocolCanonicalReceiptsAndBudget',
                 'TestV2ProviderProtocolPublicationFailureAndNoCleanup',
                 'TestJournaledPodmanImmutableModeAndNoLegacyCleanup',
                 'TestJournaledPodmanClosedFailedAndCancellationRefusals',
                 'TestJournaledPodmanStrictPreallocationEnvelope',
                 'TestJournaledPodmanTracePrefixAndForwarding',
                 'TestPodmanLivePublicationOriginalAssociation',
                 'TestPodmanLivePublicationOriginalHandleClosure',
                 'TestServiceToolStreamingDigestParity',
                 'TestServiceToolStreamingDigestBoundsAndFaults',
                 'TestServiceToolStreamingFreshSameHandle',
                 'TestPublicationMatrixClosedPlan',
                 'TestPublicationMatrixReceiptAndPartialWrite',
                 'TestPublicationMatrixTerminalReceiptEOFAndBounds',
                 'TestWorkPTYRequiresOwnerTerminal',
                 'TestPTYCLISelectionAndProjection',
                 'TestPodmanLivePublicationClosedKindsAndFreshBinding',
                 'TestPodmanLivePublicationFullBoundaryPreservation']:
        assert '--- PASS: '+test+' (' in native_tests, 'API observation control did not execute: '+test
    assert 'differential_created_cases=3355' in native_tests, 'pinned old/new create acceptance corpus did not execute'
    if system == 'linux':
        assert '--- PASS: TestWorkPTYNativeTerminalCustody (' in native_tests, 'actual native PTY custody controls did not execute'
    print('Native API observation models executed=true; actual native response schemas/admission remain separate')
    command(['go', 'vet', './...'])
    with tempfile.TemporaryDirectory(prefix='anv-native-clean-builds-') as build_temp:
        for index in ['a', 'b']:
            # Separate empty build caches, not a second copy of a cached binary.
            native_env['GOCACHE'] = str(pathlib.Path(build_temp) / ('cache-' + index))
            command([build_bash, 'scripts/build-release.sh', (output / ('build-' + index)).as_posix()])
        del native_env['GOCACHE']
    for first in (output / 'build-a').iterdir():
        assert first.read_bytes() == (output / 'build-b' / first.name).read_bytes(), 'native builds differ: '+first.name
    suffix = '.exe' if system == 'windows' else ''
    binary = output / ('anv' + suffix)
    shutil.copyfile(output / 'build-a' / f'anv-{system}-{expected_arch}{suffix}', binary)
    binary.chmod(0o755)
    machine_bytes = binary.read_bytes()
    if system == 'windows':
        pe = int.from_bytes(machine_bytes[0x3c:0x40], 'little')
        assert machine_bytes[pe:pe+4] == b'PE\0\0'
        machine_id = int.from_bytes(machine_bytes[pe+4:pe+6], 'little')
        assert machine_id == {'amd64': 0x8664, 'arm64': 0xaa64}[expected_arch]
    elif system == 'linux':
        assert machine_bytes[:4] == b'\x7fELF'
        assert int.from_bytes(machine_bytes[18:20], 'little') == {'amd64': 62, 'arm64': 183}[expected_arch]
    else:
        assert machine_bytes[:4] == b'\xcf\xfa\xed\xfe'
        assert int.from_bytes(machine_bytes[4:8], 'little') == {'amd64': 0x01000007, 'arm64': 0x0100000c}[expected_arch]
    with tempfile.TemporaryDirectory(prefix='anv-native-synthetic-') as temporary:
        root = pathlib.Path(temporary)
        command([binary, 'version'])
        # Keyless preparation precedes any project vault/key/authority setup.
        app_inputs = root / 'app-inputs'
        command([binary, 'vault-init', app_inputs])
        app_source = app_inputs / ('input' + suffix)
        app_source.write_bytes(machine_bytes)
        app_source.chmod(0o700)
        if system == 'windows':
            protect = root / 'protect-app-fixture.ps1'
            protect.write_text('''param([Parameter(Mandatory=$true)][string]$Target)
$ErrorActionPreference = 'Stop'
$sid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
& (Join-Path ([Environment]::SystemDirectory) 'icacls.exe') $Target '/inheritance:r' '/grant:r' "*$($sid):F" '*S-1-5-18:F' '*S-1-5-32-544:F' | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'Private synthetic application input failed' }
& (Join-Path ([Environment]::SystemDirectory) 'icacls.exe') $Target '/setowner' "*$sid" | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'Private synthetic application owner failed' }
''', encoding='utf-8')
            command(['powershell.exe', '-NoProfile', '-NonInteractive', '-File', protect, '-Target', app_source])
        remote_key = app_inputs / 'remote-transport.key'
        public_transport = command([binary, 'remote-keygen', remote_key])
        assert public_transport.startswith(b'ssh-ed25519 ') and public_transport.endswith(b'\n')
        saved_transport = remote_key.read_bytes()
        assert json.loads(saved_transport)['kind'] == 'anv-remote-worker-transport-key-1'
        command([binary, 'remote-keygen', remote_key], expected=1)
        assert remote_key.read_bytes() == saved_transport
        command([binary, 'remote-check', app_inputs / 'missing-profile.json', '0'*64, 'sha256:'+'0'*64], expected=1)
        assert remote_key.read_bytes() == saved_transport
        description = {'kind':'anv-public-worker-description-1','machine':'a'*32,
                       'boot':'11111111-2222-3333-4444-555555555555','architecture':'amd64',
                       'worker_sha256':'b'*64,'config_sha256':'c'*64,'backend':'docker','image':'sha256:'+'d'*64}
        descriptor_bytes = json.dumps(description,separators=(',',':')).encode()
        description_path = app_inputs/'remote-description.json'
        description_path.write_bytes(descriptor_bytes)
        if system == 'windows':
            command(['powershell.exe','-NoProfile','-NonInteractive','-File',protect,'-Target',description_path])
        else:
            description_path.chmod(0o600)
        descriptor_digest = hashlib.sha256(descriptor_bytes).hexdigest()
        profile_path = app_inputs/'remote-profile.json'
        setup_args = [binary,'remote-profile',profile_path,remote_key,'127.0.0.1:2222','root',
                      public_transport.split()[1].decode(),description_path,descriptor_digest]
        command([*setup_args[:-1],'0'*64],expected=1)
        assert not profile_path.exists()
        profile_stdout = command(setup_args)
        profile_bytes = profile_path.read_bytes()
        profile_digest = hashlib.sha256(profile_bytes).hexdigest()
        assert profile_stdout == ('remote profile digest: '+profile_digest+'\n').encode()
        profile = json.loads(profile_bytes)
        assert profile['kind'] == 'anv-remote-worker-profile-1' and profile['key_path'] == str(remote_key)
        assert profile['key_sha256'] == hashlib.sha256(saved_transport).hexdigest()
        assert profile['machine'] == description['machine'] and profile['worker_sha256'] == description['worker_sha256']
        assert profile['config_sha256'] == description['config_sha256'] and 'seed' not in profile
        command(setup_args,expected=1)
        assert profile_path.read_bytes() == profile_bytes and remote_key.read_bytes() == saved_transport
        app_bundle = root / 'app-bundle'
        staged = command([binary, 'app-stage', app_source, app_bundle])
        manifest_bytes = (app_bundle / 'manifest.json').read_bytes()
        app_digest = hashlib.sha256(manifest_bytes).hexdigest()
        assert staged == ('owner-private application bundle staged: sha256='+app_digest+'; execution and credential delivery unsupported\n').encode()
        manifest = json.loads(manifest_bytes)
        assert set(manifest) == {'domain','version','os','architecture','profile','entry','size','sha256'}
        assert manifest == {'domain':'ANV-NATIVE-APPLICATION-BUNDLE-1','version':1,'os':system,
                            'architecture':expected_arch,'profile':'native-binary-1',
                            'entry':'application'+suffix,'size':len(machine_bytes),
                            'sha256':hashlib.sha256(machine_bytes).hexdigest()}
        app_entry = app_bundle / manifest['entry']
        assert {p.name for p in app_bundle.iterdir()} == {'manifest.json',manifest['entry']}
        assert app_entry.read_bytes() == app_source.read_bytes() == machine_bytes
        check_message = b'owner-private application bundle matches reviewed digest; execution and credential delivery unsupported\n'
        assert command([binary, 'app-check', app_bundle, app_digest]) == check_message
        command([binary, 'app-stage', app_source, app_bundle], expected=1)
        command([binary, 'app-check', app_bundle, '0'*64], expected=1)
        app_entry.chmod(0o700)
        changed_image = bytearray(machine_bytes)
        changed_image[128] ^= 1
        app_entry.write_bytes(changed_image)
        app_entry.chmod(0o500)
        command([binary, 'app-check', app_bundle, app_digest], expected=1)
        app_entry.chmod(0o700)
        app_entry.write_bytes(machine_bytes)
        app_entry.chmod(0o500)
        assert command([binary, 'app-check', app_bundle, app_digest]) == check_message
        assert app_source.read_bytes() == machine_bytes
        print('Native keyless application bundle copy/check/retention/tamper controls executed=true; no execution or credentials')
        owner = root / 'owner'
        source = root / 'input.env'
        original = b'API_KEY=synthetic-native-only\nOTHER=synthetic-other\n'
        source.write_bytes(original)
        key = os.urandom(32)
        runtime_state = root / 'runtime-state'
        command([binary, 'runtime-init', runtime_state])
        assert (runtime_state / '.anv-runtime-state').read_bytes() == b'ANV-RUNTIME-STATE-1'
        command([binary, 'runtime-init', runtime_state], expected=1)
        command([binary, '--runtime-state', '', 'work'], expected=1)
        command([binary, 'vault-init', owner])
        command([binary, 'import', source, owner, root / 'public.anv'], key)
        assert source.read_bytes() == original
        key_dir, file_owner = root / 'key-files', root / 'file-key-owner'
        command([binary, 'vault-init', key_dir])
        file_key, next_file_key = key_dir / 'vault.key', key_dir / 'next.key'
        command([binary, 'keygen', file_key])
        command([binary, 'keygen', next_file_key])
        assert len(file_key.read_bytes()) == len(next_file_key.read_bytes()) == 32
        command([binary, 'keygen', file_key], expected=1)
        command([binary, 'vault-init', file_owner])
        command([binary, '--key-file', file_key, 'import', source, file_owner, root / 'file-key.anv'])
        assert command([binary, '--key-file', file_key, 'list', file_owner]) == b'API_KEY\nOTHER\n'
        command([binary, '--key-file', file_key, '--new-key-file', next_file_key, 'rotate', file_owner, root / 'file-rotated', root / 'file-rotated.anv'])
        command([binary, '--key-file', next_file_key, 'doctor', root / 'file-rotated'])
        assert (root / 'public.anv').read_bytes() == b'API_KEY=anv://API_KEY\nOTHER=anv://OTHER\n'
        assert b'synthetic-native-only' not in (owner / 'vault.bin').read_bytes()
        assert command([binary, 'list', owner], key) == b'API_KEY\nOTHER\n'
        command([binary, 'doctor', owner], key)
        command([binary, 'list', owner], os.urandom(32), expected=1)
        command([binary, 'import', source, owner, root / 'overwrite.anv'], key, expected=1)
        command([binary, 'owner-init', owner])
        original_vault = (owner / 'vault.bin').read_bytes()
        original_authority = (owner / 'owner.pub').read_bytes()
        backup, rotated, restored = root / 'backup', root / 'rotated', root / 'restored'
        rotated_key, restored_key = os.urandom(32), os.urandom(32)
        command([binary, 'backup', owner, backup], key)
        assert (backup / 'backup.bin').read_bytes() == original_vault
        command([binary, 'rotate', owner, rotated, root / 'rotated.anv'], key + rotated_key)
        command([binary, 'recover', backup, restored, root / 'restored.anv'], key + restored_key)
        assert (owner / 'vault.bin').read_bytes() == original_vault
        for directory, unlock in [(rotated, rotated_key), (restored, restored_key)]:
            assert command([binary, 'list', directory], unlock) == b'API_KEY\nOTHER\n'
            command([binary, 'list', directory], key, expected=1)
            assert (directory / 'owner.pub').read_bytes() != original_authority
        command([binary, 'refs', restored, root / 'repaired.anv'], restored_key)
        assert (root / 'repaired.anv').read_bytes() == (root / 'public.anv').read_bytes()
        assert source.read_bytes() == original
        project, migrated = root / 'migration-project', root / 'migration-owner'
        project.mkdir()
        migration_raw = b'\xef\xbb\xbf# exact original\r\nexport API_KEY="synthetic\\nmultiline"\r\n'
        migration_input = project / 'config.env'
        migration_input.write_bytes(migration_raw)
        before = migration_input.stat()
        command([binary, '--key-file', file_key, 'migrate', project, 'config.env', migrated, project / '.anv'])
        assert migration_input.read_bytes() == migration_raw
        assert migration_input.stat().st_ino == before.st_ino and migration_input.stat().st_mtime_ns == before.st_mtime_ns
        command([binary, '--key-file', file_key, 'doctor', migrated])
        assert (migrated / 'vault.bin').read_bytes().startswith(b'ANV-VAULT-3\n')
        for name in ['vault.bin', 'original.bin', 'migration.complete']:
            assert b'synthetic' not in (migrated / name).read_bytes()
        command([binary, '--key-file', file_key, 'project-stage', migrated, project, root / 'rejected-original', 'config.env'], expected=1)
        (project / 'copy.env').write_bytes(migration_raw)
        command([binary, '--key-file', file_key, 'project-stage', migrated, project, root / 'rejected-copy', 'copy.env'], expected=1)
        (project / 'main.txt').write_bytes(b'reviewed source\n')
        snapshot = root / 'projected-snapshot'
        projected_digest = command([binary, '--key-file', file_key, 'project-stage', migrated, project, snapshot, 'main.txt', '.anv']).decode().strip()
        assert len(projected_digest) == 64 and (snapshot / 'ANV-PROJECTION.sig').stat().st_size == 64
        # Run the public manual-change flow through the actual native candidate,
        # using the real migrated owner projection, never an agent or host bind.
        change_plan, review_patch = root / 'changes.json', root / 'review.patch'
        plan_digest = command([binary, 'project-change-plan', migrated / 'owner.pub', snapshot, projected_digest,
                               change_plan, 'new.txt,empty.txt', 'main.txt']).decode().strip()
        plan_raw = change_plan.read_bytes();plan = json.loads(plan_raw)
        assert hashlib.sha256(plan_raw).hexdigest() == plan_digest
        # Reusable public work intent is syntax/integrity only. It cannot cache
        # platform/source/signer authority or turn these non-root/native jobs
        # into a backend admission test. Actual root-run execution is separate.
        legacy_work_snapshot = root / 'legacy-work-snapshot'
        legacy_work_digest = command([binary, 'stage', project, legacy_work_snapshot, 'main.txt', '.anv']).decode().strip()
        legacy_work_changes = root / 'legacy-work-changes.json'
        legacy_work_change_digest = command([binary, 'change-plan', legacy_work_snapshot, legacy_work_digest,
                                             legacy_work_changes, 'new.txt,empty.txt', 'main.txt']).decode().strip()
        for work_command in ['work-changes', 'work-changes-pty', 'project-work-changes', 'project-work-changes-pty']:
            saved_work = root / (work_command+'-work.json')
            saved_patch = root / (work_command+'-refused.patch')
            saved_args = [work_command]
            if work_command.startswith('project-'):
                saved_args += [migrated / 'owner.pub']
                work_snapshot, work_snapshot_digest = snapshot, projected_digest
                work_changes, work_change_digest = change_plan, plan_digest
            else:
                work_snapshot, work_snapshot_digest = legacy_work_snapshot, legacy_work_digest
                work_changes, work_change_digest = legacy_work_changes, legacy_work_change_digest
            saved_args += [work_snapshot, work_snapshot_digest, 'sha256:'+'f'*64,
                           work_changes, work_change_digest, saved_patch, '/probe', 'public task\nUnicode: λ']
            work_digest = command([binary, 'work-plan', saved_work, *saved_args]).decode().strip()
            saved_raw = saved_work.read_bytes()
            assert work_digest == hashlib.sha256(saved_raw).hexdigest()
            saved_object = json.loads(saved_raw)
            assert saved_object == {'version':1,'kind':'anv-offline-reviewed-work-1',
                                    'args':list(map(str,saved_args))}
            command([binary, 'work-plan', saved_work, *saved_args], expected=1)
            assert saved_work.read_bytes() == saved_raw
            checked = command([binary, 'work-plan-check', saved_work, work_digest])
            assert checked == b'initial public work inputs verified; runtime, image, platform capabilities and terminal not checked; no paths reserved; execution repeats all checks\n'
            command([binary, 'work-plan-check', saved_work, '0'*64], expected=1)
            current_changes = work_changes.read_bytes()
            try:
                work_changes.write_bytes(current_changes+b'\n')
                command([binary, 'work-plan-check', saved_work, work_digest], expected=1)
            finally:
                work_changes.write_bytes(current_changes)
            assert command([binary, 'work-plan-check', saved_work, work_digest]) == checked
            assert saved_work.read_bytes() == saved_raw and not saved_patch.exists()
            command([binary, 'work-run', saved_work, '0'*64], expected=1)
            command([binary, 'work-run', saved_work, work_digest, '--runtime-state', root/'override'], expected=1)
            assert not saved_patch.exists()
            if system != 'linux' or os.geteuid() != 0:
                command([binary, 'work-run', saved_work, work_digest], expected=1)
                assert 'reviewed changes require native rootful Linux operator' in records[-1]['stderr']
                assert not saved_patch.exists()
        assert plan['snapshot'] == projected_digest and plan['mode_convention'] == 'text-100644'
        edited = root / 'manual-edited';edited.mkdir()
        references = (snapshot / '.anv').read_bytes()
        (edited / '.anv').write_bytes(references)
        (edited / 'new.txt').write_bytes(b'new reviewed source\n')
        (edited / 'empty.txt').write_bytes(b'')
        change_args = [binary, 'project-export-changes', migrated / 'owner.pub', snapshot, edited,
                       projected_digest, change_plan, plan_digest]
        command(change_args + [review_patch])
        command(change_args + [review_patch], expected=1)
        refused_patch = root / 'refused-change.patch'
        command(change_args[:-1] + ['0'*64, refused_patch], expected=1)
        command([binary, '--key-file', file_key] + change_args[1:] + [refused_patch], expected=1)
        assert not refused_patch.exists()
        # Hosted native-core jobs use their ordinary account. New native-root
        # sandbox admission is a separate real root-run workflow, never inferred
        # from these portable owner CLI/metadata/refusal controls.
        if system != 'linux' or os.geteuid() != 0:
            for command_name in ['project-work-changes', 'project-work-changes-pty']:
                command([binary, command_name, migrated / 'owner.pub', snapshot, projected_digest,
                         'sha256:'+'f'*64, change_plan, plan_digest, refused_patch, '/probe', 'reviewed-change', 'full'], expected=1)
                assert 'reviewed changes require native rootful Linux operator' in records[-1]['stderr']
                assert not refused_patch.exists()
        # Applying is confined to a separate synthetic copy. Scrub Git ambient
        # authority so even the test cannot redirect into an inherited Git dir.
        applied, hooks = root / 'manual-apply', root / 'empty-hooks'
        applied.mkdir();hooks.mkdir()
        (applied / '.anv').write_bytes(references)
        (applied / 'main.txt').write_bytes(b'reviewed source\n')
        git_env = {k:v for k,v in native_env.items() if not k.upper().startswith('GIT_')}
        git_env.update(GIT_CONFIG_NOSYSTEM='1', GIT_CONFIG_GLOBAL=os.devnull)
        git_args = ['git', '-c', 'core.hooksPath='+str(hooks), '-C', applied]
        command(git_args + ['init', '--template=', '-q'], execution_env=git_env)
        command(git_args + ['apply', '--check', review_patch], execution_env=git_env)
        command(git_args + ['apply', review_patch], execution_env=git_env)
        assert set(p.name for p in applied.iterdir()) == {'.git', '.anv', 'new.txt', 'empty.txt'}
        assert (applied / '.anv').read_bytes() == references and (applied / 'empty.txt').read_bytes() == b''
        assert (applied / 'new.txt').read_bytes() == b'new reviewed source\n'
        assert (project / 'main.txt').read_bytes() == b'reviewed source\n' and migration_input.read_bytes() == migration_raw
        assert not (project / 'new.txt').exists() and not (project / 'empty.txt').exists()
        migrated_backup = root / 'migration-backup'
        command([binary, '--key-file', file_key, 'backup', migrated, migrated_backup])
        assert set(p.name for p in migrated_backup.iterdir()) == {'backup.bin', 'original.bin', 'backup.complete'}
        assert (migrated_backup / 'original.bin').read_bytes() == (migrated / 'original.bin').read_bytes()
        for mode, origin in [('rotate', migrated), ('recover', migrated_backup)]:
            target = root / ('migration-' + mode)
            command([binary, '--key-file', file_key, '--new-key-file', next_file_key, mode, origin, target, project / (mode + '.anv')])
            command([binary, '--key-file', next_file_key, 'doctor', target])
            assert (target / 'original.bin').exists() and (target / 'migration.complete').exists()
        assert migration_input.read_bytes() == migration_raw
        snapshot.chmod(0o700)  # owner cleanup of synthetic read-only test snapshot
        # Explicit multi-original generation: every original/copy stays excluded
        # through rotation and backup recovery. No agent/backend is launched.
        many_project, many_owner = root / 'many-project', root / 'many-owner'
        many_project.mkdir()
        many_raw = {'config.env': b'# first exact original\r\nFIRST=synthetic-first\r\n',
                    '.env.local': b'\xef\xbb\xbf# second exact original\nSECOND="synthetic\\nsecond"\n'}
        many_stats = {}
        for name, raw in many_raw.items():
            p = many_project / name
            p.write_bytes(raw)
            many_stats[name] = p.stat()
        many_public = many_project / '.anv'
        many_args = [binary, '--key-file', file_key, 'migrate-many', many_project, many_owner,
                     many_public, 'config.env', '.env.local']
        command(many_args)
        assert many_public.read_bytes() == b'FIRST=anv://FIRST\nSECOND=anv://SECOND\n'
        command([binary, '--key-file', file_key, 'doctor', many_owner])
        assert command([binary, '--key-file', file_key, 'list', many_owner]) == b'FIRST\nSECOND\n'
        for name, raw in many_raw.items():
            assert (many_project / name).read_bytes() == raw
            (many_project / ('copy-' + name)).write_bytes(raw)
        (many_project / 'safe.txt').write_bytes(b'reviewed source\n')
        # Duplicate names, including equal values, are refused before outputs.
        (many_project / 'conflict.env').write_bytes(b'FIRST=synthetic-first\n')
        conflict_owner = root / 'many-conflict'
        conflict_public = many_project / 'conflict.anv'
        command([binary, '--key-file', file_key, 'migrate-many', many_project, conflict_owner,
                 conflict_public, 'config.env', 'conflict.env'], expected=1)
        assert not conflict_owner.exists() and not conflict_public.exists()
        many_backup = root / 'many-backup'
        command([binary, '--key-file', file_key, 'backup', many_owner, many_backup])
        assert {p.name for p in many_backup.iterdir()} == {'backup.bin', 'original.bin', 'backup.complete'}
        many_generations = [(many_owner, file_key)]
        for mode, origin in [('rotate', many_owner), ('recover', many_backup)]:
            target = root / ('many-' + mode)
            command([binary, '--key-file', file_key, '--new-key-file', next_file_key, mode, origin,
                     target, many_project / (mode + '.anv')])
            command([binary, '--key-file', next_file_key, 'doctor', target])
            command([binary, '--key-file', file_key, 'doctor', target], expected=1)
            many_generations.append((target, next_file_key))
        for i, (generation, generation_key) in enumerate(many_generations):
            for name in many_raw:
                for selected in [name, 'copy-' + name]:
                    command([binary, '--key-file', generation_key, 'project-stage', generation, many_project,
                             root / ('many-refused-' + str(i) + '-' + selected), selected], expected=1)
            selected_snapshot = root / ('many-safe-' + str(i))
            digest = command([binary, '--key-file', generation_key, 'project-stage', generation, many_project,
                              selected_snapshot, 'safe.txt', '.anv']).decode().strip()
            assert len(digest) == 64 and (selected_snapshot / 'ANV-PROJECTION.sig').stat().st_size == 64
            selected_snapshot.chmod(0o700)  # owner cleanup of synthetic snapshot
            for name in ['vault.bin', 'original.bin', 'migration.complete']:
                assert b'synthetic' not in (generation / name).read_bytes()
        for name, raw in many_raw.items():
            p = many_project / name
            assert p.read_bytes() == raw and p.stat().st_ino == many_stats[name].st_ino
            assert p.stat().st_mtime_ns == many_stats[name].st_mtime_ns
        prefix = root / 'installation with spaces'
        digest = hashlib.sha256(binary.read_bytes()).hexdigest()
        if system == 'windows':
            installer = ['pwsh', '-NoProfile', '-File', 'packaging/Install-Anv.ps1', '-BinaryPath', binary, '-Sha256', digest, '-Prefix', prefix]
            uninstaller = ['pwsh', '-NoProfile', '-File', 'packaging/Uninstall-Anv.ps1', '-Prefix', prefix]
            installed = prefix / 'bin/anv.exe'
        else:
            installer = ['/bin/bash', 'packaging/install.sh', binary, digest, prefix]
            uninstaller = ['/bin/bash', 'packaging/uninstall.sh', prefix]
            installed = prefix / 'bin/anv'
        command(installer)
        command(installer, expected=1)  # no silent replacement of an existing file
        command([installed, 'version'])
        user_data = prefix / 'share/anv/retained-owner-data'
        user_data.write_bytes(b'synthetic retained data\n')
        # An executable may briefly retain an image mapping after wait(). Use
        # atomic file replacement for this tamper control, not an in-place write
        # that can hit Linux ETXTBSY. No running process or check is bypassed.
        tampered = root / ('tampered-anv' + suffix)
        tampered.write_bytes(installed.read_bytes()+b'synthetic-tamper')
        tampered.chmod(0o755)
        tampered.replace(installed)
        command(uninstaller, expected=1)
        assert installed.exists() and user_data.exists()
        replacement = root / ('restored-anv' + suffix)
        replacement.write_bytes(binary.read_bytes())
        replacement.chmod(0o755)
        replacement.replace(installed)
        command(uninstaller)
        assert not installed.exists() and user_data.read_bytes() == b'synthetic retained data\n'
        assert source.read_bytes() == original and (owner / 'vault.bin').read_bytes() == original_vault
    result = {'coverage': 'native-core-only; full product contract still pending',
              'target': args.target, 'runner_identity': os.environ.get('RUNNER_NAME', platform.node()),
              'runner_observations': {'system': system, 'architecture': arch, 'kernel': platform.release(), 'execution_method': 'native', 'translated': translated},
              'source_commit': command(['git', 'rev-parse', 'HEAD']).decode().strip(),
              'candidate_sha256': hashlib.sha256(binary.read_bytes()).hexdigest(),
              'two_clean_native_builds_identical': True,
              'install_uninstall_and_tamper_refusal_verified': True,
              'migration_archive_lifecycle_and_signed_projection_verified': True,
              'multi_original_migration_lifecycle_and_union_projection_verified': True,
              'workspace_journal_native_storage_lease_and_cli_verified': True,
              'manual_reviewed_changes_native_cli_verified': True,
              'reviewed_workspace_cli_and_metadata_controls_verified': True,
              'owner_work_plan_native_cli_verified': True,
              'owner_work_plan_preflight_native_cli_verified': True,
              'owner_native_application_bundle_cli_verified': True,
              'remote_worker_transport_and_key_cli_components_verified': True,
              'remote_worker_explicit_profile_cli_component_verified': True,
              'commands': records}
    (output / 'native-core.json').write_text(json.dumps(result, indent=2))
    print(f'Native {args.target} CLI/core smoke PASS; full completion gates remain pending')


if __name__ == '__main__':
    main()
