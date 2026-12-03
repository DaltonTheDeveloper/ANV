# Prepare a native application bundle

`app-stage` copies one explicitly selected native executable into a new
owner-private bundle. `app-check` compares that bundle with a retained review
digest. These commands prepare code for owner review. Native application
approval, execution, process containment and credential delivery are still
unsupported. They grant no agent/backend capability.

The source file and its containing directory must already be owner-private.
Keep them and the new bundle outside project/agent inputs, vaults, original
dotenv files and signing-key directories. Owner-controlled parent namespaces
and a trusted host remain prerequisites. The source is never changed or deleted.

On Linux/macOS, prepare a private copy of an already reviewed program:

```sh
anv vault-init /owner/app-inputs
cp /path/to/reviewed-program /owner/app-inputs/input
chmod 0700 /owner/app-inputs/input
anv app-stage /owner/app-inputs/input /owner/new-app-bundle
anv app-check /owner/new-app-bundle PRINTED_64_HEX_DIGEST
```

Here `vault-init` only creates the private input directory; do not import any
values there. The printed SHA256 is of the canonical bundle manifest. Retain
it through the trusted owner channel. Existing destinations are refused.
`app-check` reopens the current objects; its result is a sampled integrity check,
not a reservation or execution approval.

On Windows, use a private directory and protect the copied file's native DACL:

```powershell
anv vault-init C:\Owner\app-inputs
Copy-Item -LiteralPath C:\Build\reviewed.exe -Destination C:\Owner\app-inputs\input.exe
$sid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
& (Join-Path ([Environment]::SystemDirectory) 'icacls.exe') C:\Owner\app-inputs\input.exe '/inheritance:r' '/grant:r' "*$($sid):F" '*S-1-5-18:F' '*S-1-5-32-544:F'
if ($LASTEXITCODE -ne 0) { throw 'Private input preparation failed' }
& (Join-Path ([Environment]::SystemDirectory) 'icacls.exe') C:\Owner\app-inputs\input.exe '/setowner' "*$sid"
if ($LASTEXITCODE -ne 0) { throw 'Private input owner failed' }
anv app-stage C:\Owner\app-inputs\input.exe C:\Owner\new-app-bundle
anv app-check C:\Owner\new-app-bundle PRINTED_64_HEX_DIGEST
```

These examples copy code only; they do not execute it or read an unlock key.
The commands accept no stdin, key, runtime/profile, program-argument or saved
work-plan route. Any ordinary process on the owner's unrestricted host remains
outside ANV's guarded-agent boundary.

## Initial bundle profile and limits

The `native-binary-1` preparation profile accepts one binary up to 128 MiB,
matching the running CLI's OS/build architecture. It does not establish native
hardware execution. The two copied files are a read-only executable and a
read-only canonical manifest containing target, size and digest. Owner/admin
access remains trusted; read-only permissions do not constrain a hostile owner.

The initial image checks require:

* Linux: a self-contained 64-bit little-endian ELF executable, without interpreter
  or dynamic segments. A normal `CGO_ENABLED=0` Go build is an example.
* macOS: a thin 64-bit native Mach-O executable with only the admitted image
  commands and protected OS library/dyld paths; no rpath or loader environment.
* Windows: a native 64-bit PE executable with strictly bounded unbound imports
  from `kernel32.dll` and `ntdll.dll`; no bound/delay imports or CLR image.

Other application dependencies and scripts need a separately reviewed bundle
profile. These header checks cannot prove a program's behavior, classify an
agent as trusted code, or cover runtime plugin/code discovery. Those remain
requirements of the future separately signed application protocol.

Links, extra entries, broad mode/DACLs, privilege bits, executable/manifest
attributes and unsupported images refuse. Extended attributes, macOS quarantine
and Windows alternate streams are refused and retained on the original; the
copy command does not silently remove them or weaken OS security settings.

A partial destination may remain on failure. Inspect that exact directory;
there is no recursive deletion or permission repair. Completed preparation can
also remain if status output fails or cancellation is observed afterward.
Keep the source, retained digest and bundle for owner inspection.

## Acceptance and remaining work

Local native Linux copy/check/refusal tests and cross-built image parser fixtures
are separate from actual six-platform acceptance. The six native candidate jobs
now require CLI copy/check, exact packaged-byte equality, overwrite/wrong-digest/
tamper refusals, restored positives and original retention. Fresh acceptance is
pending; cross-built PE/Mach-O fixtures do not count as Windows/macOS execution.

The [existing native-app proposal](design/MIGRATION_NATIVE_PROPOSAL.md) also
requires generation-bound separate approval, complete reviewed code-loading
inputs, explicit host-trust/network/process policies, one-use consumption, exact
environment transport and native lifecycle enforcement. Windows creation-time
job containment must address the pre-assignment crash gap before enabling
secrets. No part of that runtime protocol is supplied by these two commands.
Full native/VM/WSL2/online/release gates remain mandatory and pending.
