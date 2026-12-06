# Public guarded-application probe

This example builds a reviewed Linux image containing a fixed PID1 bootstrap and
one synthetic probe. It contains no vault, project input, key or per-run selected
value. It is for the explicit `guarded-env-application-1` application role; agent
profiles and legacy application approval do not authorize it. Native-host
application execution is unsupported.

Build the binaries with the repository's reviewed Go toolchain and modules. On a
trusted Linux builder, choose `amd64` or `arm64` to match the worker:

```sh
export ANV_APP_ARCH=amd64
CGO_ENABLED=0 GOOS=linux GOARCH="$ANV_APP_ARCH" go build -mod=readonly -trimpath -o /absolute/private-build/bootstrap ./cmd/anv-application-bootstrap
CGO_ENABLED=0 GOOS=linux GOARCH="$ANV_APP_ARCH" go build -mod=readonly -trimpath -o /absolute/private-build/application ./examples/trusted-application/probe
sha256sum /absolute/private-build/bootstrap /absolute/private-build/application
python3 examples/trusted-application/build_context.py \
  --bootstrap /absolute/private-build/bootstrap --bootstrap-sha REVIEWED_BOOTSTRAP_SHA256 \
  --application /absolute/private-build/application --application-sha REVIEWED_APPLICATION_SHA256 \
  --architecture "$ANV_APP_ARCH" --output /absolute/fresh-public-context
docker build --network=none --tag anv-reviewed-application /absolute/fresh-public-context
docker image inspect --format '{{.Id}}' anv-reviewed-application
```

The builder copies only the two SHA-pinned static native Linux ELF files into a
fresh directory. It performs no build, download, extraction, binary execution or
container operation. The resulting context has exactly `Dockerfile`,
`bootstrap`, `application` and `application-manifest.json`. The manifest digest is
SHA-256 over its exact bytes, without a trailing LF. The image label is
`org.anv.manifest.sha256`; it associates the owner's review with the image and
does not establish automatic provenance. The image has no Entrypoint or Cmd and
only canonical PATH in Config.Env. The guard supplies the fixed bootstrap path;
do not use a direct `docker run` as application-role acceptance.

Build and pin the immutable image **before** generating the per-run challenge or
synthetic A/B values. The public probe argv is exactly:

```text
/application --case A --challenge 32_LOWERCASE_HEX_DIGITS
/application --case B --challenge 32_LOWERCASE_HEX_DIGITS
```

Either form can append `--hold-ms N`, where N is a canonical decimal integer from
0 through 60000. A hold permits the native harness to observe the actual child
and run a separately guarded untrusted-agent control on the same backend. Sleep
or an application output marker is not proof of liveness or isolation.

For case A, approve only `APP_A` and construct its UTF-8 value after the image is
built as `"ANV synthetic A\nchallenge=" + challenge +
"\r\nmultiline=α雪🙂\n"`. For case B, separately approve only `APP_B` with value
`"ANV synthetic B\r\nchallenge=" + challenge + "\nmultiline=β水🚀\r\n"`.
These are publicly derivable synthetic test values. No real credential or
cryptographic hiding property is represented by them. The application requires
exactly canonical PATH and the selected key; wrong, missing, opposite or ambient
keys fail. The challenge is public; a selected value is never an argv field.

The probe checks actual kernel null-device identities on stdin/stdout/stderr,
requires stdin EOF, and then deliberately writes its environment to both null
outputs. Nothing from those streams is a result or liveness channel. The native
harness must verify the bound status-only outcome, no selected bytes in owner or
daemon public channels, source-free Ready ordering, actual child/network/PID
namespace bindings, original retention, and exact guarded retirement. Separate
A-only and B-only positives and wrong/missing A negatives are required.

The bootstrap runs only as actual Linux PID1, UID/GID 65534, cwd `/`, non-TTY,
no capabilities and no-new-privileges. Before Ready it verifies immutable
root-owned `/application`, marks unrelated descriptors CLOEXEC and sets its own
dumpability to zero. Ordinary exec can reset the child's dumpability: this is
not a promise against the explicitly trusted host or same-UID host observers.
Agent access is governed by the independent guard and private PID namespace.

Its stdin wire uses the shared `internal/applicationapproval` types: one
uint32-big-endian length followed by closed canonical JSON. It accepts the public
`BootstrapRequest`, writes a separately framed `BootstrapReady` bound to nonce
and request digest, then accepts `SelectedValues` with exact sorted names and
base64 JSON byte values. The entire selected frame, real EOF and checked intake
close must complete before child Start. Empty values encode as `""`, never
`null`; UTF-8 including CR/LF is preserved and NUL refuses. The shared limits are
64 KiB public JSON, 2 MiB selected JSON, 64 KiB per value and 1 MiB total values.
The selected names exclude loader, PATH, HOME and other configuration controls.

Only the child receives fixed PATH plus selected entries, through its explicit
environment. It inherits no intake/control descriptor or application stdin. Its
stdout/stderr go to null. Bootstrap stdout carries only bound Ready and outcome
frames; stderr stays empty. An independent init timer enforces intake and signed
expiry (at most 15 minutes). The worker must still verify exit, all joins and
exact retirement; an outcome frame or PID1 exit alone grants no cleanup, VM,
artifact, patch, recovery or aggregate-product qualification.

Local unit tests exercise parsing, real pipe EOF, owned descriptor flags,
synthetic comparisons and public context construction. They do not execute an
application or establish native guarded acceptance. Actual Linux worker and
each native owner qualification remain separate.
