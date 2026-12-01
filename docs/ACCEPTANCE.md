# Acceptance matrix

Evidence lives in harness/evidence. A local PASS does not imply hosted CI or
macOS runtime verification. All fixtures are synthetic.

| Area | Positive/control | Required negative | Current evidence |
| --- | --- | --- | --- |
| dotenv | literal empty/nonempty values | duplicates, interpolation, malformed records | unit/race tests |
| vault | authenticated roundtrip and names | wrong key, ciphertext tamper, overwrite, link, public mode | unit/race tests |
| staging | actual exported patch application | traversal, links, binary, extra files, wrong digest, tampered baseline | unit/race tests and system patch |
| filesystem isolation | unguarded host marker readable | same marker absent under guard | real Linux Docker |
| environment | synthetic env visible in control | inherited project env absent under guard | real Linux Docker |
| root filesystem | control can write | guarded write denied | real Linux Docker |
| privilege | control UID zero | guarded UID non-root, CapEff zero, NNP set | real Linux Docker |
| namespaces/config | daemon inspect and real kernel namespace comparison | no host PID/UTS/IPC/network, no mounts or devices | real Linux Docker |
| network | local server reachable in control | same target unreachable under guard/trusted run | real Linux Docker |
| image policy | immutable scratch ID | mutable tag, extra env, declared volume | real Linux Docker |
| signature | valid owner-signed plan | changed policy fields, wrong signer, expiry, alternate JSON | unit/race tests |
| selected keys | approved synthetic key present | unselected key absent | real trusted container |
| output | probe writes synthetic value | CLI emits status only | real trusted container |
| expiry | real running trusted container | hard stop and removal at signed expiry; old code regression fails | real Linux Docker |
| replay | first approved run succeeds | second use fails; 16 concurrent callers permit one attempt, failure consumes approval | real trusted container plus race test |
| CLI shutdown | observe running selected-secret container | baseline SIGTERM survives expiry; revised SIGINT/SIGTERM/SIGHUP remove container | real hosted Linux before/after controls |
| workspace loop | original Go test fails; streamed edit makes it pass; patch applies | host source/.env unchanged; no host env/paths/socket/network | real hosted Linux, evidence 016 |
| workspace memory | actual tmpfs type/size plus strict volume/mount inspection | no host-path or disk-backed substitute; labelled volume cleanup | real hosted Linux, evidence 016 |
| workspace output | selected ordinary text patch | symlink/oversize refused without patch; archive attacks bounded | real hosted Linux plus unit/race tests |
| workspace shutdown | actual CLI running control | SIGTERM removes container and memory volume, saves no patch | real hosted Linux, evidence 016 |
| online profiles | none | no unsafe fallback | unverified; no claims |
| macOS guard | none | runtime refusal | macOS core CI passes; guard runtime unverified |

Independent automated implementation review is complete in evidence 013; final
baseline artifacts are in 014. New workspace acceptance/artifacts are in 016–017;
the old independent review does not cover new code. Power-loss/disconnected-daemon recovery and
macOS guard remain unverified. Expiry needs a responsive live supervisor/daemon.
No mocked test is isolation evidence.
