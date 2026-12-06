# Bounded native reason-phrase integration review

The reviewed correction changes cosmetic HTTP reason handling only. No further confirmed defect was found in this two-file delta. Exact HTTP/1.1 and status101, upgrade headers, byte bounds, framing, finite outputs, observed EOF and authority/refusal checks remain mandatory. The original partial exec-shard attempt remains failed; this replay does not qualify its unrun cancellation cases.

Baseline `11bbd4be6877bdd6d072a9ea3286cc14ae332201`. Isolated selected-source copy: `/workspace/scratch/anv-backend-upgrade-reason-l_x3gv7t`. Reviewed `harness/publication_matrix.py` and `harness/test_publication_matrix.py`. No shared edits, provider resources, daemon/network/privileged actions, credentials, project inputs, commits, pushes or delegation were used. ZIPs were read as data only; no downloaded executable was run.

The original parser required the literal line `HTTP/1.1 101 Switching Protocols`. The four observed terminal responses instead contain `HTTP/1.1 101 UPGRADED`. The new full-match still requires exact HTTP version and three-digit101, and permits only an optional ASCII-space delimiter followed by zero to128 visible ASCII characters. It rejects status1010, other versions/statuses, control/non-ASCII bytes and an oversized phrase. A reason phrase supplies no upgrade/terminal authority. A complete finite101 stream plus terminal inspection remains required;101 is not a journal terminal ACK.

An AST comparison confirms the entire parser is unchanged after replacing exactly its one status-line assertion in both versions; all other logic is identical. The existing tests are also unchanged except for the added reason/status test method. No Go/runtime, request deadline, fixture budget, scope/cleanup flag, native predicate or workflow is changed by this correction.

## Actual preserved-byte replay

Read `/workspace/scratch/anv-publication-11bbd4b-downloads-20.json`. All eight publication ZIP SHA-256 digests match the index. Every replayed command has exit0 and complete stdout whose byte count/hash match its preserved command metadata. The reports preserve source fields for the original push/PR candidates. Full source-archive/build-byte lineage remains the owner's separate artifact proof.

- Four exec artifacts each contain four passing Go observations, including the directory-error terminal-ACK case. The old parser accepts their first three rows and rejects the fourth. The new parser accepts all sixteen observed rows. For each rejected row, replacing only the reason phrase with the old literal makes the baseline validator accept; no header/frame/EOF/native/journal fact needs changing.
- Four phase artifacts contain all eight cases each. All32 observations pass both old and corrected parsers, preserving the complete phase regression.
- Each exec report remains `qualification_pass=false`, with a checkpoint containing three completed rows and pending `directory-error:exec-terminal-ack`, `exact_fixture_cleanup=false` and the retained-profile diagnostic. Its four cancellation cases were never run: sixteen unrun cases across the four exec artifacts. Corrected offline interpretation of a row does not resume resources, settle a shard or retrospectively qualify the old attempt.

The complete48-row replay, eight artifact IDs/run IDs/digests/source fields, original qualification/checkpoint results, stdout hashes and observed reason lines are preserved in `anv-backend-upgrade-reason-native-replay-11bbd4b.json`; reproducible source is the matching `.py` file. Earlier failed results remain failed. No additional native cases or resources were executed in this review.

## Synthetic/static verification

`python3 -m unittest discover -s harness -p test_publication_matrix.py -v` passes all eight groups in0.868s in the isolated copy. This includes the prior canonical/native/receipt/framing/checkpoint/process controls and the new native/portable/empty-reason positives and malformed status/reason negatives.

Independent `anv-backend-upgrade-reason-boundary-controls-11bbd4b.py` passes12 positive reason cases,32 invalid version/status/reason cases and24 unchanged header/frame/EOF refusals across both fault modes. Positives include a128-byte phrase and a phrase containing cosmetic status-like text; the actual status remains101. Negatives include adjacent1010/0101/101.0, protocol variants, tab/NUL/DEL/non-ASCII/129-byte phrases, Content-Length/Transfer-Encoding/Content-Encoding, duplicate or wrong upgrade headers, missing EOF, truncated/malformed stream frames and wrong finite output. No relaxation of those checks is needed for the actual UPGRADED bytes.

Exact operative SHA-256:

- `harness/publication_matrix.py`: `19bc0ac0e5d534ae10f93a885d83b4fdbd8a2197c3307219528ce0ba45466957`
- `harness/test_publication_matrix.py`: `592d4dbe0cf9dc3caffe0bd9db49ab90b089f4e2f1c8c03f6e03db150fc2349b`

The companion `anv-backend-upgrade-reason-hashes-11bbd4b.json` records baseline/final source, index, controls and result hashes. New source-matched exec-shard reruns remain required. This narrow review makes no full-matrix, barrier, recovery, public Work or full-product completion claim.
