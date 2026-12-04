# 135 independent eleven-artifact offline proof recheck

Tested source `94db03a98f1a2e7ad3f24ce4a39d74ef4136be2f`. The reviewed main/helper verifier bytes are unchanged from the final134 review. Read-only production repository; all output/control copies are under `/workspace/scratch/anv-security-135-eleven-cdk9s442`. No downloaded executable, daemon/provider/network/privileged operation or new agent was used.

**Independent full11 replay PASS.** The output is byte-for-byte identical to root's supplied proof, SHA256 `25de065d1461a613563ad6ac31a96f18093877eb5115f2bff3934318c3ab85c8`. It verifies the supplied index's eleven artifact digests, exact94db source archives, six native core/manual reports and build pairs, assembled candidate links,16 Linux Docker PTY cases,42 reviewed Linux cases and16 offline reviewed patch-tree replays. Both actual reviewed architectures qualify within this component scope. All original ZIP digests were checked again after the controls and remained unchanged. Digests were checked against the supplied local index; no remote GitHub metadata authentication was performed by this reviewer.

Reproduction in the retained scratch snapshot:

`python3 repo/harness/verify_workspace_candidate.py parent-index.json /workspace/scratch/anv-135-eleven-zips NEW_EXCLUSIVE_PROOF.json`

`python3 pipeline_controls.py`

The small control script invokes the whole existing verify function. It uses temporary references to original archives, replaces only its own temporary paths, repairs the modified ZIP digest and updates its temporary index. It neither adds another verifier nor extracts/runs a candidate. For efficiency the mutated role is visited first; role order has no authority in the existing verifier. All seven controls refused at their intended assertions:

- Wrong reviewed artifact run and missing reviewed ARM role fail exact role mapping/count.
- A repaired ZIP containing a known wrong report source fails source equality.
- A repaired ZIP containing a wrong reviewed binary digest fails candidate-byte equality.
- A repaired ZIP adding an empty symlink.patch fails the exact member set.
- Replacing ARM with the preserved actual134 incomplete ARM ZIP, with repaired digest, fails completeness. That historical artifact also has an older source; the control's observed first refusal is missing members, not proof that its other metadata would qualify.
- Changing one assembled Linux candidate byte and repairing both its package SHA256SUMS and outer ZIP digest fails native-report/provenance/candidate equality.

Five modified ZIP digests were repaired; the assembled-byte control also repaired its inner checksum list. Assertions and bounded messages are recorded in pipeline-controls.json/log. No new defect was found.

The two clean build outputs per native target are builds on that target's native job/host. This proof does not establish two independent hosts for every platform. Separately executed Linux PTY/reviewed jobs are byte-linked to the assembled Linux candidates; that is stronger than self-reported binary digests, but is not an all-six-platform independent-host reproducibility claim or a new execution of Windows/macOS binaries here. Native runtime facts remain the source-bound recorded runner evidence checked offline.

Overall CI is not green: root reports the ordinary backend AMD64 job failed its existing frozen-alias/native process or service identity path. This bounded artifact replay does not diagnose or override that failure. Earlier9f/8a ARM pre-tool failures remain failed with their precise causes unknown; later94db success does not retroactively explain them.

This proves only the recorded six-native core/manual and Linux Docker PTY/reviewed components. Podman full flow, remaining platform/VM/WSL2/online scope and all mandatory product gates remain separate. full_product_completion and publication_authorized are false. No merge/publication authorization or final release readiness follows.

Exact index/artifact/verifier/proof/control hashes are in `/workspace/scratch/anv-135-security-eleven-artifact-recheck.hashes.json`. The supplied index and proof, independently generated proof/log and small controls are preserved without duplicating the eleven ZIPs.
