# Signed approval and trusted execution — 2026-12-01

Local Go 1.27.4: make verify passed race tests, vet and CLI build.
make verify-isolation passed with real rootless Docker 29.9.2 and builtin seccomp.
The synthetic trusted image ID in the latest run was
sha256:66324ec067bc11901bdb0840af56e7a4d6dac19713e811512774afed3cf6b9e2.

A disposable owner authority signed a canonical plan for one selected synthetic
key and an immutable labelled image. The image asserted that its selected key
was present, the unselected key absent, UID non-root, root write denied, tested
host paths absent, and TCP to the reachable positive-control server denied.
The program deliberately wrote a synthetic value to stdout and stderr; neither
reached the CLI result. Only trusted run completed was emitted. Replay failed.
The ordinary offline guard matrix and adversarial image cases also passed.

Unit tests verified signature binding for every policy field, wrong public key,
expiry, noncanonical JSON, review-digest mismatch, zero authorization capability,
selected-only value delivery and replay rejection. No real credentials used.

Important limitation: owner signing and vault access must occur outside the
guarded agent. An unrestricted same-UID host agent defeats this model. Image
manifest labels are owner-reviewed associations, not build-provenance proof.
Independent review and broader failure/recovery acceptance remain pending.
