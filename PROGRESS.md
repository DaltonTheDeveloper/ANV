# ANV current progress

**READY_EXPERIMENTAL: reviewed Linux/offline subset, synthetic evaluation.**
Original handoff baseline f454219 was independently reviewed by the receiving
Codex. R1 Medium CLI signal cleanup and R2 Low vault durability were fixed.
No critical/high finding was identified within the documented trust boundary.

- Final application/artifact source: 281986e7295972e5fb14badbfd5ba8766e57af3e.
- Native Mac checks/demo, hosted Linux/macOS checks/scans and real Linux isolation
  passed, including old-CLI orphan reproduction and revised signal cleanup.
- Two local four-target builds match; downloaded CI binaries match byte for byte.
- Full review: harness/evidence/013-independent-review.md; provenance/checksums: 014.
- Final report: docs/control/FINAL_REPORT.md; current overview: HANDOFF.md.

The broader unrestricted-host-agent goal is unfulfilled. macOS guard, named online
profiles, interactive editing, general patches/recovery and every native target
remain unsupported or unverified. Expiry requires a responsive host supervisor
and daemon; abnormal failure can leave a selected-secret container behind.

Existing verification branch and draft PR #2 are preserved. Nothing was merged,
released, tagged, packaged or externally announced. Publication/merge requires
owner authorization even though this bounded review gate is cleared.
