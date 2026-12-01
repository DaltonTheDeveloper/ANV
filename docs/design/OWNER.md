# Owner approval and trusted run

The agent must run only inside `anv guard`. The owner host, private vault,
signing key, Docker socket and key input stream stay outside that container.
A host agent with arbitrary owner shell access can bypass this boundary.
Host compromise, same-UID hostile processes and Docker administrators are
outside the threat model. ANV cannot make an unrestricted owner session safe.

## Commands

- `anv owner-init PRIVATE_DIRECTORY` generates owner.key and owner.pub once
  in existing owner-private storage. Never share this directory with agents.
- `anv plan IMAGE_ID MANIFEST_DIGEST KEY_CSV NEW_PLAN /program [args...]`
  creates canonical JSON, with a random nonce and fifteen-minute expiry,
  and prints its SHA256 review digest. Key names are sorted and unique.
- After reviewing the entire image, its immutable ID, the manifest and every
  plan field, the owner runs `anv approve PRIVATE_DIRECTORY PLAN REVIEW_DIGEST NEW_SIGNATURE`.
- `anv trusted-run PRIVATE_DIRECTORY PLAN SIGNATURE` verifies the pinned
  public key and signature, then reads the 32-byte vault encryption key from
  stdin. Only the signed selected names are delivered to the signed image.

The owner signing key and public-key pin are stored outside the guarded agent.
Ed25519 signatures cover canonical plan bytes with a versioned domain prefix.
Changes to image, argv, names, manifest, network, expiry or nonce invalidate
approval. Unknown fields and alternate JSON encodings are refused. Approval is
consumed once before execution; failures require a newly reviewed plan.

The image must carry label `org.anv.manifest.sha256` matching the signed snapshot
manifest digest. This is an owner-reviewed association, not automatic build
provenance proof. The entire image remains a trusted input.

## Runtime and limits

Only Linux and network policy `none` are supported. All other policies fail
closed. The trusted run uses the same guard restrictions, no source mounts and
no inherited project environment. Selected values travel to the Docker client
through stdin, not command arguments or a temporary env file. The daemon sees
container environment until removal and remains trusted. There is no agent
secret-retrieval CLI. Trusted program stdout/stderr are discarded; ANV reports
only status. No print blacklist or proxy is used.

The owner must trust reviewed code not to misuse its selected values. Output
suppression does not eliminate timing, exit-status or other side channels.
Do not use real credentials before the experimental release gate is satisfied.
Signing-key recovery/rotation and online network policies are not implemented.

The signed expiry is also a hard execution deadline: a trusted run is stopped
and cleaned up when it expires, even if it started before expiry. The ordinary
caller timeout can be shorter. A failed or expired run requires a new plan.
