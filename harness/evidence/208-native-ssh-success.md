# Fresh 8824 OpenSSH capability acceptance

PASS: credential-free preflight run `47354535445`, job `145116362343`, source `8824fc55dd612d6b55ababf932e404b4b3ebe737` produced the exact source-free same-connection readiness receipt and a closed owned-transport retirement receipt. Parent independently observed the job and its SSH step complete successfully.

The GitHub artifact API bound artifact `15851139100` (`openssh-owner-capability-linux-amd64`) to that source. Its downloaded ZIP was exactly 2,439 bytes with SHA256 `7eb581f04cc12b6f1834f0189e50fc66e48e7a170c228b1f738a33110f889c08`. The ZIP had only five bounded public JSON files. All five passed duplicate-key rejection, exact schemas, types, constants and cross-receipt binary/owner binding. The existing source readiness and join validators were extracted without executing their fixture entrypoints and applied to these receipts.

The ordinary client ran as UID 1001 with the fixed root worker. The readiness receipt has one credential-free refusal callback, an alive caller context and current local binding. It confirms pinned same-connection capability; no provider authentication was supplied and no public agent-work request was sent. The source-free producer exited zero, with the expected ordered stages through owned OpenSSH join. Capability-only returns through `finally`, so its stage list correctly ends there rather than the later real-workflow `complete` marker.

The retirement receipt confirms zero active workers, joined owned listener, removed fresh service account, removed sudoers entry and retired created worker configuration. It records no unknown/adopted children and no modification to global sshd/default keys. The public driver and retirement receipt bind the same binary digest.

This proves the current native SSH fixture route works through capability and owned retirement. It does not establish the cause of the earlier 70-byte warning. No UI artifact, raw/private streams, provider material or older artifact was fetched/read. The public image/profile/policy pins were checked for canonical form and matched by the pinned in-job producer; their private/source image bytes were not independently reread here. Provider use, model execution, result authority, general cleanup authority, VM/no-share qualification and full-product completion remain false.

Machine summary: `anv8824-openssh-current-acceptance.json`, SHA256 `7401d24a9aca2ba0808d8aca265c7161d6ad260357a6aaf3426994e075056a2a`. No repository file was changed for this validation.
