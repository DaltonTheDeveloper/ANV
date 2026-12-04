# Fresh F3 native sudo-list compatibility refusal

Inspected only current ARM64 job144860234434, run47279163018, head
f3b2fe2fb15a9138a1bb59447c03aa1f5475200a. Current artifact15814069306,
1858B, SHA256b8b0c9dca530ffd524ce4a5219516ba67921aadcf5e5d10c057bc3d9103e799c,
passes API bytes/digest, two bounded regular members/complete EOF. Original
selected bytes are anv190-mac-arm64-setup-{commands.jsonl,pending.json} in scratch.
Actual checkpoint source1bf4891883e96522dfb3d4cf1559886fe256cb16.

The newly explicit optional roles now qualify on this actual ARM runner. Twenty
setup commands complete; command21 is root `sudo -n -l -U NEW_USER`. It returns
exit0, empty stderr and EXACT stdout:

    User NEW_USER is not allowed to run sudo on HOST.

The fixture fails only because run expected exit1 before checking that exact
denial line. This is a successful listing operation reporting no entitlement,
not a successful privileged command. No kernel drop, Ruby, SBPL or package phase
was reached by this run; those remain pending actual acceptance.

Narrow correction: only that exact fixed root listing argv may use the new
sudo_listing_denied classifier, accepting0or1 ONLY together with the exact
C-locale one-line no-entitlement receipt, correct fresh username and empty
stderr. Other statuses, permission lists, missing/mixed/malformed/wrong-user
output still refuse. All other setup commands retain their exact expected exit
codes. The dropped user's actual outside-policy `sudo -n /usr/bin/true` MUST
still exit1. No sudoers policy or host configuration is changed.

Directory-role qualification, irreversible setgroups/GID/UID drop, exact legacy
kernel checks, Ruby checks, custody, private prefix and outer SBPL/network/IPC
tests remain unchanged. This changes a tool-result classifier, not entitlement
or sandbox policy. The existing main exact denial predicate also remains.

Fourteen local package/group tests PASS0.033s, with0/1 exact-denial positives and
status/error/allowed-command/mixed-text/wrong-user/malformed UTF8 negatives.
Compilation and scoped diff checks pass; no root, sudo or macOS execution ran
locally. AMD job was not repeatedly polled; root will supply its finished current
result if needed. No historical artifacts were replayed.

Frozen three-file hashes: anv190-mac-sudo-hashes.json. Independent bounded review complete, no concrete scoped blocker: report
anv190-mac-sudo-list-security-review.md SHA256
5fd80be6ab081b582eca2517402772fa92bcb2867bf7052a81ab7b9f726611b8;
manifest SHA256a8b2b56ee2a06ac470c16b7c7565f4ed2469fc2520d26592d7b9aa4e731f2603.
One scoped classifier test independently PASS0.001s. Native repair remains pending. No commits/pushes/workflow/status or online transport changes by this
subagent. Fresh native post-classifier and full package acceptance remain pending.


## Finished current AMD64 confirmation

Root supplied the finished AMD job144860234347. Its current artifact15815009595
was downloaded once,1822B SHA256
fcc007a717ff93887c052a9f36e7b56f372b37cfd675a665b4dba37f97d79470.
Two bounded regular members/complete EOF and21 successful command receipts verify.
Actual checkout again1bf4891883e96522dfb3d4cf1559886fe256cb16. Exact directory
roles staff/everyone/localaccounts/_lpoperator pass on AMD64. Last root listing
also returns0, empty stderr and the exact correct-user no-sudo-entitlement line.
The new frozen classifier accepts those exact current bytes. The fresh AMD log
confirms the SAME run(expected1) assertion, not another later predicate.
No additional code change is needed; no post-drop/kernel/Brew qualification is
inferred. Structured confirmation is anv190-mac-amd64-confirmation.json; extracted
current originals are anv190-mac-amd64-setup-* in scratch.
