# Independent fixed inventory semantics and driver-domain review

Verdict: no scoped blocker in the frozen product3 plus driver2 delta. Product manifest7328f7b5 and driver manifest44fe380e hashes matched before and after review. No source edits or prior failure artifact/log replay were performed.

The only status exception is inside the closed fixed unit inventory helper. For the exact /usr/bin/systemctl list-unit-files query naming only anv-worker.service, integer0 or1 is accepted only after complete bounded stdout AND stderr are both exactly empty. list-units still accepts integer0 only. Boolean/noninteger, other exit codes, output rows, whitespace/newlines, warnings and unknown query kinds refuse. The generic command helper is byte-identical and still rejects status1 and nonempty stderr. A real local systemctl --root query against an owned empty temporary root reproduced exit1 with both streams empty; the old generic rule refused it while the new fixed inventory rule accepted it. This is a read-only no-daemon control, not native installer qualification or proof of the exclusive earlier failure cause.

The preflight annotations use20 fixed categories wrapped around the same ordered platform/directory/tool/collision/inventory/binary/public-key/optional-policy/image/second-collision/listen predicates. Exceptions and keyboard interruption map only to the fixed current category and discard raw cause text. Resource acquisition and owned listener close/return remain inside their original try/except. Native input checks, collision/effective-DropInPaths guards, installed file custody, activation/lifecycle and all other product runtime function/class source bodies were compared exactly with the committed40e base and are unchanged.

The driver's only runtime-source delta is the20 literal enum entries. Every driver function/class source body is byte-identical to the reviewed40e base. AST-only comparison, without privileged product import, confirms exact31-label producer/consumer parity. Unknown/future categories still return unavailable. Full-template byte matching, integer1/empty stdout condition, fatal stderr/exit behavior, private raw captures/hashes, budgets, role changes, success predicates and all no-authority flags are unchanged.

Independent changed controls only:
- Three product controls passed0.018s: exact fixed inventory outcomes/argv with generic-command strictness, real read-only systemctl empty-root absent query and old/new contrast, and closed preflight labels/raw-cause suppression.
- One changed driver template/domain/public-refusal privacy control passed0.022s, including exact preflight-unit-files and unknown future subtype refusal.
- No old12 product or7 driver controls, forced SSH fixture review, workflow review, root administration, systemd service operations, Docker/backend/provider/model run or full qualification was repeated.

The fix removes a demonstrated source-level preflight bug and improves the next failure's category. It grants no installation, cleanup, capability, recovery, VM or product completion authority. Fresh hosted native installation remains required; additional prerequisites may still refuse safely.

Product manifest: `/workspace/scratch/anv-worker-installer-inventory-40e/source-hashes.json`
Product SHA256: `7328f7b5750d93ba1170d50b6c95f6814329e5ebfdc3d5067a831d33e3a1dbde`
Driver manifest: `/workspace/scratch/anv-worker-installer-domain-sync-z5h_tl2m/source-hashes.json`
Driver SHA256: `44fe380e835f66fb580f6ca6b984ab815cc89087a95c06221efc0030f77a0674`
