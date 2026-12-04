# Independent root review: exact guest-local zero keyboard reset

No scoped blocker in the three exact sources in202-keyboard-zero-reset-handoff.json. ONLY complete CSI=0u now becomes an idempotent guest-local zero-flags reset under the profile that never advertises/enables Kitty. It emits no owner bytes or response and adds no input protocol. Nonzero, leading-zero/alternate parameters, pushes and other keyboard controls still refuse; closed set/push/pop/other subtypes identify the next failure. Existing exact cleanup POPs and ordinary CSIu handling stay unchanged. Host ANSI filter, credential FD separation, limits and outer guard authority are untouched.

The full diff and all-split/malformed tests were reviewed. Combined UI/wrapper/bootstrap/strict owner-launcher23 controls PASS0.401s; changed closed Go metadata/counter race PASS1.022s. The authored private-PTY child exercises zero reset before visible output, queries/input/resize/EOF/restoration, with no owner reset leakage. These are synthetic mechanism checks, not actual SDK/model/native qualification.

The old actual complete CSI...u was not captured as a parameter and is not declared =0u. This is an independently valid exact-zero compatibility correction; the next entire SDK stream must still pass. No arbitrary numeric parameter, raw output, new collection or broader control allowance is introduced.
