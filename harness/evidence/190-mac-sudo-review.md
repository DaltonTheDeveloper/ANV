# Bounded macOS sudo-list receipt review

Baseline `f3b2fe2fb15a9138a1bb59447c03aa1f5475200a`. Frozen helper/test delta and unchanged driver hash in adjacent manifest; snapshot `/workspace/scratch/anv-security-mac-sudo-list-p3sj1_2x`. No actual sudo, account, native macOS, credential or privileged operations.

**Verdict:** no scoped blocker. Root's read-only listing accepts status0 or1 only when stdout is the complete exact C-locale no-permission line for the exact fresh generated user and stderr is empty. Boolean/non-integer/other status, missing/mixed output, allowed commands, wrong user, malformed text and diagnostics refuse. The branch asserts the fixed sudo-n-l-U argv, preserves the actual exit/output receipt and retains the existing exact denial regexp. This recognizes listing semantics; it does not grant privilege from a zero exit.

The dropped user's actual sudo-n-true attempt outside the sandbox still requires status1. Group/kernel/copy/context predicates are AST-identical to baseline; the driver and outer policy are unchanged. Exact-message interpretation relies on the trusted native sudo/C-locale boundary and still requires fresh native execution.

Focused isolated command: `python3 -m unittest -v test_homebrew_package.HomebrewFixtureGroupTests.test_sudo_list_receipt_requires_exact_denial_not_one_exit_code`. PASS1 test in0.001s, covering both explicit-denial statuses and the above refusal cases. Log `sudo-list-control.log`. No full-suite/artifact replay or native success is claimed. Mac kernel-drop/Homebrew/install acceptance remains pending; no broader platform or agent grant.
