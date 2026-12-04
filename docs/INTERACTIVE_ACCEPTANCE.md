# Explicit interactive coding acceptance

The ordinary-owner Linux interactive driver is implemented and locally reviewed;
actual SDK/provider end-to-end acceptance is still unqualified. The production
CLI/profile/saved-intent workflow is described in [online coding](ONLINE_CODING.md).
Mac/Windows finite owner setup is implemented; this automated PTY actuator is
Linux-only. Other required native/backend/profile gates remain pending.

After the designated separate spending-limited Actions account is available,
this explicit attested mode selects the interactive driver instead of finite
agent work:

```sh
gh workflow run reviewed-workspace.yml --ref feat/anv-v0.1-verification   -f run_real_codex=true -f limited_account_attested=true   -f run_interactive_codex=true
```

No such funded run was performed for this implementation. The last actual
account lookup received an empty ANV_TEST_OPENAI_API_KEY binding; do not repeat
that check without a provisioning change. Never substitute internal/project
credentials or paste values into the repository. Worker-only mode overrides
other execution modes and never stages provider authentication.

The controller creates a private controlling PTY for the actual ordinary-owner
CLI, keeps captures private, and sends at most two Ctrl-C bytes. A task marker
only schedules exit input. Success still requires exact CLI completion, real
EOF/join, checked termios/flag/handle restoration, unchanged intent/profile,
canonical online/offline boundary facts, a valid manual patch, retained originals
and a fresh isolated application test. Guest exit status remains unverified;
the helper grants no model/result/cleanup/full-product authority. No returned
application code executes on the owner host. Failures retain private state and
cannot qualify the workflow. Raw terminal/model streams are not auto-uploaded.
