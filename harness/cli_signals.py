"""Real CLI shutdown regression; all keys, plans and values are disposable."""

import hashlib
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time


cli, image, manifest, config = sys.argv[1:5]
baseline = sys.argv[5] if len(sys.argv) == 6 else None
docker = ["docker", "--config", config, "--host=unix:///var/run/docker.sock"]
docker_env = {"PATH": "/usr/local/bin:/usr/bin:/bin"}


def invoke(args, data=None):
    return subprocess.run(args, input=data, capture_output=True, check=True, timeout=20).stdout


def engine(*args):
    return subprocess.run(docker + list(args), env=docker_env, capture_output=True,
                          check=True, timeout=15).stdout.decode().strip()


def containers():
    return set(engine("ps", "--all", "--quiet", "--no-trunc",
                      "--filter=label=org.anv.run", "--filter=ancestor=" + image).split())


def exercise(program, sig, expect_orphan=False, trusted=True):
    before = containers()
    cid = None
    process = None
    # The pinned old executable only understands its original V1 storage. Build
    # that control with its own import/signing commands; fixed cases use V2.
    fixture_cli = program if expect_orphan else cli
    with tempfile.TemporaryDirectory(prefix="anv-signal-") as tmp:
        root = Path(tmp)
        owner = root / "owner"
        owner.mkdir(mode=0o700)
        key = os.urandom(32)
        source = root / "synthetic.env"
        source.write_text("API_KEY=synthetic-selected\nOTHER=synthetic-unselected\n")
        invoke([fixture_cli, "import", str(source), str(owner), str(root / "public.anv")], key)
        invoke([fixture_cli, "owner-init", str(owner)])
        planfile, signature = root / "plan.json", root / "approval.sig"
        invoke([fixture_cli, "plan", image, manifest, "API_KEY", str(planfile), "/probe", "hang"])
        plan = json.loads(planfile.read_bytes())
        # This short expiry lets the old-code control prove that the orphan
        # survives its signed deadline, not just a brief cleanup scheduling delay.
        plan["expires_unix"] = int(time.time()) + 10
        data = json.dumps(plan, separators=(",", ":")).encode()
        planfile.write_bytes(data)
        invoke([fixture_cli, "approve", str(owner), str(planfile), hashlib.sha256(data).hexdigest(), str(signature)])
        args = ([program, "trusted-run", str(owner), str(planfile), str(signature)] if trusted
                else [program, "guard", image, "/probe", "hang"])
        try:
            # Files avoid inherited pipe handles hiding an orphaned Docker client.
            with (root / "out").open("wb") as out, (root / "err").open("wb") as err:
                process = subprocess.Popen(args, stdin=subprocess.PIPE, stdout=out, stderr=err,
                                           start_new_session=True)
                process.stdin.write(key if trusted else b"")
                process.stdin.close()
                until = time.monotonic() + 6
                while time.monotonic() < until:
                    created = containers() - before
                    if len(created) == 1:
                        cid = created.pop()
                        if engine("inspect", "--format={{.State.Running}}", cid) == "true":
                            break
                    assert process.poll() is None, "CLI failed before running positive control"
                    time.sleep(0.05)
                else:
                    raise AssertionError("running container positive control missing")
                if trusted:
                    entries = json.loads(engine("inspect", "--format={{json .Config.Env}}", cid))
                    assert "API_KEY=synthetic-selected" in entries
                    assert not any(x.startswith("OTHER=") for x in entries)
                os.kill(process.pid, sig)
                assert process.wait(timeout=12) != 0, "interrupted CLI reported success"
            if expect_orphan:
                time.sleep(max(0, plan["expires_unix"] + 0.5 - time.time()))
                assert engine("inspect", "--format={{.State.Running}}", cid) == "true", "baseline did not reproduce orphan"
                print("baseline-sigterm-survives-signed-expiry=true", flush=True)
            else:
                assert containers() == before, "interrupted CLI left container metadata or a running process"
                if trusted:
                    assert (root / "out").read_bytes() == b"", "trusted output escaped suppression"
                print(("trusted" if trusted else "guard") + "-" + sig.name.lower() + "-cleanup=true", flush=True)
        finally:
            if process is not None and process.poll() is None:
                process.kill()
                process.wait(timeout=5)
            # Only the new synthetic fixture containers are eligible for cleanup.
            for created in containers() - before:
                engine("rm", "--force", created)


if baseline:
    exercise(baseline, signal.SIGTERM, expect_orphan=True)
for shutdown in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
    exercise(cli, shutdown)
exercise(cli, signal.SIGTERM, trusted=False)
