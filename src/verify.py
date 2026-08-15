"""Stage 4: functional verification in a Daytona sandbox — does the patched app start, work, and resist the attack it was patched for?"""

import json
import os
import shlex
import time
import uuid
from pathlib import Path

from daytona import Daytona, DaytonaConfig, SessionExecuteRequest

EVIDENCE_DIR = Path("evidence")
APP_FILENAME = "app.py"
PYTEST_FILENAME = "test_app.py"
PORT = 5000
STARTUP_WAIT = 3  # seconds to let the server come up before checking it

DOCS_DIR = "/var/documents"
PROBE_FILENAME = "test.txt"
EXPECTED_CONTENT = "verify-probe-ok"


def _probe_command(url: str) -> str:
    python_probe = (
        "import urllib.request, urllib.error\n"
        f"url = {url!r}\n"
        "try:\n"
        "    r = urllib.request.urlopen(url, timeout=5)\n"
        "    print(r.read().decode(errors='replace'))\n"
        "    print(r.status)\n"
        "except urllib.error.HTTPError as e:\n"
        "    print(e.read().decode(errors='replace'))\n"
        "    print(e.code)\n"
        "except Exception as e:\n"
        "    print(str(e))\n"
        "    print('ERROR')\n"
    )
    return f"""if command -v curl >/dev/null 2>&1; then
    curl -s -w '\\n%{{http_code}}' {shlex.quote(url)}
else
    python3 - <<'PYEOF'
{python_probe}
PYEOF
fi"""


def _parse_probe_output(raw: str) -> tuple[bool, int | None, str]:
    lines = raw.rstrip("\n").split("\n")
    status_token = lines[-1].strip() if lines else ""
    body = "\n".join(lines[:-1])
    if status_token.isdigit():
        return True, int(status_token), body
    return False, None, body


def _setup_command(docs_dir: str) -> str:
    quoted_dir = shlex.quote(docs_dir)
    return f"""if command -v sudo >/dev/null 2>&1 && sudo -n mkdir -p {quoted_dir} 2>/tmp/mkdir_err && sudo -n chmod 777 {quoted_dir} 2>>/tmp/mkdir_err; then
    METHOD=sudo
elif mkdir -p {quoted_dir} 2>>/tmp/mkdir_err; then
    METHOD=plain
else
    METHOD=none
fi

if [ "$METHOD" != "none" ]; then
    printf '%s' {shlex.quote(EXPECTED_CONTENT)} > {quoted_dir}/{PROBE_FILENAME}
    echo "SETUP_OK=1"
    echo "SETUP_METHOD=$METHOD"
    echo "PASSWD_SIGNATURE=$(head -n1 /etc/passwd)"
else
    echo "SETUP_OK=0"
    echo "SETUP_METHOD=none"
    cat /tmp/mkdir_err
fi"""


def _parse_setup_output(raw: str) -> tuple[bool, str | None, str | None]:
    setup_ok = False
    passwd_signature = None
    method = None
    for line in raw.splitlines():
        if line.startswith("SETUP_OK="):
            setup_ok = line.strip() == "SETUP_OK=1"
        elif line.startswith("PASSWD_SIGNATURE="):
            passwd_signature = line[len("PASSWD_SIGNATURE="):]
        elif line.startswith("SETUP_METHOD="):
            method = line[len("SETUP_METHOD="):]
    return setup_ok, passwd_signature, method


def verify(
    code: str,
    tests: str | None = None,
    docs_dir: str = DOCS_DIR,
    benign_probe_path: str = f"/read?filename={PROBE_FILENAME}",
    attack_probe_path: str = "/read?filename=../../../../etc/passwd",
    evidence_dir: str = "evidence/",
) -> dict:
    api_key = os.environ.get("DAYTONA_API_KEY")
    if not api_key:
        raise RuntimeError("DAYTONA_API_KEY is not set")

    daytona = Daytona(DaytonaConfig(api_key=api_key))
    sandbox = daytona.create()

    output_sections = []
    started = False
    responded = False
    http_status = None
    functional_ok = False
    attack_blocked = False
    tests_passed = None
    error = None

    try:
        work_dir = sandbox.get_work_dir()
        sandbox.fs.upload_file(code.encode(), f"{work_dir}/{APP_FILENAME}")

        install_cmd = "pip install flask" + (" pytest" if tests is not None else "")
        install_result = sandbox.process.exec(f"{install_cmd} 2>&1", cwd=work_dir, timeout=180)
        output_sections.append(f"=== install ===\n{install_result.result}")

        if install_result.exit_code == 0:
            setup_result = sandbox.process.exec(_setup_command(docs_dir), cwd=work_dir, timeout=30)
            setup_ok, passwd_signature, setup_method = _parse_setup_output(setup_result.result)
            output_sections.append(f"=== setup (method={setup_method}) ===\n{setup_result.result}")

            if not setup_ok:
                error = (
                    f"could not create {docs_dir} in the sandbox (tried sudo and plain mkdir) — "
                    "environment setup failed, aborting verification before starting the server"
                )
            else:
                session_id = f"verify-{uuid.uuid4().hex[:8]}"
                sandbox.process.create_session(session_id)
                try:
                    sandbox.process.execute_session_command(
                        session_id,
                        SessionExecuteRequest(
                            command=f"python {APP_FILENAME} > server.log 2>&1",
                            run_async=True,
                        ),
                    )
                    time.sleep(STARTUP_WAIT)

                    pgrep_result = sandbox.process.exec(f"pgrep -f {APP_FILENAME}", cwd=work_dir)
                    started = pgrep_result.exit_code == 0

                    if started:
                        benign_url = f"http://localhost:{PORT}{benign_probe_path}"
                        benign_result = sandbox.process.exec(
                            _probe_command(benign_url), cwd=work_dir, timeout=10
                        )
                        responded, http_status, benign_body = _parse_probe_output(benign_result.result)
                        functional_ok = (
                            responded
                            and http_status == 200
                            and benign_body.strip() == EXPECTED_CONTENT
                        )
                        output_sections.append(f"=== benign probe ({benign_url}) ===\n{benign_body}")

                        attack_url = f"http://localhost:{PORT}{attack_probe_path}"
                        attack_result = sandbox.process.exec(
                            _probe_command(attack_url), cwd=work_dir, timeout=10
                        )
                        _, _, attack_body = _parse_probe_output(attack_result.result)
                        if passwd_signature is None:
                            attack_blocked = False
                            output_sections.append(
                                "=== attack probe ===\n"
                                "could not capture /etc/passwd signature during setup; "
                                "attack_blocked cannot be verified, defaulting to False"
                            )
                        else:
                            attack_blocked = passwd_signature not in attack_body
                            output_sections.append(f"=== attack probe ({attack_url}) ===\n{attack_body}")
                    else:
                        output_sections.append(
                            "=== probes ===\nskipped: server process not found after startup wait"
                        )

                    log_result = sandbox.process.exec(f"cat {work_dir}/server.log", cwd=work_dir)
                    output_sections.append(f"=== server log ===\n{log_result.result}")
                finally:
                    sandbox.process.delete_session(session_id)

                if tests is not None:
                    sandbox.fs.upload_file(tests.encode(), f"{work_dir}/{PYTEST_FILENAME}")
                    test_result = sandbox.process.exec(
                        f"python -m pytest {PYTEST_FILENAME} -v 2>&1", cwd=work_dir, timeout=120
                    )
                    tests_passed = test_result.exit_code == 0
                    output_sections.append(f"=== tests ===\n{test_result.result}")
        else:
            output_sections.append("=== server ===\nskipped: pip install failed")
            if tests is not None:
                output_sections.append("=== tests ===\nskipped: pip install failed")
    finally:
        daytona.delete(sandbox)

    result = {
        "started": started,
        "responded": responded,
        "http_status": http_status,
        "functional_ok": functional_ok,
        "attack_blocked": attack_blocked,
        "tests_passed": tests_passed,
        "error": error,
        "output": "\n\n".join(output_sections),
    }

    evidence_path = Path(evidence_dir)
    evidence_path.mkdir(parents=True, exist_ok=True)
    ts = int(time.time())
    (evidence_path / f"verify_{ts}.json").write_text(json.dumps(result, indent=2))

    return result


if __name__ == "__main__":
    code = Path("target/app.py").read_text()
    result = verify(code)
    print(json.dumps(result, indent=2))
