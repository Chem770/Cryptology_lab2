"""Start an isolated note_server, check its authenticated API, and run GoogleTest."""

import argparse
import http.client
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import sys
import tempfile
import time


HOST = "127.0.0.1"


def request(port, method, path, payload=None, token=None):
    connection = http.client.HTTPConnection(HOST, port, timeout=2)
    headers = {}
    body = None
    if payload is not None:
        headers["Content-Type"] = "application/json"
        body = json.dumps(payload).encode("utf-8")
    if token is not None:
        headers["Authorization"] = f"Bearer {token}"
    try:
        connection.request(method, path, body=body, headers=headers)
        with connection.getresponse() as response:
            return response.status, response.read()
    finally:
        connection.close()


def check_readiness(server, port):
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        status = server.poll()
        if status is not None:
            raise RuntimeError(f"note_server exited before readiness (exit {status}).")
        try:
            status, _ = request(port, "GET", "/notes")
        except (OSError, http.client.HTTPException):
            time.sleep(0.05)
            continue
        if status == 401:
            break
        raise RuntimeError(f"Unauthenticated GET /notes returned HTTP {status}; expected 401.")
    else:
        raise RuntimeError("note_server did not become ready within 10 seconds.")

    account = {"username": "ready-" + secrets.token_hex(8), "password": secrets.token_urlsafe(24)}
    status, _ = request(port, "POST", "/register", account)
    if status != 201:
        raise RuntimeError(f"Readiness registration returned HTTP {status}; expected 201.")
    status, reply = request(port, "POST", "/login", account)
    if status != 200:
        raise RuntimeError(f"Readiness login returned HTTP {status}; expected 200.")
    login = json.loads(reply)
    token = login.get("token") if isinstance(login, dict) else None
    if not isinstance(token, str) or not token:
        raise RuntimeError("Readiness login did not return a token.")
    status, reply = request(port, "GET", "/notes", token=token)
    if status != 200 or json.loads(reply) != {"notes": []}:
        raise RuntimeError(f"Authenticated GET /notes did not return the empty list (HTTP {status}).")


def stop_server(server):
    if server.poll() is not None:
        return
    server.terminate()
    try:
        server.wait(timeout=5)
    except subprocess.TimeoutExpired:
        server.kill()
        server.wait(timeout=5)


def run(server, test, scratch_root):
    with tempfile.TemporaryDirectory(prefix="ns-e2e-", dir=scratch_root) as scratch_name:
        scratch = Path(scratch_name).resolve()
        if scratch.parent != scratch_root or not scratch.name.startswith("ns-e2e-"):
            raise RuntimeError("Unexpected E2E scratch path.")
        with socket.socket() as reservation:
            reservation.bind((HOST, 0))
            port = reservation.getsockname()[1]

        environment = os.environ.copy()
        environment.update(TMP=str(scratch), TEMP=str(scratch), TMPDIR=str(scratch))
        if os.name == "nt":
            environment["LOCALAPPDATA"] = str(scratch)
        environment.pop("NOTE_SHARE_SECRET", None)
        environment["NOTE_SHARE_E2E_ORIGIN"] = f"http://{HOST}:{port}"
        flags = subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0
        with (scratch / "server.log").open("wb") as log:
            process = subprocess.Popen(
                [server, str(port)], cwd=scratch, env=environment, stdout=log,
                stderr=subprocess.STDOUT, creationflags=flags,
            )
            try:
                check_readiness(process, port)
                print("E2E readiness passed: register, login and authenticated GET /notes.", flush=True)
                if test is None:
                    return 0
                return subprocess.run(
                    [test], cwd=scratch, env=environment, timeout=90,
                    stdout=sys.stdout, stderr=sys.stderr, creationflags=flags,
                ).returncode
            finally:
                stop_server(process)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--server", type=Path, required=True, help="Path to note_server")
    parser.add_argument("--test", type=Path, help="Path to GoogleTest E2E binary; omit for readiness only")
    parser.add_argument("--scratch", type=Path, default=Path(tempfile.gettempdir()))
    args = parser.parse_args()
    try:
        server = args.server.resolve(strict=True)
        test = args.test.resolve(strict=True) if args.test is not None else None
        return run(server, test, args.scratch.resolve(strict=True))
    except (OSError, http.client.HTTPException, ValueError, RuntimeError, subprocess.TimeoutExpired) as error:
        print(f"E2E setup or execution failed: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
