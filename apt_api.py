#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 bruns8234
# Copyright (C) 2026 Grok 4.7
"""Kleine HTTP-API, mit der Home Assistant APT auf einem Raspberry Pi abfragt und anstößt.

Aktionen kehren zurück, sobald sie angenommen wurden. Das Ergebnis liegt danach
in GET /v1/update_available unter operation.
"""

from __future__ import annotations

import argparse
import errno
import fcntl
import hashlib
import hmac
import json
import os
import signal
import stat
import subprocess
import sys
import threading
import traceback
from collections import deque
from datetime import datetime, timezone
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parent))

from apt_status import load_apt_snapshot, load_host_meta


APT_GET = "/usr/bin/apt-get"
DPKG_LOCK = "/var/lib/dpkg/lock-frontend"
DEFAULT_LISTEN = "0.0.0.0"
DEFAULT_PORT = 9477
DEFAULT_TOKEN_FILE = "/etc/linux-remote-updater/token"
MAX_BODY = 8192
LOG_LINES = 80
LOG_CHARS = 8000
POST_LOCK_WAIT = 5.0
READ_LOCK_PROBE = 0.2
READ_LOCK_WAIT = 8.0

POST_ACTIONS = {
    "/v1/run_update": set(),
    "/v1/run_autoremove": set(),
    "/v1/run_upgrade": {"full_upgrade"},
}
GET_PATHS = {"/v1/update_available", "/v1/list_updates"}


class BadRequest(Exception):
    pass


class CacheUnavailable(Exception):
    pass


def one_line(exc: BaseException) -> str:
    text = " ".join(str(exc).split())
    if not text:
        text = exc.__class__.__name__
    if len(text) > 300:
        text = text[:300]
    return text


def utc_now() -> str:
    return (
        datetime.now(timezone.utc)
        .replace(microsecond=0)
        .isoformat()
        .replace("+00:00", "Z")
    )


def token_matches(header: str, token: str) -> bool:
    candidate = ""
    if header:
        scheme, separator, rest = header.partition(" ")
        if separator and scheme.lower() == "bearer" and rest:
            candidate = rest
    actual = hashlib.sha256(token.encode("utf-8")).digest()
    given = hashlib.sha256(candidate.encode("utf-8")).digest()
    return hmac.compare_digest(actual, given)


def load_token(path: str) -> str:
    info = os.stat(path)
    if not stat.S_ISREG(info.st_mode):
        raise SystemExit(f"token file is not a regular file: {path}")
    if stat.S_IMODE(info.st_mode) & 0o077:
        raise SystemExit(
            f"token file must not be accessible to group or others: {path}"
        )
    with open(path, encoding="utf-8") as handle:
        token = handle.read().strip()
    if not token:
        raise SystemExit(f"token file is empty: {path}")
    if "\n" in token or "\r" in token:
        raise SystemExit(f"token file must contain a single line: {path}")
    return token


def read_version(path: Path | None = None) -> str:
    version_file = path or Path(__file__).resolve().parent / "VERSION"
    try:
        version = version_file.read_text(encoding="utf-8").strip()
    except OSError:
        return "unknown"
    return version or "unknown"


def parse_remount_paths(raw: str | None) -> list[str]:
    if raw is None or raw.strip() == "":
        return []
    paths = []
    seen = set()
    for part in raw.split(":"):
        path = part.strip()
        if path == "":
            raise SystemExit("REMOUNT_PATHS contains an empty path")
        if not path.startswith("/"):
            raise SystemExit(f"REMOUNT_PATHS entry must be absolute: {path}")
        if path in seen:
            raise SystemExit(f"REMOUNT_PATHS contains {path} more than once")
        seen.add(path)
        paths.append(path)
    return paths


def validate_remount_paths(paths: list[str]) -> None:
    for path in paths:
        if not os.path.ismount(path):
            raise SystemExit(f"REMOUNT_PATHS entry is not a mount point: {path}")


def mount_access_mode(path: str) -> str:
    process = subprocess.run(
        ["findmnt", "-n", "-o", "OPTIONS", "-T", path],
        capture_output=True,
        text=True,
    )
    if process.returncode != 0:
        detail = (process.stderr or process.stdout).strip()
        raise RuntimeError(detail or f"findmnt failed for {path}")
    options = [item.strip() for item in process.stdout.strip().split(",") if item.strip()]
    # Exact tokens. "errors=remount-ro" is not a read-only mount.
    if "ro" in options:
        return "ro"
    if "rw" in options:
        return "rw"
    raise RuntimeError(f"mount options for {path} have neither ro nor rw")


def filesystem_state(paths: list[str], read_mode=mount_access_mode) -> str:
    modes = [read_mode(path) for path in paths]
    if all(mode == "ro" for mode in modes):
        return "ro"
    if all(mode == "rw" for mode in modes):
        return "rw"
    return "mixed"


def remount_mountpoint(path: str, mode: str) -> None:
    if mode not in ("ro", "rw"):
        raise ValueError(mode)
    process = subprocess.run(
        ["mount", "-o", f"remount,{mode}", path],
        capture_output=True,
        text=True,
    )
    if process.returncode != 0:
        detail = (process.stderr or process.stdout).strip()
        raise RuntimeError(detail or f"remount {mode} failed for {path}")


def dpkg_lock_held(path: str = DPKG_LOCK) -> bool:
    try:
        fd = os.open(path, os.O_RDWR)
    except FileNotFoundError:
        return False
    except OSError as exc:
        print(f"could not check dpkg lock: {exc}", file=sys.stderr, flush=True)
        return False
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError as exc:
        if exc.errno in (errno.EAGAIN, errno.EWOULDBLOCK):
            return True
        print(f"could not check dpkg lock: {exc}", file=sys.stderr, flush=True)
        return False
    else:
        fcntl.flock(fd, fcntl.LOCK_UN)
        return False
    finally:
        os.close(fd)


def build_apt_command(action: str, full_upgrade: bool = False) -> list[str]:
    options = [
        "-o",
        "Dpkg::Options::=--force-confdef",
        "-o",
        "Dpkg::Options::=--force-confold",
    ]
    if action == "run_update":
        verb = "update"
    elif action == "run_autoremove":
        verb = "autoremove"
    elif action == "run_upgrade":
        verb = "full-upgrade" if full_upgrade else "upgrade"
    else:
        raise ValueError(action)
    return [APT_GET, "-y", *options, verb]


def cap_log(text: str) -> str:
    if len(text) <= LOG_CHARS:
        return text
    return text[-LOG_CHARS:]


def run_apt_get(command: list[str], on_log) -> tuple[int, str]:
    env = os.environ.copy()
    env["DEBIAN_FRONTEND"] = "noninteractive"
    env["NEEDRESTART_MODE"] = "l"
    env["APT_LISTCHANGES_FRONTEND"] = "none"
    try:
        process = subprocess.Popen(
            command,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            encoding="utf-8",
            errors="replace",
            env=env,
        )
    except OSError as exc:
        raise RuntimeError(str(exc)) from exc

    lines: deque[str] = deque(maxlen=LOG_LINES)
    stdout = process.stdout
    assert stdout is not None
    try:
        for line in stdout:
            lines.append(line.rstrip("\r\n")[:500])
            on_log(cap_log("\n".join(lines)))
    finally:
        stdout.close()
        code = process.wait()
    return code, cap_log("\n".join(lines))


def parse_object(raw: bytes, allowed: set[str]) -> dict:
    if raw.strip() == b"":
        data = {}
    else:
        try:
            data = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise BadRequest("request body must be a JSON object") from None
        if not isinstance(data, dict):
            raise BadRequest("request body must be a JSON object")
    unknown = sorted(set(data) - allowed)
    if unknown:
        raise BadRequest(f"unknown field: {unknown[0]}")
    return data


class ServiceState:
    """Eine APT-Aktion zur Zeit, plus der letzte erfolgreich gelesene Cache-Stand."""

    def __init__(
        self,
        load_snapshot,
        load_meta,
        run_command,
        lock_held,
        remount_paths=None,
        remount=None,
        read_mount_mode=None,
        version="unknown",
    ):
        self.load_snapshot = load_snapshot
        self.load_meta = load_meta
        self.run_command = run_command
        self.lock_held = lock_held
        self.remount_paths = list(remount_paths or [])
        self.remount = remount or remount_mountpoint
        self.read_mount_mode = read_mount_mode or mount_access_mode
        self.version = version
        self._state = threading.Lock()
        # Gehalten während eines Cache-Lesens und während apt-get läuft.
        # Der APT-Thread gibt die Sperre wieder frei, auch wenn ein Request-Thread sie nahm.
        self._worker = threading.Lock()
        self.thread: threading.Thread | None = None
        self.snapshot = None
        self._op_name = None
        self._op_state = "idle"
        self._op_success = None
        self._op_started = None
        self._op_finished = None
        self._op_code = None
        self._op_error = None
        self._op_log = ""

    def join_operation(self) -> None:
        with self._state:
            thread = self.thread
        if thread is not None:
            thread.join()

    def update_available(self) -> dict:
        meta = self.load_meta()
        snapshot, busy, operation = self._read_snapshot()
        payload = {
            "updates": snapshot["updates"],
            "regular": snapshot["regular"],
            "security": snapshot["security"],
            "autoremove": snapshot["autoremove"],
            "autoremove_count": snapshot["autoremove_count"],
            "kept_back": snapshot["kept_back"],
            "reboot_required": meta["reboot_required"],
            "cache_age_seconds": meta["cache_age_seconds"],
            "hostname": meta["hostname"],
            "os_version": meta["os_version"],
            "version": self.version,
        }
        if self.remount_paths:
            payload["filesystem"] = self._filesystem_value()
        payload["busy"] = busy
        payload["operation"] = operation
        return payload

    def list_updates(self) -> dict:
        snapshot, busy, _operation = self._read_snapshot()
        return {
            "busy": busy,
            "updates": [dict(item) for item in snapshot["packages"]],
        }

    def start_action(self, name: str, command: list[str]) -> str:
        with self._state:
            if self._op_state == "running":
                return "busy"
        if not self._worker.acquire(timeout=POST_LOCK_WAIT):
            return "busy"
        handed = False
        try:
            with self._state:
                if self._op_state == "running":
                    return "busy"
            if self.lock_held():
                return "busy"
            thread = threading.Thread(
                target=self._run,
                args=(command,),
                name="apt-action",
                daemon=False,
            )
            with self._state:
                if self._op_state == "running":
                    return "busy"
                self._mark_running(name)
                self.thread = thread
            try:
                thread.start()
            except Exception:
                with self._state:
                    self._mark_finished(
                        success=False,
                        code="apt_failed",
                        error="apt-get could not be started",
                        log="",
                    )
                raise
            handed = True
            print(f"operation {name} started", file=sys.stderr, flush=True)
            return "started"
        finally:
            if not handed:
                self._worker.release()

    def _read_snapshot(self):
        with self._state:
            if self._op_state == "running":
                return self._snapshot_locked(), True, self._operation_view()

        if self._worker.acquire(timeout=READ_LOCK_PROBE):
            try:
                return self._load_or_cached()
            finally:
                self._worker.release()

        with self._state:
            if self._op_state == "running":
                return self._snapshot_locked(), True, self._operation_view()

        if not self._worker.acquire(timeout=READ_LOCK_WAIT):
            raise CacheUnavailable("apt cache is busy")
        try:
            return self._load_or_cached()
        finally:
            self._worker.release()

    def _load_or_cached(self):
        with self._state:
            if self._op_state == "running":
                return self._snapshot_locked(), True, self._operation_view()
        try:
            snapshot = self.load_snapshot()
        except CacheUnavailable:
            raise
        except Exception as exc:
            raise CacheUnavailable(one_line(exc)) from exc
        with self._state:
            self.snapshot = snapshot
            return snapshot, self._op_state == "running", self._operation_view()

    def _snapshot_locked(self):
        if self.snapshot is None:
            raise CacheUnavailable("apt cache has not been read yet")
        return self.snapshot

    def _operation_view(self) -> dict:
        return {
            "name": self._op_name,
            "state": self._op_state,
            "success": self._op_success,
            "started_at": self._op_started,
            "finished_at": self._op_finished,
            "code": self._op_code,
            "error": self._op_error,
            "log": self._op_log,
        }

    def _mark_running(self, name: str) -> None:
        self._op_name = name
        self._op_state = "running"
        self._op_success = None
        self._op_started = utc_now()
        self._op_finished = None
        self._op_code = None
        self._op_error = None
        self._op_log = ""

    def _mark_finished(self, success: bool, code: str | None, error: str | None, log: str) -> None:
        self._op_state = "succeeded" if success else "failed"
        self._op_success = success
        self._op_finished = utc_now()
        self._op_code = code
        self._op_error = error
        self._op_log = cap_log(log)

    def _filesystem_value(self) -> str:
        try:
            return filesystem_state(self.remount_paths, self.read_mount_mode)
        except Exception as exc:
            print(f"could not read filesystem state: {exc}", file=sys.stderr, flush=True)
            return "unknown"

    def _remount(self, mode: str, rollback: bool) -> str | None:
        if not self.remount_paths:
            return None
        switched = []
        errors = []
        for path in self.remount_paths:
            try:
                self.remount(path, mode)
            except Exception as exc:
                stayed = "read-only" if mode == "rw" else "read-write"
                errors.append(f"{path} stayed {stayed}: {one_line(exc)}")
                if rollback:
                    break
            else:
                switched.append(path)
        if not errors:
            return None
        message = "; ".join(errors)
        if not rollback:
            return message
        rollback_errors = []
        for done in reversed(switched):
            try:
                self.remount(done, "ro")
            except Exception as exc:
                rollback_errors.append(f"{done}: {one_line(exc)}")
        if rollback_errors:
            message += "; rollback to read-only failed: " + "; ".join(rollback_errors)
        return message

    def _run(self, command: list[str]) -> None:
        code = 1
        log = ""
        error = None
        failure_code = None
        try:
            rw_error = self._remount("rw", rollback=True)
            if rw_error:
                error = rw_error
                failure_code = "remount_rw_failed"
            else:
                try:
                    def on_log(text: str) -> None:
                        with self._state:
                            if self._op_state == "running":
                                self._op_log = text

                    code, log = self.run_command(command, on_log)
                except Exception as exc:
                    error = f"apt-get could not be started: {exc}"
                    failure_code = "apt_failed"
                    print(error, file=sys.stderr, flush=True)
                else:
                    if code != 0:
                        error = f"apt-get exited with status {code}"
                        failure_code = "apt_failed"
        finally:
            try:
                ro_error = self._remount("ro", rollback=False)
                with self._state:
                    if failure_code == "remount_rw_failed":
                        message = error or "remount read-write failed"
                        if ro_error:
                            message = f"{message}; {ro_error}"
                        self._mark_finished(False, "remount_rw_failed", message, log)
                    elif ro_error and error is None:
                        self._mark_finished(
                            False,
                            "remount_ro_failed",
                            f"apt succeeded, but {ro_error}",
                            log,
                        )
                    elif ro_error and error is not None:
                        self._mark_finished(
                            False,
                            "remount_ro_failed",
                            f"{error}; {ro_error}",
                            log,
                        )
                    elif error is not None:
                        self._mark_finished(False, failure_code or "apt_failed", error, log)
                    else:
                        self._mark_finished(True, None, None, log)
                    print(
                        f"operation {self._op_name} finished success={self._op_success}",
                        file=sys.stderr,
                        flush=True,
                    )
            finally:
                self._worker.release()


class ApiHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def version_string(self) -> str:
        return "linux-remote-updater"

    def address_string(self) -> str:
        return self.client_address[0]

    def setup(self) -> None:
        super().setup()
        self.request.settimeout(30)

    def do_GET(self) -> None:
        self._dispatch("GET")

    def do_POST(self) -> None:
        self._dispatch("POST")

    def do_HEAD(self) -> None:
        self._dispatch("HEAD")

    def do_PUT(self) -> None:
        self._dispatch("PUT")

    def do_DELETE(self) -> None:
        self._dispatch("DELETE")

    def do_PATCH(self) -> None:
        self._dispatch("PATCH")

    def log_request(self, code: int | str | HTTPStatus = "-", size: int | str = "-") -> None:
        # Pfad ohne Query loggen, damit ein versehentlich angehängtes Token nicht im Journal landet.
        if isinstance(code, HTTPStatus):
            code = code.value
        path = urlsplit(self.path).path
        self.log_message('"%s %s" %s', self.command, path, str(code))

    def log_message(self, fmt: str, *args) -> None:
        sys.stderr.write("%s - %s\n" % (self.address_string(), fmt % args))
        sys.stderr.flush()

    def _dispatch(self, method: str) -> None:
        if not token_matches(self.headers.get("Authorization", ""), self.server.token):
            self._send({"code": "unauthorized", "error": "unauthorized"}, 401)
            return
        path = urlsplit(self.path).path
        try:
            if method == "GET" and path == "/v1/update_available":
                self._send(self.server.state.update_available(), 200)
            elif method == "GET" and path == "/v1/list_updates":
                self._send(self.server.state.list_updates(), 200)
            elif method == "POST" and path in POST_ACTIONS:
                self._post_action(path)
            elif path in GET_PATHS or path in POST_ACTIONS:
                self._send(
                    {"code": "method_not_allowed", "error": "method not allowed"},
                    405,
                )
            else:
                self._send({"code": "not_found", "error": "not found"}, 404)
        except CacheUnavailable as exc:
            self._send({"code": "cache_unavailable", "error": str(exc)}, 503)
        except Exception:
            traceback.print_exc()
            self._send({"code": "internal_error", "error": "internal error"}, 500)

    def _post_action(self, path: str) -> None:
        try:
            body = self._read_body(POST_ACTIONS[path])
        except BadRequest as exc:
            self._send({"code": "invalid_input", "error": str(exc)}, 400)
            return
        full_upgrade = False
        if path == "/v1/run_upgrade":
            if "full_upgrade" in body and not isinstance(body["full_upgrade"], bool):
                self._send(
                    {"code": "invalid_input", "error": "full_upgrade must be a boolean"},
                    400,
                )
                return
            full_upgrade = bool(body.get("full_upgrade", False))
        name = path.rsplit("/", 1)[-1]
        try:
            result = self.server.state.start_action(
                name, build_apt_command(name, full_upgrade)
            )
        except Exception:
            traceback.print_exc()
            self._send({"code": "internal_error", "error": "internal error"}, 500)
            return
        if result == "busy":
            self._send(
                {"success": False, "code": "busy", "error": "apt is already running"},
                409,
            )
            return
        self._send({"success": True, "state": "running", "operation": name}, 202)

    def _read_body(self, allowed: set[str]) -> dict:
        if self.headers.get("Transfer-Encoding"):
            raise BadRequest("chunked transfer is not supported")
        length_header = self.headers.get("Content-Length")
        if length_header is None:
            raw = b""
        else:
            try:
                length = int(length_header)
            except ValueError:
                raise BadRequest("invalid content length") from None
            if length < 0 or length > MAX_BODY:
                raise BadRequest("request body is too large")
            try:
                raw = self.rfile.read(length) if length else b""
            except (TimeoutError, ConnectionError):
                raise BadRequest("request body must be a JSON object") from None
            if len(raw) != length:
                raise BadRequest("request body must be a JSON object")
        return parse_object(raw, allowed)

    def _send(self, payload: dict, status: int) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        try:
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("Connection", "close")
            if status == 401:
                self.send_header("WWW-Authenticate", "Bearer")
            self.end_headers()
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass


class AppServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, server_address, token: str, state: ServiceState):
        self.token = token
        self.state = state
        super().__init__(server_address, ApiHandler)


def parse_args(argv: list[str] | None = None):
    raw_port = os.environ.get("PORT", str(DEFAULT_PORT))
    try:
        default_port = int(raw_port)
    except ValueError:
        default_port = None
    parser = argparse.ArgumentParser(description="Remote-API für APT-Updates")
    parser.add_argument("--listen", default=os.environ.get("LISTEN", DEFAULT_LISTEN))
    parser.add_argument("--port", type=int, default=default_port)
    parser.add_argument(
        "--token-file",
        default=os.environ.get("TOKEN_FILE", DEFAULT_TOKEN_FILE),
    )
    args = parser.parse_args(argv)
    if args.port is None or not 1 <= args.port <= 65535:
        parser.error("port must be between 1 and 65535")
    return args


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        token = load_token(args.token_file)
    except OSError as exc:
        raise SystemExit(f"cannot read token file: {exc}") from exc
    if not os.access(APT_GET, os.X_OK):
        raise SystemExit(f"apt-get not executable: {APT_GET}")
    remount_paths = parse_remount_paths(os.environ.get("REMOUNT_PATHS"))
    validate_remount_paths(remount_paths)
    version = read_version()
    state = ServiceState(
        load_snapshot=load_apt_snapshot,
        load_meta=load_host_meta,
        run_command=run_apt_get,
        lock_held=dpkg_lock_held,
        remount_paths=remount_paths,
        version=version,
    )
    try:
        server = AppServer((args.listen, args.port), token, state)
    except OSError as exc:
        raise SystemExit(
            f"cannot listen on {args.listen}:{args.port}: {exc}"
        ) from exc

    def handle_signal(signum, _frame):
        print(f"signal {signum}, stopping after the current apt action", file=sys.stderr, flush=True)
        threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, handle_signal)
    signal.signal(signal.SIGINT, handle_signal)
    print(
        f"listening on {args.listen}:{args.port} ({version})",
        file=sys.stderr,
        flush=True,
    )
    try:
        server.serve_forever()
    finally:
        server.server_close()
        state.join_operation()
    return 0


if __name__ == "__main__":
    sys.exit(main())
