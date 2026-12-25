"""Native-platform diagnostics: real product calls, no POSIX bypass or skips."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
import time

from pdx_local_ai.catalog import Catalog

WORKSPACE = "00000000-0000-0000-0000-000000000001"


def test_native_document_acl_receipt_and_reopen(tmp_path):
    root = tmp_path / "Documents 測試"
    nested = root / "nested folder"
    nested.mkdir(parents=True)
    (nested / "hello.txt").write_text("PlatformProbe native document evidence.\n", encoding="utf-8")
    database = tmp_path / "catalog.sqlite"
    cat = Catalog(database)
    try:
        root_id = cat.add_root(workspace_id=WORKSPACE, canonical_path=str(root.resolve()))
        counts = cat.scan(source_root_id=root_id, raise_on_error=True)
        assert counts["failed"] == 0
        args = dict(workspace_id=WORKSPACE, principal_id="reader", source_root_id=root_id,
                    query="PlatformProbe")
        assert cat.retrieve(**args)["results"] == []
        record = cat.conn.execute("SELECT file_record_id FROM file_record").fetchone()[0]
        cat.grant_read_access(workspace_id=WORKSPACE, principal_id="reader", file_record_id=record)
        result = cat.retrieve(**args)
        assert result["results"]
        assert cat.conn.execute("SELECT count(*) FROM citation").fetchone()[0] > 0
        assert cat.conn.execute("SELECT count(*) FROM retrieval_receipt").fetchone()[0] > 0
        cat.revoke_read_access(workspace_id=WORKSPACE, principal_id="reader", file_record_id=record)
        assert cat.retrieve(**args)["results"] == []
        assert cat.conn.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
        assert not cat.conn.execute("PRAGMA foreign_key_check").fetchall()
    finally:
        cat.close()
    reopened = Catalog(database)
    try:
        assert reopened.retrieve(**args)["results"] == []
    finally:
        reopened.close()


def test_native_mcp_subprocess_and_eof(tmp_path):
    requests = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
            "protocolVersion": "2024-11-05", "capabilities": {},
            "clientInfo": {"name": "platform-smoke", "version": "1"}}},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
    ]
    env = dict(os.environ, PYTHONUTF8="1")
    proc = subprocess.run([
        sys.executable, "-m", "pdx_local_ai.service.stdio_transport",
        "--catalog-path", str(tmp_path / "mcp.sqlite"), "--workspace-id", WORKSPACE,
        "--principal-id", "reader"], input="".join(json.dumps(r) + "\n" for r in requests),
        capture_output=True, text=True, encoding="utf-8", env=env, timeout=25)
    assert proc.returncode == 0, proc.stderr
    replies = {r["id"]: r for r in map(json.loads, proc.stdout.splitlines())}
    assert replies[1]["result"]["protocolVersion"] == "2024-11-05"
    names = {t["name"] for t in replies[2]["result"]["tools"]}
    assert {"search_documents", "get_index_status"} <= names


def test_native_mcp_long_connection_delivers_buffered_requests(tmp_path):
    requests = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
            "protocolVersion": "2024-11-05", "capabilities": {},
            "clientInfo": {"name": "platform-live", "version": "1"}}},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "ping", "params": {}},
        {"jsonrpc": "2.0", "id": 3, "method": "ping", "params": {}},
    ]
    proc = subprocess.Popen(
        [sys.executable, "-m", "pdx_local_ai.service.stdio_transport",
         "--catalog-path", str(tmp_path / "live.sqlite"), "--workspace-id", WORKSPACE,
         "--principal-id", "reader"],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        text=True, encoding="utf-8",
    )
    assert proc.stdin is not None and proc.stdout is not None
    proc.stdin.write("".join(json.dumps(item) + "\n" for item in requests))
    proc.stdin.flush()
    replies: list[dict] = []

    def _read_replies() -> None:
        assert proc.stdout is not None
        while len(replies) < 3:
            line = proc.stdout.readline()
            if not line:
                break
            replies.append(json.loads(line))

    reader = threading.Thread(target=_read_replies, daemon=True)
    reader.start()
    reader.join(5)
    assert not reader.is_alive(), "long-lived MCP connection stalled before all replies arrived"
    ids = {item.get("id") for item in replies}
    proc.stdin.close()
    proc.stdin = None
    try:
        proc.communicate(timeout=8)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.communicate()
        raise AssertionError("EOF shutdown hung after the long-connection check")
    assert ids == {1, 2, 3}, replies
    assert proc.returncode == 0


def test_native_mcp_signal_stop_and_database_state(tmp_path):
    import signal
    import sqlite3
    from pdx_local_ai.maintenance_lock import CrossProcessMaintenanceLock

    requests = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
            "protocolVersion": "2024-11-05", "capabilities": {},
            "clientInfo": {"name": "platform-signal", "version": "1"}}},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
    ]
    database = tmp_path / "signal.sqlite"
    proc = subprocess.Popen(
        [sys.executable, "-m", "pdx_local_ai.service.stdio_transport",
         "--catalog-path", str(database), "--workspace-id", WORKSPACE,
         "--principal-id", "reader"],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        text=True, encoding="utf-8",
    )
    assert proc.stdin is not None and proc.stdout is not None
    proc.stdin.write("".join(json.dumps(item) + "\n" for item in requests))
    proc.stdin.flush()
    handshake = proc.stdout.readline()
    assert '"protocolVersion"' in handshake
    proc.send_signal(signal.SIGTERM)
    try:
        out, err = proc.communicate(timeout=8)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.communicate()
        raise AssertionError("signal stop required a forced kill")
    out = handshake + out
    if sys.platform == "win32":
        assert proc.returncode is not None
    else:
        assert proc.returncode == 0, err
        assert "finished (signal)" in err
        sessions = tmp_path / "run" / "sessions"
        leftover = list(sessions.glob("session_*.json")) if sessions.exists() else []
        assert leftover == []
    assert not CrossProcessMaintenanceLock.is_locked(tmp_path / "maintenance.lock")
    conn = sqlite3.connect(database)
    try:
        assert conn.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
        assert conn.execute("PRAGMA foreign_key_check").fetchall() == []
    finally:
        conn.close()
