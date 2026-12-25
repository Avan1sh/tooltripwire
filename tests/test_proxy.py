"""Byte-level behaviour, using tiny scripts in place of an MCP server."""

import signal
import sqlite3
import subprocess
import sys
import time

import pytest

ECHO = "import sys\nfor l in sys.stdin.buffer: sys.stdout.buffer.write(l); sys.stdout.flush()"


def command(db, script, *options):
    proxy = [sys.executable, "-m", "tooltripwire", "--db", str(db), *options]
    return [*proxy, "--", sys.executable, "-c", script]


def query(db, sql):
    return sqlite3.connect(db).execute(sql).fetchall()


@pytest.fixture
def db(tmp_path):
    return tmp_path / "logs" / "audit.db"


def test_bytes_are_unchanged_even_when_malformed(db):
    sent = (
        b'{"jsonrpc": "2.0",  "id":1, "method":"x", "id2":1.0}\r\n'
        b"not json\n\n\xff\xfe\n"
        b'[{"jsonrpc":"2.0","method":"y"}]\n'
        + b"[" * 100_000
        + b"\n"
        + b"a" * 300_000
        + b"\nno newline at end"
    )
    result = subprocess.run(command(db, ECHO), input=sent, capture_output=True, timeout=30)
    assert result.stdout == sent
    assert result.returncode == 0
    logged = query(db, "SELECT body FROM messages WHERE sender = 'client' ORDER BY id")
    assert b"".join(body for (body,) in logged) == sent


def test_exit_code_last_output_and_stderr_are_kept(db):
    script = "import sys; print('bye'); print('oops', file=sys.stderr); sys.exit(7)"
    with subprocess.Popen(
        command(db, script),
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    ) as proxy:
        # stdin stays open: the proxy must exit because the server did.
        assert proxy.wait(20) == 7
        assert proxy.stdout.read().strip() == b"bye"
        assert proxy.stderr.read().strip() == b"oops"


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX signals")
def test_terminating_the_proxy_stops_the_server(db):
    script = "import os, time; print(os.getpid(), flush=True); time.sleep(60)"
    with subprocess.Popen(
        command(db, script), stdin=subprocess.PIPE, stdout=subprocess.PIPE
    ) as proxy:
        pid = int(proxy.stdout.readline())
        proxy.send_signal(signal.SIGTERM)
        assert proxy.wait(20) == 128 + signal.SIGTERM
        gone = subprocess.run(["kill", "-0", str(pid)], capture_output=True).returncode
        assert gone != 0


def test_server_that_ignores_closed_stdin_is_stopped(db):
    started = time.monotonic()
    result = subprocess.run(
        command(db, "import time; time.sleep(60)"), input=b"", capture_output=True, timeout=30
    )
    assert result.returncode != 0
    assert time.monotonic() - started < 20


def test_nothing_is_forwarded_when_the_audit_log_breaks(db):
    with subprocess.Popen(
        command(db, ECHO), stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE
    ) as proxy:
        proxy.stdin.write(b"first\n")
        proxy.stdin.flush()
        assert proxy.stdout.readline() == b"first\n"
        with sqlite3.connect(db) as other:
            other.execute("DROP TABLE messages")
        proxy.stdin.write(b"second\n")
        proxy.stdin.flush()
        assert proxy.wait(20) == 70
        assert proxy.stdout.read() == b""
        assert b"no such table" in proxy.stderr.read()


def test_refuses_to_start_without_an_audit_log(tmp_path):
    result = subprocess.run(command(tmp_path, ECHO), input=b"x\n", capture_output=True, timeout=30)
    assert result.returncode == 70
    assert result.stdout == b""


def test_metadata_only_keeps_no_bodies_or_arguments(db):
    subprocess.run(
        command(db, ECHO, "--metadata-only"), input=b'{"id":1,"method":"secret"}\n', timeout=30
    )
    assert query(db, "SELECT count(*), count(body) FROM messages") == [(2, 0)]
    assert "sys.stdin" not in query(db, "SELECT command FROM sessions")[0][0]


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX permissions")
def test_audit_log_is_private(db):
    subprocess.run(command(db, ECHO), input=b"x\n", timeout=30, capture_output=True)
    assert db.stat().st_mode & 0o077 == 0


def test_unknown_server_command(db):
    result = subprocess.run(
        [sys.executable, "-m", "tooltripwire", "--db", str(db), "--", "no-such-program-here"],
        capture_output=True,
        timeout=30,
    )
    assert result.returncode == 127
    assert b"cannot start" in result.stderr
