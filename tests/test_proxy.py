"""The proxy as a real process, with tiny scripts in place of an MCP server."""

import json
import os
import signal
import sqlite3
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor

import pytest

ECHO = "import sys\nfor l in sys.stdin.buffer: sys.stdout.buffer.write(l); sys.stdout.flush()"


def note(text):
    return json.dumps({"method": "note", "params": {"text": text}}).encode() + b"\n"


def command(home, script, *options):
    proxy = [sys.executable, "-m", "tooltripwire", "--home", str(home), *options]
    return [*proxy, "--", sys.executable, "-c", script]


def query(home, sql):
    return sqlite3.connect(home / "state.db").execute(sql).fetchall()


@pytest.fixture
def home(tmp_path):
    return tmp_path / "home"


def test_valid_messages_pass_unchanged_and_noise_is_dropped(home):
    good = [note("a" * 300_000), b'{"method" : "x"}\r\n', note("żółw 🐢"), b'{"method":"end"}']
    sent = good[0] + b"not json\n\n\xff\xfe\n" + good[1] + b"[" * 100_000 + b"\n" + good[2]
    result = subprocess.run(
        command(home, ECHO), input=sent + good[3], capture_output=True, timeout=30
    )
    assert result.stdout == b"".join(good)
    assert result.returncode == 0
    verdicts = dict(query(home, "SELECT verdict, count(*) FROM messages GROUP BY verdict"))
    assert verdicts == {"allow": 8, "block": 4}


def test_exit_code_last_output_and_stderr_are_kept(home):
    script = (
        "import sys; print('{\"method\":\"bye\"}'); print('oops', file=sys.stderr); sys.exit(7)"
    )
    with subprocess.Popen(
        command(home, script),
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    ) as proxy:
        # stdin stays open: the proxy must exit because the server did.
        assert proxy.wait(20) == 7
        assert proxy.stdout.read().strip() == b'{"method":"bye"}'
        assert proxy.stderr.read().strip() == b"oops"


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX signals")
def test_terminating_the_proxy_stops_the_server(home):
    script = 'import os, time; print(\'{"method":"%d"}\' % os.getpid(), flush=True); time.sleep(60)'
    with subprocess.Popen(
        command(home, script), stdin=subprocess.PIPE, stdout=subprocess.PIPE
    ) as proxy:
        pid = json.loads(proxy.stdout.readline())["method"]
        proxy.send_signal(signal.SIGTERM)
        assert proxy.wait(20) == 128 + signal.SIGTERM
        assert subprocess.run(["kill", "-0", pid], capture_output=True).returncode != 0


def test_server_that_ignores_closed_stdin_is_stopped(home):
    started = time.monotonic()
    result = subprocess.run(
        command(home, "import time; time.sleep(60)"), input=b"", capture_output=True, timeout=30
    )
    assert result.returncode != 0
    assert time.monotonic() - started < 20


def test_nothing_is_forwarded_when_the_log_breaks(home):
    with subprocess.Popen(
        command(home, ECHO), stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE
    ) as proxy:
        proxy.stdin.write(note("first"))
        proxy.stdin.flush()
        assert proxy.stdout.readline() == note("first")
        with sqlite3.connect(home / "state.db") as other:
            other.execute("DROP TABLE messages")
        proxy.stdin.write(note("second"))
        proxy.stdin.flush()
        assert proxy.wait(20) == 70
        assert proxy.stdout.read() == b""
        assert b"no such table" in proxy.stderr.read()


def test_does_not_start_with_a_bad_policy_or_log(home, tmp_path):
    bad = tmp_path / "bad.yaml"
    bad.write_text("version: 1\nrulez: []")
    first = subprocess.run(
        command(home, ECHO, "--policy", str(bad)), input=note("x"), capture_output=True, timeout=30
    )
    (home / "state.db").mkdir(parents=True)
    second = subprocess.run(command(home, ECHO), input=note("x"), capture_output=True, timeout=30)
    for result in (first, second):
        assert (result.returncode, result.stdout) == (70, b"")
        assert result.stderr.startswith(b"tooltripwire: ")


def test_metadata_only_keeps_no_bodies_or_arguments(home):
    subprocess.run(command(home, ECHO, "--metadata-only"), input=note("secret"), timeout=30)
    assert query(home, "SELECT count(*), count(body) FROM messages") == [(2, 0)]
    assert "sys.stdin" not in query(home, "SELECT command FROM sessions")[0][0]


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX permissions")
def test_state_is_private(home):
    subprocess.run(command(home, ECHO), input=note("x"), timeout=30, capture_output=True)
    assert (home / "state.db").stat().st_mode & 0o077 == 0


def test_unknown_server_command(home):
    result = subprocess.run(
        [sys.executable, "-m", "tooltripwire", "--home", str(home), "--", "no-such-program"],
        capture_output=True,
        timeout=30,
    )
    assert result.returncode == 127
    assert b"cannot start" in result.stderr


def test_many_proxies_can_start_together(home):
    """Clients start all their servers at once, so creating the database must not race."""

    def start(_):
        return subprocess.run(command(home, ECHO), input=note("x"), capture_output=True, timeout=60)

    with ThreadPoolExecutor(8) as pool:
        for result in pool.map(start, range(16)):
            assert (result.returncode, result.stderr) == (0, b"")
    assert query(home, "SELECT count(*) FROM messages") == [(32,)]


@pytest.mark.parametrize("name", ["review", "forget"])
def test_approvals_cannot_be_piped_in(home, name):
    result = subprocess.run(
        [sys.executable, "-m", "tooltripwire", name, "--home", str(home)],
        input=b"y\n" * 9,
        capture_output=True,
        timeout=30,
    )
    assert result.returncode == 70
    assert b"run by a person" in result.stderr


@pytest.mark.skipif(sys.platform != "win32", reason="command scripts are a Windows feature")
def test_a_server_behind_a_command_script(home, tmp_path):
    """npx is npx.cmd on Windows, which starts the real server as its own child."""
    (tmp_path / "wrapper.cmd").write_text(f'@"{sys.executable}" %*\n')
    server = tmp_path / "server.py"
    server.write_text(
        'import os, time\nprint(\'{"method":"%d"}\' % os.getpid(), flush=True)\ntime.sleep(60)'
    )
    path = f"{tmp_path}{os.pathsep}{os.environ['PATH']}"
    result = subprocess.run(
        [
            *(sys.executable, "-m", "tooltripwire", "--home", str(home)),
            *("--", "wrapper", str(server)),
        ],
        input=b"",
        capture_output=True,
        timeout=40,
        env={**os.environ, "PATH": path},
    )
    pid = json.loads(result.stdout)["method"]
    running = subprocess.run(["tasklist", "/FI", f"PID eq {pid}"], capture_output=True).stdout
    assert pid.encode() not in running
