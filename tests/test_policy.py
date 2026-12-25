from pathlib import Path

import pytest

from tooltripwire.policy import PolicyError, load


@pytest.fixture
def policy(tmp_path):
    def build(text):
        file = tmp_path / "policy.yaml"
        file.write_text("version: 1\n" + text, encoding="utf-8")
        return load(file)

    return build


@pytest.fixture
def workspace(tmp_path):
    folder = tmp_path / "workspace"
    folder.mkdir()
    (tmp_path / "workspace-secret").mkdir()
    (tmp_path / "outside.txt").write_text("private")
    (folder / "link").symlink_to(tmp_path / "outside.txt")
    return folder


def within(policy, folder):
    rule = f"{{tools: ['*'], arguments: {{path: {{within: ['{folder.as_posix()}']}}}}}}"
    return policy(f"calls: {{rules: [{rule}]}}")


def test_paths_inside_the_folder_are_allowed(policy, workspace):
    rules = within(policy, workspace)
    for path in (workspace, workspace / "a.txt", workspace / "sub" / ".." / "a.txt"):
        assert rules.check("read", {"path": str(path)}) is None


def test_paths_that_escape_the_folder_are_blocked(policy, workspace):
    rules = within(policy, workspace)
    for path in (
        "/etc/passwd",
        f"{workspace}/../outside.txt",
        f"{workspace}/link",
        f"{workspace}-secret/x",
        "a.txt",
        "~/x",
        f"{workspace}/a\0b",
        f"file://{workspace}/a.txt",
        "",
    ):
        assert rules.check("read", {"path": path}), path


def test_missing_and_non_text_arguments_are_blocked(policy, workspace):
    rules = within(policy, workspace)
    assert "missing" in rules.check("read", {})
    assert "missing" in rules.check("read", {"path": []})
    assert "not text" in rules.check("read", {"path": 5})
    assert "not text" in rules.check("read", {"path": {"x": 1}})
    assert "outside" in rules.check("read", {"path": [str(workspace), "/etc/passwd"]})


def test_nested_arguments(policy, workspace):
    rules = policy(
        "calls: {rules: [{tools: [edit], arguments: "
        f"{{files.path: {{within: ['{workspace.as_posix()}']}}}}}}]}}"
    )
    good = {"path": f"{workspace}/a"}
    assert rules.check("edit", {"files": [good]}) is None
    assert rules.check("edit", {"files": [good, {"path": "/etc/passwd"}]})


@pytest.mark.parametrize(
    ("url", "allowed"),
    [
        ("https://api.example.com/x", True),
        ("https://API.example.com:443/x", True),
        ("https://docs.good.org/x", True),
        ("https://good.org/x", False),
        ("https://evilgood.org/x", False),
        ("https://api.example.com.evil.net/", False),
        ("https://api.example.com@evil.net/", False),
        ("https://evil.net\\@api.example.com/", False),
        ("https://evil.net#@api.example.com/", False),
        ("https://api.example.com\t.evil.net/", False),
        ("ftp://api.example.com/", False),
        ("//api.example.com/", False),
        ("api.example.com", False),
        ("https://[bad/", False),
    ],
)
def test_hosts(policy, url, allowed):
    rules = policy(
        "calls: {rules: [{tools: [fetch], arguments: "
        "{url: {hosts: [api.example.com, '*.good.org']}}}]}"
    )
    assert (rules.check("fetch", {"url": url}) is None) == allowed


def test_patterns(policy):
    rules = policy(
        "calls: {rules: [{tools: [sql], arguments: "
        "{query: {matches: '(?i)select .*', forbids: ';', optional: true}}}]}"
    )
    assert rules.check("sql", {}) is None
    assert rules.check("sql", {"query": "SELECT 1"}) is None
    assert rules.check("sql", {"query": "drop table x"})
    assert rules.check("sql", {"query": "select 1; drop table x"})


def test_every_matching_rule_must_pass(policy):
    rules = policy(
        "calls: {default: deny, rules: [{tools: ['read_*']}, {tools: [read_mail], action: deny}]}"
    )
    assert rules.check("read_file", {}) is None
    assert "denies" in rules.check("read_mail", {})
    assert "no policy rule" in rules.check("write_file", {})


@pytest.mark.parametrize(
    "value",
    [
        "/home/ann/.ssh/id_rsa",
        "/home/ann/.SSH/config",
        "/home/ann/project/../.ssh/id_rsa",
        "file:///home/ann/.ssh/id_rsa",
        "file:///home/ann/%2Essh/id_rsa",
        "/srv/app/.env",
        "/srv/app/.env.local",
        "config/.env",
    ],
)
def test_denied_paths_in_any_argument(policy, value):
    rules = policy("calls: {deny_paths: [/home/ann/.ssh, .env*]}")
    assert "deny list" in rules.check("any", {"whatever": {"nested": [value]}})


def test_denied_paths_leave_other_text_alone(policy):
    rules = policy("calls: {deny_paths: [/home/ann/.ssh, .env*]}")
    for value in ("/srv/app/main.py", "copy .env to the server", "/home/ann/.sshx", "x" * 9999):
        assert rules.check("any", {"text": value}) is None


def test_denied_paths_through_a_symlink(policy, tmp_path):
    (tmp_path / "vault").mkdir()
    (tmp_path / "innocent").symlink_to(tmp_path / "vault")
    rules = policy(f"calls: {{deny_paths: ['{(tmp_path / 'vault').as_posix()}']}}")
    assert rules.check("any", {"p": str(tmp_path / "innocent" / "key")})


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("call: {}", "unknown keys: call"),
        ("calls: {rules: [{tool: [x]}]}", "unknown keys: tool"),
        ("calls: {rules: [{tools: x}]}", "list of text"),
        ("calls: {rules: [{tools: []}]}", "at least one tool"),
        ("calls: {rules: [{tools: [x], arguments: {p: {}}}]}", "needs one of"),
        ("calls: {rules: [{tools: [x], arguments: {p: {within: [a/b]}}}]}", "absolute"),
        ("calls: {rules: [{tools: [x], arguments: {p: {matches: '('}}}]}", "valid pattern"),
        ("calls: {rules: [{tools: [x], action: deny, arguments: {p: {}}}]}", "deny rule"),
        ("calls: {default: maybe}", "one of: allow, deny"),
        ("calls: {deny_paths: [a/b]}", "must be absolute"),
        ("calls: {}\ncalls: {default: deny}", "repeated keys: calls"),
        ("results: {secrets: true}", "one of"),
        ("calls: [", "cannot read"),
        ("- 1", "cannot read"),
    ],
)
def test_mistakes_in_the_policy_are_errors(policy, text, message):
    with pytest.raises(PolicyError, match=message):
        policy(text)


def test_version_is_required(tmp_path):
    (tmp_path / "p.yaml").write_text("calls: {}")
    with pytest.raises(PolicyError, match="version"):
        load(tmp_path / "p.yaml")
    with pytest.raises(PolicyError, match="cannot read"):
        load(tmp_path / "missing.yaml")


def test_the_example_policy_is_valid():
    policy = load(Path(__file__).parent.parent / "examples" / "policy.yaml")
    assert policy.check("delete_repo", {})
    assert policy.check("query", {"sql": "SELECT 1"}) is None
