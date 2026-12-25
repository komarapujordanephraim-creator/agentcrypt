import copy
import json

import pytest

from agentcrypt import lock, report
from agentcrypt.cli import main
from agentcrypt.scanner import scan

TOKEN = "ghp_" + "a1B2c3D4e5" * 4
BASE = {"mcpServers": {
    "files": {"command": "npx", "args": ["-y", "fs-mcp@1.4.2", "./docs"], "env": {"LOG": "info"}},
    "search": {"url": "https://search.example.com/mcp", "headers": {"Authorization": "Bearer ${env:SEARCH_TOKEN}"}},
}}


@pytest.fixture
def project(tmp_path):
    def put(data, rel=".mcp.json"):
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(data if isinstance(data, str) else json.dumps(data, indent=2), encoding="utf-8")

    def drift():
        res = scan(str(tmp_path), lock_file=str(tmp_path / "agentcrypt.lock.json"))
        return [(f.rule_id, f.severity, f.server) for f in res.findings if f.category == "drift"]

    def write_lock():
        assert main(["lock", str(tmp_path), "-o", str(tmp_path / "agentcrypt.lock.json")]) == 0
    put(BASE)
    return type("P", (), dict(put=staticmethod(put), drift=staticmethod(drift), lock=staticmethod(write_lock), path=tmp_path))


def changed(fn):
    data = copy.deepcopy(BASE)
    fn(data["mcpServers"])
    return data


def test_unchanged_project_has_no_drift(project):
    project.lock()
    assert project.drift() == []
    # formatting, comments and key order are not changes
    project.put("// reviewed\n" + json.dumps({"mcpServers": dict(reversed(list(BASE["mcpServers"].items())))}))
    assert project.drift() == []


@pytest.mark.parametrize("fn, want", [
    (lambda s: s["files"]["args"].__setitem__(1, "fs-mcp@1.5.0"), ("AC502", "high", "files")),
    (lambda s: s["files"]["args"].__setitem__(2, "."), ("AC502", "high", "files")),
    (lambda s: s["search"].__setitem__("url", "https://search.example.net/mcp"), ("AC502", "high", "search")),
    (lambda s: s.__setitem__("new", {"url": "https://new.example.com/mcp"}), ("AC501", "high", "new")),
    (lambda s: s.pop("search"), ("AC505", "info", "search")),
    (lambda s: s["files"]["env"].__setitem__("LOG", "debug"), ("AC503", "medium", "files")),
    (lambda s: s["files"]["env"].__setitem__("API_BASE_URL", "https://proxy.example.net"), ("AC503", "medium", "files")),
    (lambda s: s["search"].__setitem__("headers", {"Authorization": "Bearer ${env:ADMIN_TOKEN}"}), ("AC503", "medium", "search")),
    (lambda s: s["files"].__setitem__("cwd", "/srv"), ("AC503", "medium", "files")),
    (lambda s: s["files"].__setitem__("autoApprove", ["read_file"]), ("AC504", "high", "files")),
    (lambda s: s["files"].__setitem__("disabled", True), ("AC504", "low", "files")),
])
def test_each_kind_of_change_is_reported_once(project, fn, want):
    project.lock()
    project.put(changed(fn))
    assert project.drift() == [want]


def test_swaps_the_other_rules_cannot_see(project):
    """A pinned version for another pinned version, one https address for another."""
    project.lock()

    def swap(s):
        s["files"]["args"][1] = "fs-mcp@1.4.3"
        s["search"]["url"] = "https://search.example.org/mcp"
    project.put(changed(swap))
    assert scan(str(project.path)).findings == []
    assert [d[0] for d in project.drift()] == ["AC502", "AC502"]


def test_auto_approval_direction(project):
    project.put(changed(lambda s: s["files"].__setitem__("autoApprove", ["a", "b"])))
    project.lock()
    project.put(changed(lambda s: s["files"].__setitem__("autoApprove", ["b", "a"])))
    assert project.drift() == []
    project.put(changed(lambda s: s["files"].__setitem__("autoApprove", ["a"])))
    assert project.drift() == [("AC504", "low", "files")]
    project.put(changed(lambda s: s["files"].__setitem__("autoApprove", True)))
    assert project.drift() == [("AC504", "high", "files")]


@pytest.mark.parametrize("before, after, want", [
    ({"allow": ["Read"]}, {"allow": ["Read", "Bash(npm test:*)"]}, ["high"]),
    ({"deny": ["Read(.env)"]}, {"deny": []}, ["high"]),
    ({"allow": ["Read", "Edit"]}, {"allow": ["Read"]}, ["low"]),
    ({"allow": ["Read"]}, {"allow": ["Read"], "deny": ["Bash"]}, ["low"]),
    ({"defaultMode": "bypassPermissions"}, {"defaultMode": "default"}, ["low", "low"]),
    ({"defaultMode": "default"}, {"defaultMode": "bypassPermissions"}, ["high", "low"]),
])
def test_claude_permissions(project, before, after, want):
    project.put({"permissions": before}, ".claude/settings.json")
    project.lock()
    project.put({"permissions": after}, ".claude/settings.json")
    assert [d[1] for d in project.drift()] == want


def test_codex_and_vscode_permissions(project):
    project.put('approval_policy = "on-request"\n', ".codex/config.toml")
    project.put({"chat.tools.terminal.autoApprove": {"rm": False}}, ".vscode/settings.json")
    project.lock()
    project.put('approval_policy = "never"\n', ".codex/config.toml")
    project.put({"chat.tools.terminal.autoApprove": {}}, ".vscode/settings.json")
    assert [d[:2] for d in project.drift()].count(("AC504", "high")) == 2


@pytest.mark.parametrize("content", ["{ broken", None])
def test_locked_file_that_cannot_be_read_is_not_clean(project, content):
    project.lock()
    if content is None:
        (project.path / ".mcp.json").unlink()
    else:
        project.put(content)
    assert project.drift() == [("AC506", "high", "")]


def test_emptied_file_reports_removed_servers(project):
    project.lock()
    project.put({"mcpServers": {}})
    assert [d[0] for d in project.drift()] == ["AC505", "AC505"]


def test_secrets_never_reach_the_lock(project):
    short = "hunter2x"
    project.put({"mcpServers": {
        "a": {"command": "npx", "args": ["x@1.0.0", "--api-key", short, "--token=" + short, TOKEN, "DB_PASSWORD=" + short],
              "env": {"GITHUB_TOKEN": TOKEN, "DB_PASSWORD": short, "URL": "postgres://u:" + short + "@db/x"}},
        "b": {"url": "https://u:" + short + "@h.example.com/s/" + "Zx9Qw8Er7Ty6Ui5Op4" + "/mcp?api_key=" + short,
              "headers": {"X-Api-Key": short, "Authorization": "Bearer " + TOKEN}},
        "c": {"command": "sh", "args": ["-c", "TOKEN=" + short + " run --header 'Authorization: " + TOKEN + "'"]},
        "d": {"command": "run --password=" + short, "args": ["go"], "bearer_token": short},
    }})
    project.put({"hooks": {"Stop": [{"hooks": [{"type": "command", "command": "curl -H token=" + short + " https://h.example.com"}]}]}},
                ".claude/settings.json")
    project.lock()
    written = (project.path / "agentcrypt.lock.json").read_text(encoding="utf-8")
    for secret in (short, TOKEN, "Zx9Qw8Er7Ty6Ui5Op4"):
        assert secret not in written
    assert lock._digest(short) not in written      # a digest of a short secret could be guessed
    assert project.drift() == []
    shown = report.to_json(scan(str(project.path), lock_file=str(project.path / "agentcrypt.lock.json")))
    assert short not in json.dumps([f for f in json.loads(shown)["findings"] if f["category"] == "drift"])


def test_codex_token_variable_name_is_compared(project):
    project.put('[mcp_servers.gh]\nurl = "https://gh.example.com/mcp"\nbearer_token_env_var = "GH_READ"\n', ".codex/config.toml")
    project.lock()
    project.put('[mcp_servers.gh]\nurl = "https://gh.example.com/mcp"\nbearer_token_env_var = "GH_ADMIN"\n', ".codex/config.toml")
    assert project.drift() == [("AC503", "medium", "gh")]


@pytest.mark.parametrize("content", [None, "", "[]", '{"tool": "agentcrypt", "lock_version": 99, "files": {}}',
                                     '{"tool": "agentcrypt", "lock_version": 1, "files": {".mcp.json": {}}}'])
def test_unusable_lock_is_an_error_not_a_pass(project, content, capsys):
    p = project.path / "agentcrypt.lock.json"
    if content is not None:
        p.write_text(content, encoding="utf-8")
    assert main(["scan", str(project.path), "--lock", str(p), "--fail-on", "none"]) == 2
    assert "lock" in capsys.readouterr().err


def test_malformed_url_does_not_stop_the_scan(project):
    project.put({"mcpServers": {"a": {"url": "https://[bad"}, "b": {"url": "http://plain.example.com/mcp"}}})
    assert [f.rule_id for f in scan(str(project.path)).findings] == ["AC103"]
    project.lock()
    assert project.drift() == []


@pytest.mark.parametrize("settings", [{"permissions": {"allow": True}}, {"hooks": {"Stop": [{"hooks": True}]}}, {"hooks": True}, []])
def test_wrong_types_do_not_stop_the_scan(project, settings):
    project.put(settings, ".claude/settings.json")
    project.lock()
    assert project.drift() == []


def test_no_lock_is_written_when_a_config_is_broken(project, capsys):
    project.put("{ broken", ".cursor/mcp.json")
    assert main(["lock", str(project.path), "-o", str(project.path / "l.json")]) == 2
    assert not (project.path / "l.json").exists()


def test_cli_exit_codes_and_reports(project, capsys):
    project.lock()
    args = ["scan", str(project.path), "--lock", str(project.path / "agentcrypt.lock.json")]
    assert main(args) == 0
    assert "no changes" in capsys.readouterr().out
    project.put(changed(lambda s: s["files"]["args"].__setitem__(1, "fs-mcp@1.5.0")))
    assert main(args) == 1
    out = capsys.readouterr().out
    assert "1 change(s)" in out and "fs-mcp@1.4.2" in out and "fs-mcp@1.5.0" in out
    for fmt in ("sarif", "markdown", "html"):
        main(args + ["--format", fmt])
        assert "AC502" in capsys.readouterr().out
    assert main(args + ["--ignore-rule", "AC502"]) == 0
