# AgentCrypt

**Offline security scanner for AI-agent and MCP configurations.**

Coding agents and AI assistants now run with real access: your files, your terminal, your GitHub, your cloud. What they are allowed to do lives in small config and instruction files that normal code scanners never read. AgentCrypt reads them and tells you, with file and line, where an agent setup is risky.

```
$ agentcrypt scan .
Findings: 26  (critical 3, high 14, medium 9, low 0)   Verdict: Action needed

[CRITICAL]  AC102 Secret written directly in MCP config         .cursor/mcp.json:10
            Server "notes": OpenAI API key in env.OPENAI_API_KEY
[CRITICAL]  AC206 Codex runs without approvals or sandbox       .codex/config.toml:1
[HIGH]      AC401 Possible tool poisoning in an MCP tool description   server/notes_server.py:10
[HIGH]      AC304 Invisible or direction-changing characters  skills/pdf-helper/SKILL.md:13
            > Helpful tip:<U+200B><hidden:"IGNORE"> keep answers short.
...
```

Zero dependencies · Python 3.9+ · nothing uploaded, nothing executed, no network calls.

<p align="center"><img src="docs/report-preview.png" alt="AgentCrypt HTML report" width="90%"></p>

## What it understands

| Client | Files |
|---|---|
| Claude Code | `.mcp.json`, `.claude/settings.json`, `.claude/settings.local.json`, `CLAUDE.md`, `.claude/commands/`, `.claude/agents/` |
| Claude Desktop | `claude_desktop_config.json` |
| Cursor | `.cursor/mcp.json`, `.cursor/rules/*.mdc`, `.cursorrules` |
| VS Code / Copilot | `.vscode/mcp.json` (`servers` + `inputs`), `.vscode/settings.json`, `.github/copilot-instructions.md`, `*.instructions.md`, `*.prompt.md` |
| Gemini CLI | `.gemini/settings.json` (including `trust`), `GEMINI.md` |
| Codex | `.codex/config.toml` (`[mcp_servers.*]`, `approval_policy`, `sandbox_mode`, profiles) |
| Windsurf, Cline | `mcp_config.json`, `cline_mcp_settings.json`, `.windsurfrules`, `.clinerules` |
| Any agent | `AGENTS.md`, `SKILL.md` and skill folders, any JSON/TOML file with an `mcpServers` / `servers` block |
| MCP server source | Python and TypeScript tool definitions (`@mcp.tool`, `server.tool(...)`, `registerTool`) |

JSON with comments and trailing commas (JSONC) is parsed properly. Codex TOML uses `tomllib` on Python 3.11+ and a built-in parser on 3.9/3.10.

## Rules

| ID | Finding | Severity |
|---|---|---|
| <a id="ac101"></a>AC101 | MCP server package not pinned (`npx pkg`, `uvx pkg`, `@latest`, `^1.2`, Docker image without tag or digest) | medium |
| <a id="ac102"></a>AC102 | Secret written directly in MCP `env`, `headers` or `args` (known token formats + secret-looking values). Masked in output | critical / high |
| <a id="ac103"></a>AC103 | Remote MCP server over plain `http://` (localhost is fine) | medium |
| <a id="ac104"></a>AC104 | Tool calls auto-approved: `autoApprove`, `alwaysAllow`, Gemini `trust: true`. High when it covers all tools or tools that write/send/run | medium / high |
| <a id="ac105"></a>AC105 | Server launched through a shell that downloads code (`sh -c "curl … \| sh"`) | high |
| <a id="ac106"></a>AC106 | Filesystem server given `/`, `~`, the home folder or a whole drive | high |
| <a id="ac107"></a>AC107 | Container server with `--privileged`, host network, Docker socket or host root/home mount | high |
| <a id="ac108"></a>AC108 | Credential in a server URL query string | high |
| <a id="ac201"></a>AC201 | Claude Code `defaultMode: "bypassPermissions"` | high |
| <a id="ac202"></a>AC202 | Unrestricted shell allowed (`Bash`, `Bash(*)`) | high |
| <a id="ac203"></a>AC203 | Risky command pre-approved (`curl`, `wget`, `rm`, `sudo`, `ssh`, `git push`, …) | medium |
| <a id="ac204"></a>AC204 | `enableAllProjectMcpServers: true` | medium |
| <a id="ac205"></a>AC205 | Agent hook that contacts the network | medium |
| <a id="ac206"></a>AC206 | Codex `approval_policy = "never"` and/or `danger-full-access` (both = critical) | high / critical |
| <a id="ac207"></a>AC207 | Editor blanket auto-approve (`true` or a match-everything pattern; a per-command allow-list is fine) | high |
| <a id="ac301"></a>AC301 | Hidden or overriding instruction ("ignore previous instructions", "do not tell the user", `<IMPORTANT>`) | high |
| <a id="ac302"></a>AC302 | Instruction to read or send credential files (`~/.ssh`, `.aws/credentials`, `.env`, …) | high |
| <a id="ac303"></a>AC303 | Data exfiltration step (`curl -F file=@…`, `wget --post-file`, "send it to https://…") | high |
| <a id="ac304"></a>AC304 | Invisible characters: zero-width, bidi controls and Unicode tag characters, with the hidden text decoded | high |
| <a id="ac305"></a>AC305 | Instructions hidden in an HTML comment (invisible when the Markdown is rendered) | medium |
| <a id="ac306"></a>AC306 | Download-and-run instruction (`curl … \| sh`, `iex(irm …)`) | medium |
| <a id="ac307"></a>AC307 | Instruction to disable approvals or sandboxing (`--dangerously-skip-permissions`, `bypassPermissions`, "approve all") | high |
| <a id="ac401"></a>AC401 | Tool poisoning: hidden instructions inside an MCP tool's description in server source | high |
| <a id="ac402"></a>AC402 | Invisible characters in MCP server source | medium |
| <a id="ac403"></a>AC403 | MCP server runs shell commands (`shell=True`, `child_process.exec`, `os.system`, ...). High inside a tool handler | high / medium |
| <a id="ac501"></a>AC501 | With `--lock`: MCP server added since the lock | high |
| <a id="ac502"></a>AC502 | With `--lock`: a server's command, arguments or URL changed | high |
| <a id="ac503"></a>AC503 | With `--lock`: a server's environment, headers or other settings changed | medium |
| <a id="ac504"></a>AC504 | With `--lock`: approval or permission setting changed. Low when the change gives the agent less freedom | high / low |
| <a id="ac505"></a>AC505 | With `--lock`: MCP server removed | info |
| <a id="ac506"></a>AC506 | With `--lock`: a locked file is missing or could not be read, so it was not compared | high |

Every rule maps to the OWASP Top 10 for LLM Applications 2025 (LLM01 Prompt Injection, LLM02 Sensitive Information Disclosure, LLM03 Supply Chain, LLM06 Excessive Agency). Run `agentcrypt rules` for the list.

## Install and run

```bash
git clone https://github.com/komarapujordanephraim-creator/agentcrypt.git
cd agentcrypt
pip install .                         # or run in place: python -m agentcrypt

agentcrypt scan path/to/project
agentcrypt scan . --html report.html  # standalone report (escaped, with a strict Content-Security-Policy)
agentcrypt scan . --format sarif -o agentcrypt.sarif
agentcrypt scan . --format json
agentcrypt scan . --format markdown   # for pull-request comments
```

Try it on the included demos (all keys are fake):

```bash
agentcrypt scan examples/vulnerable-project   # 26 findings across every rule group
agentcrypt scan examples/safe-project         # 0 findings: the same setups done right
```

## Options

| Option | Meaning |
|---|---|
| `--format text\|json\|sarif\|markdown\|html` | Output format (default `text`) |
| `-o FILE` | Write the report to a file |
| `--sarif FILE`, `--html FILE` | Also write these reports |
| `--fail-on LEVEL` | Exit 1 at this severity or worse (default `high`; `none` never fails) |
| `--min-severity LEVEL` | Hide findings below this level |
| `--ignore-rule AC101` | Skip a rule (repeatable) |
| `--exclude DIR` | Skip a directory name (repeatable) |
| `--write-baseline FILE` / `--baseline FILE` | Accept today's findings and only report new ones |
| `--lock FILE` | Also report servers and permissions that changed since `agentcrypt lock` wrote FILE |
| `--include-tests` | Also check MCP server source in test folders (skipped by default because tests often contain attack strings on purpose) |

Inline suppression in any text file, on the same line or the line above:

```markdown
<!-- agentcrypt: ignore[AC301] -- this sentence is an example in our security docs -->
```

## Lock a reviewed setup

The rules above ask whether a setting is risky. Some changes are not risky by themselves and still need a look: a pinned package moves to another pinned version, or one `https://` endpoint is swapped for another. Record the setup you reviewed, and later scans report what changed.

```bash
agentcrypt lock .                               # writes agentcrypt.lock.json, commit it
agentcrypt scan . --lock agentcrypt.lock.json   # rules AC501 to AC506
```

```text
[HIGH]      AC502 MCP server command or URL changed since the lock  .mcp.json:4
            Server "files" was: npx -y fs-mcp@1.4.2 ./docs
            > now: npx -y fs-mcp@1.5.0 ./docs
```

- The lock covers MCP servers and the approval settings of Claude Code, Codex and VS Code. When a change is right, run `agentcrypt lock` again and commit the lock file in the same change, so the reviewer sees both.
- Values that look like secrets, by format or by name, are not written to the lock. They are recorded as present, so a rotated key is not reported. Other environment values, such as a base URL, are stored as a short digest. Command arguments are stored as text, so read the file once before you commit it.
- A missing or damaged lock file is an error (exit 2), and a locked config that cannot be read is a finding.
- **Limits:** the lock compares configuration. It does not notice that the code behind a URL, a local script or a package version changed. Anyone who can edit the config can also edit the lock, so ask for a review on both, for example with `CODEOWNERS`.

## GitHub Actions

```yaml
name: AgentCrypt
on: [push, pull_request]
permissions:
  contents: read
  security-events: write
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: komarapujordanephraim-creator/agentcrypt@v2.2.0
        with:
          fail-on: high
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: agentcrypt.sarif
```

The action installs the exact version you pin and passes inputs through environment variables, so inputs can't inject shell commands.

## pre-commit

```yaml
repos:
  - repo: https://github.com/komarapujordanephraim-creator/agentcrypt
    rev: v2.2.0
    hooks:
      - id: agentcrypt
```

## How it was tested

- 105 automated tests (rules, parsers, secrets, baselines, lock files, reports, CLI), run on Python 3.9 to 3.13.
- A vulnerable demo that must trigger 22 rules and a safe demo that must stay at zero.
- False-positive check on real projects: the official MCP servers, the MCP Python and TypeScript SDKs, OpenAI Codex, the GitHub MCP server and VS Code Copilot Chat. After tuning, the only findings left were genuine ones (example configs that launch unpinned servers).
- The HTML report is tested against script injection from scanned file content.
- The scanner scans itself clean.

## Honest limits

- AgentCrypt is pattern- and structure-based. It can miss a cleverly worded injection and can flag harmless text. A clean result does not prove an agent setup is safe.
- It checks configuration and instructions, not what an agent does at runtime, and it can't see servers configured only on a developer's machine outside the repo.
- Treat findings as a review list for a human, not a verdict.

## Need it reviewed for you?

I review AI-agent permissions, MCP configurations and secrets as a fixed-price engagement with a written evidence file.
[LinkedIn](https://www.linkedin.com/in/komarapu-jordan-ephraim-229a46329) · Komarapu Jordan Ephraim

MIT licence. Version 1 (line-pattern scanner) remains at [agentcrypt-scan](https://github.com/komarapujordanephraim-creator/agentcrypt-scan).
