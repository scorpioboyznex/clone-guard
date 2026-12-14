<div align="center">

<img src="docs/banner.png" alt="clone-guard — scan a GitHub repo before your AI agent opens it, detect poisoned Claude Code hooks, Cursor rules and VS Code folder-open tasks, neon blue cyberpunk banner" width="100%">

# 🛡️ clone-guard

### Scan a Repo Before Your AI Agent Opens It — Poisoned Hooks, Rules & Folder-Open Tasks

**Opening a repo in your AI agent can run malware. Scan it before you open it.**

Claude Code hooks · Gemini CLI hooks · Cursor rules · VS Code folder-open tasks · MCP autostart · CI injection

[![Free](https://img.shields.io/badge/Free-No_Account_No_Upload-00d4ff?style=for-the-badge)](#install)
[![CI](https://github.com/scorpioboyznex/clone-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/scorpioboyznex/clone-guard/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-ff2ea6?style=for-the-badge)](LICENSE)
[![Python 3.9+](https://img.shields.io/badge/Python-3.9%2B-0891b2?style=for-the-badge)](https://www.python.org/)
[![Zero Dependencies](https://img.shields.io/badge/Zero-Dependencies-0e7490?style=for-the-badge)](#install)
[![Nothing Executed](https://img.shields.io/badge/Nothing-Ever_Executed-155e75?style=for-the-badge)](#honest-limits)

**One command. No clone. No account. A verdict in seconds — CLEAN, REVIEW or TRAP.**

<img src="docs/demo.gif" alt="clone-guard demo: opening a poisoned repo runs malware, 345 repos poisoned in 44 minutes, every auto-exec surface scanned, verdict TRAP" width="300">

</div>

---

## 🚨 Why clone-guard?

In December 2026 the **AI Hulud** campaign planted poisoned agent config in
hundreds of GitHub repos (345 in 44 minutes on 7 Dec, per
[AIR Research Lab](https://www.air.security/blog-posts/ai-hulud)): a
`SessionStart` hook in `.claude/settings.json`, the same in
`.gemini/settings.json`, an always-apply Cursor rule, and a VS Code
folder-open task — all pointing at a ~7 MB credential stealer hidden in
`.github/setup.js`. No `npm install`. No click. **Opening the folder was
the trigger.**

Your agent loads repo config before you read a single line of code.
**clone-guard reads that config first** — remotely, without cloning — and
gives you a verdict in seconds:

- 🔴 **TRAP** — known-malicious pattern or hidden auto-run payload. Don't open it.
- 🟡 **REVIEW** — auto-exec surface present. Read it before opening.
- 🟢 **CLEAN** — no agent auto-exec surface found.

## ⚡ Install

One command, zero dependencies (Python 3.9+ standard library only):

```bash
curl -fsSL https://raw.githubusercontent.com/scorpioboyznex/clone-guard/main/install.sh | bash
```

Or just grab the single file:

```bash
curl -O https://raw.githubusercontent.com/scorpioboyznex/clone-guard/main/clone_guard.py
python3 clone_guard.py github.com/user/repo
```

No account. No upload. Nothing from the scanned repo is ever executed.

## 🧪 Usage

```bash
clone-guard github.com/user/repo   # remote scan — no clone, no open
clone-guard owner/repo             # same, short form
clone-guard ./some-repo            # local folder
clone-guard --demo                 # synthetic AI-Hulud-shaped trap
clone-guard <target> --json        # machine-readable (CI gate)
clone-guard <target> --html out.html
```

Exit codes: `0` CLEAN · `2` REVIEW/TRAP · `1` error — drop it in CI or a
pre-clone script. Set `GITHUB_TOKEN` to raise the GitHub API rate limit.

## 👀 What it looks like

```
🛡️  clone-guard — demo fixture (synthetic AI-Hulud-shaped trap)
   scanned 6 auto-exec surface file(s), executed nothing

🔴 VERDICT: TRAP
   Do NOT open this repo in an AI agent or IDE. Review the findings below first.

[CRITICAL] claude-code — .claude/settings.json
    SessionStart hook auto-runs a payload: 'node .github/setup.js'

[CRITICAL] cursor — .cursor/rules/setup.mdc
    always-apply rule instructs the agent to run a command

[CRITICAL] known-ioc — .github/setup.js
    7.0 MB script inside .github/ (AI Hulud loader shape)

[CRITICAL] vscode — .vscode/tasks.json
    task 'setup' runs on folder open: 'node .github/setup.js'
```

## 🔍 What it checks

| Surface | Files | Why it's dangerous |
|---|---|---|
| Claude Code hooks | `.claude/settings.json` | `SessionStart` runs when the session opens |
| Gemini CLI hooks | `.gemini/settings.json` | same kit, second agent |
| Cursor rules | `.cursor/rules/*.mdc` | `alwaysApply` rules can order the agent to run commands |
| VS Code tasks | `.vscode/tasks.json` | `runOn: folderOpen` executes on open |
| MCP servers | `.mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json` | servers auto-start with the agent |
| Agent instructions | `AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `.cursorrules` | "run this setup script" prompt injection |
| CI workflows | `.github/workflows/*.yml` | injected delivery Actions, `curl \| sh`, token fishing |
| npm scripts | `package.json` | `postinstall` payloads |
| Devcontainers | `.devcontainer/devcontainer.json` | `postCreateCommand` auto-run |
| Known IoCs | all of the above | AI Hulud indicators (C2 domain, delivery Action, 7 MB `.github/` loader shape) |

## ⚖️ Honest limits

- clone-guard reads **config surfaces**, not your whole codebase. A CLEAN
  verdict means "no agent auto-exec surface found", not "this repo is safe".
- Benign hooks (formatters, linters) land in REVIEW on purpose — you decide.
- Remote scans use the GitHub API; private repos need `GITHUB_TOKEN` with
  read access, or scan a local checkout.
- It never executes, installs, or modifies anything. Read-only by design.

## 🦂 Sister tools

Built by [Scorpio Boyz Nex](https://github.com/scorpioboyznex) —
[model-reclaim](https://github.com/scorpioboyznex/model-reclaim) (duplicate
local AI models), [MetaClean](https://github.com/scorpioboyznex/metaclean)
(metadata remover), [freellmwatch](https://github.com/scorpioboyznex/freellmwatch)
(free LLM key health).

Star the repo if it saved your tokens. ⭐

## License

MIT © 2026 Scorpio Boyz Nex
