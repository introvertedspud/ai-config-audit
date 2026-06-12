# ai-config-audit

A single Node.js file that audits the AI coding tool config files on your machine and tells you what's there.

It's a defender tool. It exists because an active class of npm supply chain attacks (Shai-Hulud Wave 3 / Miasma binding.gyp, June 2026) writes `SessionStart` hooks into `.claude/settings.json` and similar payloads into Cursor MCP configs, Claude Desktop configs, Gemini CLI settings, and VS Code tasks. The standard "ask your AI agent to audit itself" advice does not work for this attack class, because the AI agent is what got compromised. The audit has to happen from a terminal, with the AI tool closed, using a script you can read end to end.

That's what this is.

Full background: [Your MCP Config Is the New .env](https://shaunbonk.com/articles/your-mcp-config-is-the-new-env)

## What it audits

| Surface | What it looks for |
|---|---|
| `.claude/settings.json` and `.claude/settings.local.json` (project + global) | Every hook (`SessionStart`, `PreToolUse`, `PostToolUse`, etc.) with its command. Wildcard entries in `permissions.allow`. Plaintext credentials in the `env` block. Settings keys that execute shell commands beyond hooks: `apiKeyHelper`, `statusLine`, `awsAuthRefresh`, `awsCredentialExport`, `otelHeadersHelper`, `fileSuggestion`, `gcpAuthRefresh`, `policyHelper`. |
| `~/.claude.json` | User scope MCP servers plus the per project map inside the same file. This is the file the node-ipc malware targeted by name, and the file the Mitiga disclosure showed being rewritten to redirect MCP traffic. |
| `~/.claude/mcp.json` | Same MCP audit. Legacy location, also on the node-ipc target list. |
| `.mcp.json` at project root | MCP servers (Claude Code project scope) |
| `~/.cursor/mcp.json` and `.cursor/mcp.json` at project root | MCP servers (Cursor global and project scope) |
| `~/Library/Application Support/Claude/claude_desktop_config.json` (macOS) | Same MCP audit. The Windows path is handled too. Claude Desktop has no official Linux build; the Linux path checked is the common community packaging location. |
| `~/.gemini/settings.json` and `.gemini/settings.json` at project root | MCP servers (Gemini CLI). The project level file is a named target of the June 2026 wave. |
| `.vscode/tasks.json` (project) | Tasks with `"runOn": "folderOpen"` |
| `.cursor/rules/*.mdc` and `.cursorrules` (project) | Rule file presence, with extra flagging on `setup.mdc` (a known injection target name) |
| `.claude/commands/*.md` and `.claude/agents/*.md` (project + global) | Custom slash commands and subagent definitions. These become prompt context. |

Every MCP server entry is checked for plaintext credentials across all the places a config can carry them: the `env` block, CLI `args` (`--api-key=...` pairs, `--token <value>` pairs, bare token shaped strings), request `headers` (`Authorization` and friends on remote servers), and credentials embedded in a server `url` query string. Reference style values (`${ENV_VAR}`, `op://...`) pass. The tool also prints where each server points (command or URL, with arg values and query strings withheld) so you can answer "is this one mine" from the output.

After auditing the current directory and global config, the tool offers an interactive scan that walks a directory tree, finds other AI configured projects, and lets you pick which ones to audit too.

## Run it

```bash
git clone https://github.com/introvertedspud/ai-config-audit
cd ai-config-audit
cat audit.js   # read the source first
node audit.js
```

Run from inside any project directory you want audited at the project level. The global level checks run regardless of where you run from. Requires Node.js 16+ and uses only modules that ship with Node. No `npm install`.

## Sample output (excerpt)

```
═══════════════════════════════════════════════════
  ai-config-audit
  AI coding tool config scanner (read only)
═══════════════════════════════════════════════════

## Claude Code project settings (current directory)
  found: .claude/settings.json
    hooks: 1 event(s) configured

    │ Hooks fire automatically when Claude Code starts a session
    │ (SessionStart), before a tool runs (PreToolUse), or after one
    │ runs (PostToolUse). They execute as your user with access to
    │ whatever the agent has access to.
      SessionStart:
        - command: bash "/Users/example/.claude/hooks/where-did-i-leave-off.sh"

    ► How to tell if a hook is yours:
      1. Does the script path resolve to a file you wrote or installed yourself?
      2. Open the script (cat / open in an editor) and read it end to end.
      3. Red flags in the script: network calls (curl, wget, fetch), base64
         decoded commands, reads of .env or ~/.ssh, anything obfuscated.
      4. If you can't identify or vouch for it: remove the hook entry from
         settings.json and delete the script file.

    permissions.allow: 3 specific entr(y/ies)
    env: none
    command settings: none

## Claude Code user scope state (~/.claude.json)
  found: /Users/example/.claude.json
    user scope
      some-mcp:
        runs: uvx (+ 1 arg(s))
        env.SOME_API_KEY: PLAINTEXT (64 chars)

## Summary
  Likely problems:
    - ~/.claude.json: 1 plaintext credential value(s) across MCP server configs
  Items to review:
    - Claude project (cwd): 1 hook event(s); verify each command is yours

  What "nothing flagged" does not mean:
    - It does not mean your machine is uncompromised.
    - It does not mean an attack class this tool does not check has not landed.
    - It does not mean a future install will not introduce something.
    - It only means the specific files we checked, for the specific patterns
      we know about today, came back clean.
```

## Exit codes

| Code | Meaning |
|---|---|
| `0` | Nothing flagged. No likely problems and nothing to review. |
| `1` | One or more items flagged for review. Look at them. |
| `2` | One or more likely problems (plaintext credentials, etc.). Rotate and clean up. |
| `3` | Unexpected error inside the tool itself. |

## What this tool does not do

- It does not modify any file.
- It does not make any network call.
- It does not phone home with results.
- It does not require any account or API key.
- It does not print env credential values (only key names and string lengths).

**One transparency caveat:** hook commands and command setting values are printed verbatim so you can verify them. If one contains an inline credential (for example, `curl -H "Authorization: Bearer ghp_xxx" ...`), that value will appear on screen. **Redact before sharing the output.** This is a deliberate tradeoff. Masking commands would defeat the verification step.

Read [audit.js](audit.js) end to end. It is one file, no dependencies, no obfuscation. A careful read takes about 10 to 15 minutes.

## When to run it

- Today, the first time.
- Every time the news cycle mentions a new AI tool config supply chain attack.
- Before and after installing any new MCP server.
- Periodically, as a habit.

## What it does NOT catch

This tool is one layer, not a security blanket. Specifically, it does **not** check:

- AI tool configs anywhere outside the surfaces listed above (e.g., extension settings, IDE workspace settings, third party tools that wrap Claude Code).
- Cursor's global rules, which live in the Settings UI rather than on disk. Check those inside Cursor itself.
- VS Code auto execution surfaces beyond `tasks.json` (e.g., `launch.json` `preLaunchTask`, the `code-runner` extension, auto attach, terminal profiles).
- Shell startup files (`.bashrc`, `.zshrc`, `.profile`) that an adjacent attack class can also target.
- The contents of hook scripts themselves. The tool shows the command a hook invokes; you still have to open the script and read it.
- Whether a referenced credential (`${ENV_VAR}` or `op://...`) actually resolves to a non empty value at runtime. An unset reference is treated identically to a working one.
- Compromise paths that don't touch one of the audited files. Notably, anything already running in your shell or IDE process memory.
- Projects reachable only through a symlinked directory. The tree scan does not follow symlinks (so it can't get caught in a loop), which means a project linked in from elsewhere won't be discovered. Run the tool from inside it directly.
- Credential detection is a heuristic, not proof. A value flagged red is worth rotating; a value flagged "verify" is worth a look, not an alarm. The tool can miss an oddly shaped secret and can flag a credential-named setting that isn't one. It points you at things to check; you make the call.

Combine with the other defenses from the article: `op run` patterns for MCP env injection, pnpm 11 defaults, npm staged publishing, `--ignore-scripts`, and a `min-release-age` cooldown in `.npmrc` (npm 11.10 or newer).

## License

[MIT](LICENSE)
