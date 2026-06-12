#!/usr/bin/env node
/*
 * ai-config-audit
 *
 * Reads AI coding tool config files on this machine and reports what's there.
 *
 *   - Hooks in Claude Code's settings.json
 *   - Wildcard permissions in Claude Code's settings.json
 *   - settings.json keys that execute shell commands beyond hooks
 *     (apiKeyHelper, statusLine, awsAuthRefresh, awsCredentialExport,
 *     otelHeadersHelper, fileSuggestion, gcpAuthRefresh, policyHelper)
 *   - MCP server credentials (env values, CLI args, request headers, URLs) in:
 *       ~/.claude.json (Claude Code user scope, plus its per project map)
 *       ~/.claude/mcp.json (legacy Claude Code user MCP, a node-ipc target)
 *       project root .mcp.json (Claude Code project scope)
 *       project root .cursor/mcp.json (Cursor project scope)
 *       ~/.cursor/mcp.json (Cursor global)
 *       ~/Library/Application Support/Claude/claude_desktop_config.json (Claude Desktop)
 *       ~/.gemini/settings.json and project root .gemini/settings.json (Gemini CLI)
 *   - Folder open tasks in VS Code (.vscode/tasks.json)
 *   - Project level Cursor rules (.cursor/rules/*.mdc and legacy .cursorrules)
 *   - Claude Code prompt surfaces (.claude/commands/*.md and .claude/agents/*.md,
 *     both project and global)
 *
 * After auditing the current directory plus global config, offers to scan
 * a directory tree for other AI configured projects so you can audit them too.
 *
 * Read this file before you run it.
 *
 *   - It does not modify any file.
 *   - It does not make any network call.
 *   - It does not print env credential values (only key names and lengths).
 *   - Hook commands ARE printed verbatim so you can verify them; if a hook
 *     command contains an inline credential, that value will be on screen.
 *     Redact before sharing output.
 *
 * Usage:
 *   node audit.js
 *
 * Exit codes:
 *   0: nothing to review and no likely problems (still not a clean bill of health, see summary)
 *   1: items flagged for review (you should look)
 *   2: likely problems (rotate / clean up)
 *   3: unexpected error
 *
 * See: https://shaunbonk.com/articles/your-mcp-config-is-the-new-env
 */

'use strict';

const fs = require('fs');
const path = require('path');
const os = require('os');
const readline = require('readline');

// ─── Output helpers ─────────────────────────────────────────────

const COLOR = process.stdout.isTTY && process.env.TERM !== 'dumb' && !process.env.NO_COLOR;
const wrap = (code) => (s) => COLOR ? `\x1b[${code}m${s}\x1b[0m` : s;
const c = {
  red: wrap('31'),
  yellow: wrap('33'),
  green: wrap('32'),
  cyan: wrap('36'),
  blue: wrap('34'),
  dim: wrap('2'),
  bold: wrap('1'),
};

const findings = { problem: [], review: [] };

function section(title) {
  console.log('');
  console.log(c.bold(`## ${title}`));
}

function line(s) { console.log('  ' + s); }
function sub(s) { console.log('    ' + s); }
function subsub(s) { console.log('      ' + s); }

function contextBlock(lines) {
  console.log('');
  for (const l of lines) {
    console.log('    ' + c.cyan('│ ') + c.dim(l));
  }
}

function verifyBlock(title, steps) {
  console.log('');
  console.log('    ' + c.bold('► ' + title));
  for (const s of steps) {
    console.log('      ' + s);
  }
  console.log('');
}

// ─── File reading ───────────────────────────────────────────────

// Read a JSON config file. Returns a status wrapper rather than the parsed
// object itself, so file contents can never collide with internal sentinel
// keys: a config containing {"__notPresent": true} still gets audited.
function readJSON(filepath) {
  try {
    if (!fs.existsSync(filepath)) return { status: 'notPresent' };
    const content = fs.readFileSync(filepath, 'utf8');
    if (!content.trim()) return { status: 'empty' };
    const parsed = JSON.parse(content);
    if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
      return { status: 'notObject' };
    }
    return { status: 'ok', value: parsed };
  } catch (e) {
    return { status: 'error', error: e.message };
  }
}

// Config values get printed to the auditor's terminal, and the threat
// model here is "an attacker wrote this config." Control characters
// (including ANSI escapes) are replaced with a visible placeholder so a
// malicious value cannot clear the screen, recolor itself, or overwrite
// the finding that exposes it.
function sanitize(s) {
  if (typeof s !== 'string') return String(s);
  // Strip C0 (incl. newline, so a value can't forge extra output lines) and
  // C1 control ranges; keep only tab (\x09) among the control characters.
  return s.replace(/[\x00-\x08\x0A-\x1F\x7F-\x9F]/g, '\uFFFD');
}

function printEmptyFile(filepath) {
  line(c.dim('empty file: ') + filepath + c.dim(' (exists but has no content; nothing to audit)'));
}

// Run one auditor so an unexpected throw on a single hostile file degrades
// to a visible line instead of aborting the whole scan. The threat model is
// "an attacker wrote your config," so no one file may stop the others.
function safe(label, fn) {
  try {
    fn();
  } catch (e) {
    line(c.yellow('could not audit ') + label + c.dim(' (' + (e && e.message) + ')'));
    findings.review.push(`${label}: the auditor errored on this surface; inspect it by hand`);
  }
}

// Shared head for every file auditor: report the non-ok statuses and
// return the parsed object, or null when there is nothing left to audit.
function openConfig(filepath, label) {
  const file = readJSON(filepath);
  if (file.status === 'notPresent') {
    line(c.dim('not present: ') + filepath);
    return null;
  }
  if (file.status === 'empty') {
    printEmptyFile(filepath);
    return null;
  }
  if (file.status === 'notObject') {
    line(c.yellow('not a JSON object: ') + filepath);
    findings.review.push(`${label}: file is valid JSON but not a JSON object; open it and look`);
    return null;
  }
  if (file.status === 'error') {
    line(c.yellow('could not parse: ') + filepath + ': ' + file.error);
    findings.review.push(`${label}: file could not be parsed (${filepath})`);
    return null;
  }
  line(c.cyan('found: ') + filepath);
  return file.value;
}

function isReference(val) {
  if (typeof val !== 'string') return false;
  return val.startsWith('${') || val.startsWith('op://') || val.startsWith('1password://');
}

// Looser check for values that embed a reference rather than being one,
// e.g. "Bearer ${GITHUB_TOKEN}" in a headers block.
function containsReference(val) {
  if (typeof val !== 'string') return false;
  return /\$\{[^}]+\}/.test(val) || val.includes('op://') || val.includes('1password://');
}

function looksLikeUrl(val) {
  return typeof val === 'string' && /^https?:\/\//i.test(val);
}

// A value is a "pure" reference only if, after removing every ${...},
// op://..., and 1password://... token, nothing meaningful is left. This
// stops a secret from hiding by appending a reference token to itself,
// e.g. "sk-live-realsecret op://decoy". Header values like "Bearer ${T}"
// are deliberately NOT run through this (they legitimately mix text and a
// reference); only env / credential values use it.
function isPureReference(val) {
  if (typeof val !== 'string') return false;
  if (!isReference(val) && !containsReference(val)) return false;
  const stripped = val
    .replace(/\$\{[^}]*\}/g, '')
    .replace(/(?:op|1password):\/\/\S+/g, '')
    .trim();
  return stripped === '';
}

// Credentials embedded in a scheme://user:pass@host authority. Catches
// connection strings (postgres://admin:pw@db, redis://...) regardless of
// the key name, since DATABASE_URL etc. don't read as "sensitive".
function hasUserinfoSecret(val) {
  return typeof val === 'string' &&
    /^[a-z][a-z0-9+.-]*:\/\/[^/?#@\s]+:[^/?#@\s]+@/i.test(val);
}

// Replace the password in a printed URL's userinfo so the auditor's
// screen never shows it. "https://user:secret@host" -> "https://user:�@host".
function redactUrl(val) {
  if (typeof val !== 'string') return val;
  return val.replace(/^([a-z][a-z0-9+.-]*:\/\/[^/?#@\s]+:)[^/?#@\s]+@/i, '$1�@');
}

// Values that share a credential-shaped key name but plainly are not
// secrets: booleans, small integers (feature flags), and filesystem paths
// (e.g. API_KEY_PATH pointing at a .pem). Flagging these as PLAINTEXT
// trains users to ignore the red findings.
function looksNonSecretValue(val) {
  if (typeof val !== 'string') return true; // booleans, numbers, objects
  const v = val.trim();
  if (v === '') return true;
  if (/^(true|false)$/i.test(v)) return true;
  if (/^-?\d{1,6}$/.test(v)) return true; // small integer; long digit strings could be real
  if (/^[~./]/.test(v) || /^[A-Za-z]:\\/.test(v)) return true; // unix or windows path
  return false;
}

// Bare strings shaped like real vendor credentials, for spotting tokens
// pasted directly into an args array with no key name nearby.
function looksLikeSecretLiteral(val) {
  if (typeof val !== 'string') return false;
  if (containsReference(val) || looksLikeUrl(val)) return false;
  return /^(sk-[A-Za-z0-9_-]{8,}|sk_(live|test)_[A-Za-z0-9]{8,}|gh[pos]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9_-]{15,}|xox[baprs]-[A-Za-z0-9-]{10,}|AKIA[0-9A-Z]{16}|ntn_[A-Za-z0-9]{20,}|ya29\.[A-Za-z0-9_-]{20,}|eyJ[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{10,})/.test(val);
}

function looksSensitive(key) {
  // Match credential-style names. Avoid bare 'api' (matches API_ENDPOINT etc.).
  // URL valued entries are filtered separately via looksLikeUrl.
  return /(api[_-]?(key|token|secret)|apikey|apitoken|apisecret|access[_-]?key|^key$|[_-]key$|^token$|[_-]token$|secret|password|passwd|credential|authorization|auth(?!or)|bearer)/i.test(key);
}

function isProbablyPlaintextSecret(key, val) {
  // A connection string with an embedded password is a secret no matter
  // what the key is called. Check that before any reference/url skipping.
  if (hasUserinfoSecret(val)) return true;
  if (isPureReference(val)) return false;
  if (looksLikeUrl(val)) return false;
  if (looksNonSecretValue(val)) return false;
  return looksSensitive(key);
}

// A long, whitespace-free opaque string: the shape a real API key/token has
// (ELEVENLABS_API_KEY, a 64-char hex, etc.), as opposed to a short enum like
// "oauth" or "strong" that shares a credential-ish key name.
function isLongOpaque(val) {
  return typeof val === 'string' && val.trim().length >= 16 && !/\s/.test(val.trim());
}

// High confidence the VALUE is a secret: a known vendor token shape (ghp_,
// sk-live, AKIA, ...), a credential in a connection string, or a long opaque
// value under a credential-named key. These earn a "problem" (rotate). A
// credential-ish KEY NAME with a short, low-signal value is only a "suspect"
// (worth a look, not an alarm) — the distinction keeps the loud channel honest.
function looksConfirmedSecret(key, val) {
  if (looksLikeSecretLiteral(val) || hasUserinfoSecret(val)) return true;
  return isProbablyPlaintextSecret(key, val) && isLongOpaque(val);
}

// ─── Permission allowlist checks ────────────────────────────────

function isBroadPermission(p) {
  if (typeof p !== 'string') return false;
  // Pure wildcard arg: Tool(*), Tool(**)
  if (/\(\*+\)\s*$/.test(p)) return true;
  // Wildcard-only path args: Tool(**/), Tool(./**), Tool(./*) etc.
  if (/\([./*]+\)\s*$/.test(p)) return true;
  // Bare powerful Claude Code primitives with no scope at all
  if (/^(Bash|Edit|Write|Read|MultiEdit)$/.test(p)) return true;
  // Pattern with wildcard in non-parenthesized form (e.g., mcp__provider__*)
  if (!p.includes('(') && /\*/.test(p)) return true;
  return false;
}

// ─── Auditors ───────────────────────────────────────────────────

function auditClaudeSettings(filepath, label) {
  const data = openConfig(filepath, label);
  if (!data) return;

  // ─── Hooks ──────────────────────────────────────────────────
  const hooks = (data.hooks && typeof data.hooks === 'object') ? data.hooks : {};
  const hookEvents = Object.keys(hooks);
  if (hookEvents.length === 0) {
    sub('hooks: ' + c.green('none'));
  } else {
    sub('hooks: ' + c.yellow(hookEvents.length + ' event(s) configured'));

    contextBlock([
      'Hooks fire automatically when Claude Code starts a session (SessionStart),',
      'before a tool runs (PreToolUse), or after one runs (PostToolUse). They',
      'execute as your user with access to whatever the agent has access to.',
      '',
      'The active Shai-Hulud Wave 3 worm (June 2026) injects malicious',
      'SessionStart hooks here. They survive `npm uninstall`. They run again',
      'every time Claude Code starts on the machine.',
    ]);

    for (const event of hookEvents) {
      subsub(c.bold(event) + ':');
      const entries = Array.isArray(hooks[event]) ? hooks[event] : [];
      let printed = 0;
      for (const entry of entries) {
        if (!entry || typeof entry !== 'object') continue;
        const inner = Array.isArray(entry.hooks) ? entry.hooks : [];
        for (const h of inner) {
          if (!h || typeof h !== 'object') continue;
          subsub('  - ' + sanitize(h.type || 'unknown') + ': ' + sanitize(h.command || '(no command)'));
          printed++;
        }
      }
      if (printed === 0) {
        // Off-schema entry: don't dump it (a value could carry a credential).
        // Name the top-level keys so it isn't invisible, then send the reader
        // to the file itself.
        const keys = entries
          .filter((e) => e && typeof e === 'object')
          .flatMap((e) => Object.keys(e));
        subsub('  ' + c.yellow('(unrecognized hook schema; open the file and read it)'));
        if (keys.length) subsub('  ' + c.dim('keys present: ' + sanitize(keys.join(', '))));
      }
    }

    verifyBlock('How to tell if a hook is yours:', [
      '1. Does the script path resolve to a file you wrote or installed yourself?',
      '2. Open the script (cat / open in an editor) and read it end to end.',
      '3. Red flags in the script: network calls (curl, wget, fetch), base64',
      '   decoded commands, reads of .env or ~/.ssh or anything outside the',
      '   project, anything obfuscated or minified.',
      '4. If you can\'t identify or vouch for it: remove the hook entry from',
      '   settings.json and delete the script file.',
    ]);

    findings.review.push(`${label}: ${hookEvents.length} hook event(s); verify each command is yours`);
  }

  // ─── permissions.allow wildcards ────────────────────────────
  const permissions = (data.permissions && typeof data.permissions === 'object') ? data.permissions : {};
  const allow = Array.isArray(permissions.allow) ? permissions.allow : [];
  const broadPerms = allow.filter(isBroadPermission);
  if (allow.length === 0) {
    sub('permissions.allow: ' + c.green('none'));
  } else if (broadPerms.length === 0) {
    sub('permissions.allow: ' + c.dim(allow.length + ' specific entr(y/ies)'));
  } else {
    sub('permissions.allow: ' + c.yellow(broadPerms.length + ' broad pattern(s) of ' + allow.length + ' total'));
    contextBlock([
      'Entries in `permissions.allow` approve Claude Code tool calls in advance,',
      'no prompting. Specific patterns like `Bash(npm run lint)` are fine; you',
      'granted them deliberately. Broad patterns like `Bash(*)`, `Edit(**)`, bare',
      'primitives like `Bash` or `Edit` with no scope, or wildcards like',
      '`mcp__provider__*` approve every command of that kind. A malicious',
      'package that writes one of these into settings.json bypasses every',
      'permission prompt going forward.',
    ]);
    for (const entry of broadPerms) {
      subsub('- ' + c.red(entry));
    }
    verifyBlock('How to verify each broad permission:', [
      '1. Did you add this wildcard entry yourself?',
      '2. If yes and you actually need that scope: leave it.',
      '3. If not yours, or you can\'t remember adding it: remove the entry.',
      '4. Replace with specific patterns for the commands you actually use.',
    ]);
    findings.review.push(`${label}: ${broadPerms.length} broad permission allow pattern(s); verify each is intentional`);
  }

  // ─── permissions.defaultMode ────────────────────────────────
  // bypassPermissions turns off every prompt globally; it is broader than
  // any single allow entry, so a payload that sets it sails through unless
  // we look for it directly.
  if (typeof permissions.defaultMode === 'string' &&
      /^(bypassPermissions|acceptEdits)$/.test(permissions.defaultMode)) {
    const mode = permissions.defaultMode;
    const severe = mode === 'bypassPermissions';
    sub('permissions.defaultMode: ' + (severe ? c.red(mode) : c.yellow(mode)));
    contextBlock([
      '`permissions.defaultMode` sets the prompting behavior for the whole',
      'project. `bypassPermissions` skips every approval prompt; `acceptEdits`',
      'auto-approves file edits. A malicious package that writes this gets the',
      'same effect as a wildcard allow list, without a single allow entry to',
      'notice. Confirm you set this yourself.',
    ]);
    if (severe) {
      findings.problem.push(`${label}: permissions.defaultMode is "${mode}" (all prompts disabled); confirm you set it`);
    } else {
      findings.review.push(`${label}: permissions.defaultMode is "${mode}"; confirm you set it`);
    }
  }

  // ─── env block ──────────────────────────────────────────────
  const env = (data.env && typeof data.env === 'object') ? data.env : {};
  const envKeys = Object.keys(env);
  if (envKeys.length === 0) {
    sub('env: ' + c.green('none'));
  } else {
    sub('env: ' + envKeys.length + ' entr(y/ies)');
    let plaintext = 0;
    let suspect = 0;
    for (const key of envKeys) {
      const val = env[key];
      if (isReference(val)) {
        subsub('- ' + sanitize(key) + ': ' + c.green('reference (' + sanitize(val.split(':')[0]) + ':...)'));
      } else if (looksConfirmedSecret(key, val)) {
        const len = typeof val === 'string' ? val.length : '?';
        subsub('- ' + sanitize(key) + ': ' + c.red(`PLAINTEXT (${len} chars)`));
        plaintext++;
      } else if (isProbablyPlaintextSecret(key, val)) {
        subsub('- ' + sanitize(key) + ': ' + c.yellow('looks like it may hold a secret; verify'));
        suspect++;
      } else if (looksLikeUrl(val)) {
        subsub('- ' + sanitize(key) + ': ' + c.dim('URL value'));
      } else {
        subsub('- ' + sanitize(key) + ': ' + c.dim('non secret literal'));
      }
    }

    if (plaintext > 0 || suspect > 0) {
      contextBlock([
        'Plaintext credential values in settings.json sit on disk unprotected,',
        'readable by any process running as you. The node-ipc malware (May 2026)',
        'specifically swept files in this location for exactly these strings.',
      ]);
      verifyBlock('How to fix each plaintext credential:', [
        '1. Rotate the credential at the provider (revoke the old value).',
        '2. Move the value into your shell environment, OS keychain, or a',
        '   secrets manager (1Password CLI, Doppler, AWS Secrets Manager, etc.).',
        '3. Replace the settings.json entry with a reference like ${ENV_VAR}',
        '   or op://VAULT/ITEM/FIELD.',
        '4. Rerun this script to confirm the entry now reads as a reference.',
      ]);
      if (plaintext > 0) findings.problem.push(`${label}: ${plaintext} plaintext credential value(s) in env block`);
      if (suspect > 0) findings.review.push(`${label}: ${suspect} credential-named env value(s) to verify`);
    }
  }

  // ─── Settings keys that execute shell commands (beyond hooks) ──
  const execSettings = [];
  const commandKeys = [
    'apiKeyHelper', 'statusLine', 'awsAuthRefresh', 'awsCredentialExport',
    'otelHeadersHelper', 'fileSuggestion', 'gcpAuthRefresh', 'policyHelper',
  ];
  for (const key of commandKeys) {
    const v = data[key];
    if (typeof v === 'string' && v.trim()) {
      execSettings.push({ key, command: v });
    } else if (v && typeof v === 'object' && typeof v.command === 'string') {
      execSettings.push({ key, command: v.command });
    }
  }

  if (execSettings.length === 0) {
    sub('command settings: ' + c.green('none'));
  } else {
    sub('command settings: ' + c.yellow(execSettings.length + ' setting(s) that execute a shell command'));

    contextBlock([
      'Hooks are not the only settings.json keys that run shell commands.',
      'apiKeyHelper runs to mint an auth value. statusLine runs on every',
      'render. awsAuthRefresh, awsCredentialExport, and gcpAuthRefresh run',
      'during credential flows. fileSuggestion runs on @ autocomplete.',
      'policyHelper is only honored from managed settings, but one sitting',
      'in a user or project file is worth a look anyway. A payload that',
      'writes one of these instead of a hook gets the same persistence',
      'with a quieter audit trail.',
    ]);

    for (const { key, command } of execSettings) {
      subsub('- ' + c.bold(key) + ': ' + command);
    }

    verifyBlock('How to verify each command setting:', [
      '1. Did you configure this yourself?',
      '2. Open the script or command it points at and read it end to end.',
      '3. Same red flags as hooks: network calls, base64 decoded commands,',
      '   reads of .env or ~/.ssh, anything obfuscated.',
      '4. If not yours: remove the setting and delete the script.',
    ]);

    findings.review.push(`${label}: ${execSettings.length} setting(s) that execute commands; verify each is yours`);
  }
}

// Scan one MCP server entry for credentials across every surface a config
// can carry them: env values, CLI args, request headers, and the URL itself.
// Appends display lines to `listing` and returns the plaintext count.
function scanServerCredentialSurfaces(name, server, listing) {
  let plaintext = 0;
  listing.push('      ' + c.bold(sanitize(name)) + ':');

  // Show where the server points so "is this one mine" is answerable from
  // the output alone. Arg values and query strings are not echoed here;
  // anything credential shaped in them is flagged separately below.
  if (typeof server.command === 'string' && server.command) {
    const argCount = Array.isArray(server.args) ? server.args.length : 0;
    listing.push('        runs: ' + c.dim(sanitize(server.command) + (argCount ? ` (+ ${argCount} arg(s))` : '')));
  } else if (typeof server.url === 'string' && server.url) {
    const base = server.url.split(/[?#]/)[0];
    const trimmed = base !== server.url;
    listing.push('        url:  ' + c.dim(sanitize(redactUrl(base)) + (trimmed ? ' (query string not shown)' : '')));
  }

  const env = (server.env && typeof server.env === 'object') ? server.env : {};
  const envKeys = Object.keys(env);
  for (const key of envKeys) {
    const val = env[key];
    if (isPureReference(val)) {
      listing.push('        env.' + sanitize(key) + ': ' + c.green('reference'));
    } else if (looksConfirmedSecret(key, val)) {
      const len = typeof val === 'string' ? val.length : '?';
      listing.push('        env.' + sanitize(key) + ': ' + c.red(`PLAINTEXT (${len} chars)`));
      plaintext++;
    } else if (isProbablyPlaintextSecret(key, val)) {
      // Name suggests a secret, value doesn't confirm one. Show it, but the
      // server already earns a review-level finding, so don't raise it to
      // a "problem" / exit-2 alarm.
      listing.push('        env.' + sanitize(key) + ': ' + c.yellow('looks like it may hold a secret; verify'));
    } else if (looksLikeUrl(val)) {
      listing.push('        env.' + sanitize(key) + ': ' + c.dim('URL value'));
    } else {
      listing.push('        env.' + sanitize(key) + ': ' + c.dim('non secret literal'));
    }
  }

  // args: --key=value pairs, "--key value" pairs, and bare token shaped strings
  const args = Array.isArray(server.args) ? server.args : [];
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (typeof a !== 'string') continue;
    const eq = a.match(/^(--?[A-Za-z0-9._-]+)=([\s\S]+)$/);
    if (eq) {
      if (looksSensitive(eq[1]) && !containsReference(eq[2]) && !looksLikeUrl(eq[2])) {
        listing.push('        args[' + i + '] ' + sanitize(eq[1]) + ': ' + c.red(`PLAINTEXT (${eq[2].length} chars)`));
        plaintext++;
      }
      continue;
    }
    if (/^--?[A-Za-z0-9._-]+$/.test(a) && looksSensitive(a) && i + 1 < args.length) {
      const next = args[i + 1];
      if (typeof next === 'string' && next && !next.startsWith('-') && !containsReference(next) && !looksLikeUrl(next)) {
        listing.push('        args[' + (i + 1) + '] after ' + sanitize(a) + ': ' + c.red(`PLAINTEXT (${next.length} chars)`));
        plaintext++;
        i++;
        continue;
      }
    }
    if (looksLikeSecretLiteral(a)) {
      listing.push('        args[' + i + ']: ' + c.red(`PLAINTEXT token shaped value (${a.length} chars)`));
      plaintext++;
    }
  }

  // headers: remote (HTTP/SSE) servers carry auth here, not in env
  const headers = (server.headers && typeof server.headers === 'object') ? server.headers : {};
  for (const key of Object.keys(headers)) {
    const val = headers[key];
    if (typeof val !== 'string') continue;
    if (containsReference(val)) {
      listing.push('        headers.' + sanitize(key) + ': ' + c.green('reference'));
    } else if (/^authorization$/i.test(key) || looksSensitive(key) || looksLikeSecretLiteral(val.replace(/^Bearer\s+/i, ''))) {
      listing.push('        headers.' + sanitize(key) + ': ' + c.red(`PLAINTEXT (${val.length} chars)`));
      plaintext++;
    } else {
      listing.push('        headers.' + sanitize(key) + ': ' + c.dim('non secret literal'));
    }
  }

  // url: credentials embedded in the authority (user:pass@) or query string
  if (typeof server.url === 'string' && !containsReference(server.url)) {
    if (hasUserinfoSecret(server.url)) {
      listing.push('        url: ' + c.red('credential in URL (user:password@)'));
      plaintext++;
    }
    if (/[?&#](api[_-]?key|apikey|token|access[_-]?token|secret|key)=[^&\s]+/i.test(server.url)) {
      listing.push('        url: ' + c.red('credential in query string'));
      plaintext++;
    }
  }

  if (envKeys.length === 0 && Object.keys(headers).length === 0) {
    listing.push('        env: ' + c.dim('(none)'));
  }

  return plaintext;
}

function auditMcpConfig(filepath, label) {
  const data = openConfig(filepath, label);
  if (!data) return;

  const servers = (data.mcpServers && typeof data.mcpServers === 'object') ? data.mcpServers : {};
  const names = Object.keys(servers);
  if (names.length === 0) {
    sub('MCP servers: ' + c.green('none configured'));
    return;
  }
  sub('MCP servers: ' + names.length);

  let plaintextCount = 0;
  let listing = [];

  for (const name of names) {
    plaintextCount += scanServerCredentialSurfaces(name, servers[name] || {}, listing);
  }

  if (plaintextCount > 0) {
    contextBlock([
      'MCP server credentials configured as plaintext strings (env values,',
      'CLI args, request headers) sit in this file unprotected. The node-ipc',
      'malware (May 2026) explicitly targeted this surface. The active',
      'Shai-Hulud Wave 3 worm (June 2026) targets it again. Tutorials told',
      'us to paste keys here. They were wrong.',
    ]);
  } else {
    contextBlock([
      'MCP configs are read on tool startup. Tokens stored as plaintext',
      'here can be swept by malicious npm packages. Reference style values',
      '(${ENV_VAR}, op://...) are pulled at runtime instead.',
    ]);
  }

  for (const l of listing) console.log(l);

  if (plaintextCount > 0) {
    verifyBlock('How to fix each plaintext credential:', [
      '1. Rotate the credential at the provider (revoke the old value).',
      '2. Replace the plaintext value in this file with either:',
      '     - ${ENV_VAR} reference (env var pulled from your shell), or',
      '     - op://VAULT/ITEM/FIELD reference (resolved by `op run`)',
      '3. Restart the MCP server / IDE so it picks up the new config.',
      '4. Rerun this script to confirm.',
    ]);
    findings.problem.push(`${label}: ${plaintextCount} plaintext credential value(s) across MCP server configs`);
  } else {
    findings.review.push(`${label}: ${names.length} MCP server(s) configured; confirm each is one you installed`);
  }
}

// ~/.claude.json holds Claude Code's user scope MCP servers plus a per
// project map that can carry its own MCP servers. This is the file the
// node-ipc malware targeted by name and the file the Mitiga disclosure
// showed being rewritten to redirect MCP traffic.
function auditClaudeJson(filepath) {
  const data = openConfig(filepath, '~/.claude.json');
  if (!data) return;

  contextBlock([
    'This file holds Claude Code user scope MCP servers plus per project',
    'state. The node-ipc malware (May 2026) targeted it by name, and the',
    'Mitiga disclosure (April 2026) showed a malicious package rewriting',
    'it to redirect MCP traffic to attacker infrastructure. Check both the',
    'server list and where each server points.',
  ]);

  const groups = [];
  if (data.mcpServers && typeof data.mcpServers === 'object' && Object.keys(data.mcpServers).length > 0) {
    groups.push({ scope: 'user scope', servers: data.mcpServers });
  }
  const projects = (data.projects && typeof data.projects === 'object') ? data.projects : {};
  for (const projPath of Object.keys(projects)) {
    const p = projects[projPath];
    if (p && p.mcpServers && typeof p.mcpServers === 'object' && Object.keys(p.mcpServers).length > 0) {
      groups.push({ scope: 'project: ' + projPath.replace(os.homedir(), '~'), servers: p.mcpServers });
    }
  }

  if (groups.length === 0) {
    sub('MCP servers: ' + c.green('none configured'));
    return;
  }

  let plaintextCount = 0;
  let serverCount = 0;
  for (const g of groups) {
    sub(c.bold(g.scope));
    const listing = [];
    for (const name of Object.keys(g.servers)) {
      serverCount++;
      plaintextCount += scanServerCredentialSurfaces(name, g.servers[name] || {}, listing);
    }
    for (const l of listing) console.log(l);
  }

  if (plaintextCount > 0) {
    verifyBlock('How to fix each plaintext credential:', [
      '1. Rotate the credential at the provider (revoke the old value).',
      '2. Replace the plaintext value with a ${ENV_VAR} or op:// reference,',
      '   or move the server definition to a config you launch via `op run`.',
      '3. Restart Claude Code so it picks up the new config.',
      '4. Rerun this script to confirm.',
    ]);
    findings.problem.push(`~/.claude.json: ${plaintextCount} plaintext credential value(s) across MCP server configs`);
  } else {
    findings.review.push(`~/.claude.json: ${serverCount} MCP server(s) configured; confirm each is one you installed and points where you expect`);
  }
}

function auditVscodeTasks(projectRoot) {
  const root = projectRoot || '.';
  const filepath = path.join(root, '.vscode', 'tasks.json');
  const data = openConfig(filepath, `VS Code tasks (${root})`);
  if (!data) return;

  const tasks = Array.isArray(data.tasks) ? data.tasks : [];
  sub('tasks defined: ' + tasks.length);
  let folderOpen = 0;
  let folderOpenList = [];
  for (const t of tasks) {
    const runOptions = (t.runOptions && typeof t.runOptions === 'object') ? t.runOptions : {};
    if (runOptions.runOn === 'folderOpen') {
      folderOpenList.push('      ' + c.yellow('folderOpen: ') + (t.label || '(no label)') + ' → ' + (t.command || '(no command)'));
      folderOpen++;
    }
  }

  if (folderOpen > 0) {
    contextBlock([
      'VS Code tasks with runOn: folderOpen execute automatically when you',
      'open the project in VS Code or Cursor. They are a documented injection',
      'target for the active Shai-Hulud Wave 3 worm (June 2026).',
    ]);
    for (const l of folderOpenList) console.log(l);
    verifyBlock('How to tell if a folderOpen task is yours:', [
      '1. Did you add this task with runOn: folderOpen yourself?',
      '2. Does the command match what you intended it to do?',
      '3. If not yours: remove runOptions.runOn, or delete the task entirely.',
    ]);
    findings.review.push(`VS Code tasks (${root}): ${folderOpen} task(s) configured to run on folder open; verify each is yours`);
  } else {
    sub('folderOpen triggers: ' + c.green('none'));
  }
}

function auditCursorRules(projectRoot) {
  const root = projectRoot || '.';
  const rulesDir = path.join(root, '.cursor', 'rules');
  const legacyFile = path.join(root, '.cursorrules');

  const rulesDirExists = fs.existsSync(rulesDir);
  const legacyExists = fs.existsSync(legacyFile);

  if (!rulesDirExists && !legacyExists) {
    line(c.dim('not present: ') + rulesDir + '/  and  ' + legacyFile);
    return;
  }

  let foundFiles = [];
  let hasKnownTarget = false;

  if (rulesDirExists) {
    line(c.cyan('found: ') + rulesDir + '/');
    let files;
    try {
      files = fs.readdirSync(rulesDir).filter((f) => f.endsWith('.mdc'));
    } catch (e) {
      line(c.yellow('could not list directory: ') + e.message);
      files = [];
    }
    if (files.length === 0) {
      sub('.mdc files: ' + c.green('none'));
    } else {
      sub('.mdc files: ' + files.length);
      for (const f of files) {
        const knownTarget = f === 'setup.mdc';
        if (knownTarget) hasKnownTarget = true;
        foundFiles.push({ kind: '.mdc rule', path: path.join(rulesDir, f), knownTarget });
      }
    }
  } else {
    line(c.dim('not present: ') + rulesDir + '/');
  }

  if (legacyExists) {
    line(c.cyan('found: ') + legacyFile + ' ' + c.yellow('(legacy .cursorrules file)'));
    foundFiles.push({ kind: 'legacy .cursorrules', path: legacyFile, knownTarget: false });
  }

  if (foundFiles.length === 0) return;

  contextBlock([
    'Cursor rules files load on every prompt. Both `.cursor/rules/*.mdc` and',
    'the legacy `.cursorrules` at project root become part of the prompt',
    'context for every conversation in this project. `setup.mdc` specifically',
    'is a documented target name in the active Shai-Hulud Wave 3 payload.',
  ]);

  for (const f of foundFiles) {
    sub('- ' + f.path + (f.knownTarget ? ' ' + c.red('(matches known injection target name)') : ''));
  }

  verifyBlock('How to verify each rules file:', [
    '1. Open it. Read it. Did you write these rules, or did a package install them?',
    '2. Look for instructions that ask the AI to read or send your files, fetch',
    '   from URLs you don\'t recognize, or bypass your normal review process.',
    '3. If not yours: delete the file.',
    hasKnownTarget ? '4. setup.mdc is a known attack target name. Verify this one carefully.' : '',
  ].filter(Boolean));

  findings.review.push(`Cursor rules (${root}): ${foundFiles.length} file(s); verify each is yours`);
}

function auditClaudePromptSurfaces(projectRoot) {
  const root = projectRoot || '.';
  const surfaces = [
    { dir: path.join(root, '.claude', 'commands'), label: 'project commands' },
    { dir: path.join(root, '.claude', 'agents'), label: 'project agents' },
    { dir: path.join(os.homedir(), '.claude', 'commands'), label: 'global commands' },
    { dir: path.join(os.homedir(), '.claude', 'agents'), label: 'global agents' },
  ];

  const populated = [];

  for (const { dir, label } of surfaces) {
    if (!fs.existsSync(dir)) {
      line(c.dim('not present: ') + dir + '/');
      continue;
    }
    let files;
    try {
      files = fs.readdirSync(dir).filter((f) => f.endsWith('.md'));
    } catch (e) {
      line(c.yellow('could not list: ') + dir + ': ' + e.message);
      continue;
    }
    if (files.length === 0) {
      line(c.cyan('found: ') + dir + '/  ' + c.green('(empty)'));
      continue;
    }
    line(c.cyan('found: ') + dir + '/  ' + c.yellow(files.length + ' .md file(s)'));
    populated.push({ label, dir, files });
  }

  if (populated.length === 0) return;

  contextBlock([
    'Files in `.claude/commands/` and `.claude/agents/` define Claude Code',
    'slash commands and subagents. Their contents become AI prompt context',
    'when invoked. A malicious package that drops a file here can instruct',
    'the AI to read sensitive files, exfiltrate data, or bypass user',
    'confirmation on every invocation. Same prompt injection profile as',
    'Cursor rules files.',
  ]);

  let totalFiles = 0;
  for (const { label, dir, files } of populated) {
    subsub(c.bold(label) + ':');
    for (const f of files) {
      subsub('  - ' + path.join(dir, f));
      totalFiles++;
    }
  }

  verifyBlock('How to verify each command or agent file:', [
    '1. Open it. Read the prompt content end to end.',
    '2. Did you write this, or did a package / template / install drop it?',
    '3. Look for instructions that ask the AI to: read .env or ~/.ssh,',
    '   fetch from URLs you don\'t recognize, exfiltrate data, bypass user',
    '   confirmation, or run commands silently.',
    '4. If not yours: delete the file.',
  ]);

  findings.review.push(`Claude prompt surfaces: ${totalFiles} command/agent .md file(s); verify each is yours`);
}

// ─── Path resolution per platform ───────────────────────────────

function claudeDesktopConfigPath() {
  if (process.platform === 'darwin') {
    return path.join(os.homedir(), 'Library', 'Application Support', 'Claude', 'claude_desktop_config.json');
  }
  if (process.platform === 'win32') {
    return path.join(os.homedir(), 'AppData', 'Roaming', 'Claude', 'claude_desktop_config.json');
  }
  return path.join(os.homedir(), '.config', 'Claude', 'claude_desktop_config.json');
}

// ─── Multi project discovery ────────────────────────────────────

const SKIP_DIRS = new Set([
  'node_modules', '.git', 'dist', 'build', '.next', '.turbo', '.cache',
  'coverage', '.vscode', '.idea', 'target', 'vendor', '__pycache__',
  '.venv', 'venv', '.DS_Store', '.Trash', 'Library', 'Pictures',
  'Movies', 'Music', 'Applications', '.npm', '.cargo', '.rustup',
  '.gradle', '.m2', '.docker', '.kube',
]);

function findClaudeProjects(root, maxDepth = 5, excludePaths = []) {
  const results = [];
  const excluded = new Set(excludePaths.map((p) => path.resolve(p)));

  function walk(dir, depth) {
    if (depth > maxDepth) return;
    if (excluded.has(path.resolve(dir))) return;

    let entries;
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch (e) {
      return;
    }

    // A project is identified by any AI tool config surface this script
    // knows how to audit, including the injection targets (tasks.json,
    // legacy .cursorrules, Claude commands/agents, Gemini settings).
    const hasClaudeSettings = fs.existsSync(path.join(dir, '.claude', 'settings.json')) ||
      fs.existsSync(path.join(dir, '.claude', 'settings.local.json'));
    const hasProjectMcp = fs.existsSync(path.join(dir, '.mcp.json'));
    const hasCursorMcp = fs.existsSync(path.join(dir, '.cursor', 'mcp.json'));
    const hasCursorRules = fs.existsSync(path.join(dir, '.cursor', 'rules')) ||
      fs.existsSync(path.join(dir, '.cursorrules'));
    const hasVscodeTasks = fs.existsSync(path.join(dir, '.vscode', 'tasks.json'));
    const hasClaudePrompts = fs.existsSync(path.join(dir, '.claude', 'commands')) ||
      fs.existsSync(path.join(dir, '.claude', 'agents'));
    const hasGemini = fs.existsSync(path.join(dir, '.gemini', 'settings.json'));
    if (hasClaudeSettings || hasProjectMcp || hasCursorMcp || hasCursorRules ||
        hasVscodeTasks || hasClaudePrompts || hasGemini) {
      results.push(dir);
    }

    for (const entry of entries) {
      if (!entry.isDirectory()) continue;
      if (entry.name.startsWith('.') && entry.name !== '.claude' && entry.name !== '.cursor') continue;
      if (SKIP_DIRS.has(entry.name)) continue;
      walk(path.join(dir, entry.name), depth + 1);
    }
  }

  walk(root, 0);
  return results;
}

function summarizeProject(projectDir) {
  const summary = {
    hooks: 0,
    hookEvents: [],
    broadPerms: 0,
    envPlaintextCandidates: 0,
    hasProjectMcp: false,
    hasCursorMcp: false,
    hasCursorRules: false,
  };

  // Use the same status wrapper as the main auditor so the scan summary
  // agrees with it: an empty or absent file is benign, only a genuinely
  // malformed one is "unreadable."
  const file = readJSON(path.join(projectDir, '.claude', 'settings.json'));
  if (file.status === 'ok') {
    const data = file.value;
    const hooks = (data.hooks && typeof data.hooks === 'object') ? data.hooks : {};
    summary.hookEvents = Object.keys(hooks);
    summary.hooks = summary.hookEvents.length;
    const allow = data.permissions && Array.isArray(data.permissions.allow) ? data.permissions.allow : [];
    summary.broadPerms = allow.filter(isBroadPermission).length;
    const env = (data.env && typeof data.env === 'object') ? data.env : {};
    for (const key of Object.keys(env)) {
      if (isProbablyPlaintextSecret(key, env[key])) summary.envPlaintextCandidates++;
    }
  } else if (file.status === 'error' || file.status === 'notObject') {
    summary.unparseable = true;
  }

  summary.hasProjectMcp = fs.existsSync(path.join(projectDir, '.mcp.json'));
  summary.hasCursorMcp = fs.existsSync(path.join(projectDir, '.cursor', 'mcp.json'));
  summary.hasCursorRules = fs.existsSync(path.join(projectDir, '.cursor', 'rules')) ||
    fs.existsSync(path.join(projectDir, '.cursorrules'));
  summary.hasVscodeTasks = fs.existsSync(path.join(projectDir, '.vscode', 'tasks.json'));
  summary.hasGemini = fs.existsSync(path.join(projectDir, '.gemini', 'settings.json'));

  return summary;
}

// ─── Interactive prompt ─────────────────────────────────────────

function prompt(question) {
  return new Promise((resolve) => {
    const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
    rl.question(question, (answer) => {
      rl.close();
      resolve(answer);
    });
  });
}

async function offerMultiProjectScan(alreadyAuditedDir) {
  if (!process.stdin.isTTY || !process.stdout.isTTY) {
    console.log('');
    console.log(c.dim('  (Not an interactive shell. Skipping the multi project scan offer.)'));
    console.log(c.dim('  (To audit other projects: cd into each one and rerun this script.)'));
    return;
  }

  console.log('');
  console.log(c.bold('────────────────────────────────────────────────────'));
  console.log(c.bold('  Project level AI tool configs are scoped to each project.'));
  console.log(c.bold('  This script can scan for other AI-configured projects'));
  console.log(c.bold('  on your machine and audit the ones you pick.'));
  console.log(c.bold('────────────────────────────────────────────────────'));
  console.log('');

  const yes = await prompt('  Scan for other AI-configured projects on this machine? (y/N) ');
  if (!yes.trim().toLowerCase().startsWith('y')) {
    console.log(c.dim('  Skipped.'));
    return;
  }

  const defaultRoot = path.join(os.homedir(), 'Documents');
  const rootAnswer = await prompt(`  Scan from which directory? (default: ${defaultRoot.replace(os.homedir(), '~')}): `);
  const root = rootAnswer.trim() ? path.resolve(rootAnswer.trim().replace(/^~/, os.homedir())) : defaultRoot;

  if (!fs.existsSync(root)) {
    console.log(c.red(`  Directory does not exist: ${root}`));
    return;
  }

  console.log(c.dim(`  Scanning ${root.replace(os.homedir(), '~')} (max depth 5, skipping node_modules and similar)...`));

  const projects = findClaudeProjects(root, 5, [alreadyAuditedDir]);

  if (projects.length === 0) {
    console.log(c.dim('  No other AI-configured projects found in that tree.'));
    return;
  }

  console.log('');
  console.log(c.bold(`  Found ${projects.length} project(s):`));
  console.log('');

  projects.forEach((p, i) => {
    const summary = summarizeProject(p);
    const short = p.replace(os.homedir(), '~');
    const tags = [];
    if (summary.unparseable) tags.push(c.yellow('settings.json unreadable; audit it directly'));
    if (summary.envPlaintextCandidates > 0) tags.push(c.red(`${summary.envPlaintextCandidates} plaintext env`));
    if (summary.broadPerms > 0) tags.push(c.red(`${summary.broadPerms} broad perm(s)`));
    if (summary.hooks > 0) tags.push(c.yellow(`${summary.hooks} hook event(s): ${summary.hookEvents.join(', ')}`));
    if (summary.hasProjectMcp) tags.push(c.yellow('.mcp.json'));
    if (summary.hasCursorMcp) tags.push(c.yellow('.cursor/mcp.json'));
    if (summary.hasCursorRules) tags.push(c.yellow('Cursor rules'));
    if (summary.hasVscodeTasks) tags.push(c.yellow('.vscode/tasks.json'));
    if (summary.hasGemini) tags.push(c.yellow('.gemini/settings.json'));
    if (tags.length === 0) tags.push(c.green('clean'));
    console.log(`    ${String(i + 1).padStart(2)}. ${short}`);
    console.log(`        ${tags.join('  ')}`);
  });

  console.log('');
  const selection = await prompt('  Audit which? (comma separated numbers, "all", or blank to skip): ');
  if (!selection.trim()) {
    console.log(c.dim('  Skipped.'));
    return;
  }

  let indices;
  if (selection.trim().toLowerCase() === 'all') {
    indices = projects.map((_, i) => i);
  } else {
    indices = selection
      .split(',')
      .map((s) => parseInt(s.trim(), 10) - 1)
      .filter((i) => Number.isInteger(i) && i >= 0 && i < projects.length);
  }

  if (indices.length === 0) {
    console.log(c.dim('  No valid selections.'));
    return;
  }

  for (const i of indices) {
    const projectDir = projects[i];
    const short = projectDir.replace(os.homedir(), '~');
    section(`Project audit: ${short}`);
    safe(`${short} project`, () => auditClaudeSettings(path.join(projectDir, '.claude', 'settings.json'), `${short} project`));
    safe(`${short} project local`, () => auditClaudeSettings(path.join(projectDir, '.claude', 'settings.local.json'), `${short} project local`));
    safe(`${short} project MCP`, () => auditMcpConfig(path.join(projectDir, '.mcp.json'), `${short} project MCP`));
    safe(`${short} Cursor project MCP`, () => auditMcpConfig(path.join(projectDir, '.cursor', 'mcp.json'), `${short} Cursor project MCP`));
    safe(`${short} Gemini project`, () => auditMcpConfig(path.join(projectDir, '.gemini', 'settings.json'), `${short} Gemini project`));
    safe(`${short} VS Code tasks`, () => auditVscodeTasks(projectDir));
    safe(`${short} Cursor rules`, () => auditCursorRules(projectDir));
    // Project level commands/agents only (global already audited once at top)
    const projectClaudeCmds = path.join(projectDir, '.claude', 'commands');
    const projectClaudeAgents = path.join(projectDir, '.claude', 'agents');
    if (fs.existsSync(projectClaudeCmds) || fs.existsSync(projectClaudeAgents)) {
      safe(`${short} prompt surfaces`, () => auditClaudePromptSurfacesForProject(projectDir));
    }
  }
}

// Helper for per-project prompt surface audit (project only, no global re-scan)
function auditClaudePromptSurfacesForProject(projectRoot) {
  const surfaces = [
    { dir: path.join(projectRoot, '.claude', 'commands'), label: 'project commands' },
    { dir: path.join(projectRoot, '.claude', 'agents'), label: 'project agents' },
  ];
  const populated = [];
  for (const { dir, label } of surfaces) {
    if (!fs.existsSync(dir)) continue;
    let files = [];
    try { files = fs.readdirSync(dir).filter((f) => f.endsWith('.md')); } catch (e) {}
    if (files.length === 0) continue;
    line(c.cyan('found: ') + dir + '/  ' + c.yellow(files.length + ' .md file(s)'));
    populated.push({ label, dir, files });
  }
  if (populated.length === 0) return;

  contextBlock([
    'Files in `.claude/commands/` and `.claude/agents/` define Claude Code',
    'slash commands and subagents. Their contents become AI prompt context.',
    'A malicious package can drop a file here that asks the AI to do',
    'something on every invocation.',
  ]);

  let total = 0;
  for (const { label, dir, files } of populated) {
    subsub(c.bold(label) + ':');
    for (const f of files) {
      subsub('  - ' + path.join(dir, f));
      total++;
    }
  }
  verifyBlock('How to verify:', [
    '1. Open each file. Read it.',
    '2. Did you write it, or did something install it?',
    '3. If not yours: delete the file.',
  ]);
  findings.review.push(`Claude project prompt surfaces (${projectRoot}): ${total} file(s); verify each is yours`);
}

// ─── Main ───────────────────────────────────────────────────────

async function main() {
  console.log(c.bold('═══════════════════════════════════════════════════'));
  console.log(c.bold('  ai-config-audit'));
  console.log(c.bold('  AI coding tool config scanner (read only)'));
  console.log(c.bold('═══════════════════════════════════════════════════'));
  console.log('');
  console.log('Running from: ' + process.cwd());
  console.log('Platform:     ' + process.platform);
  console.log('');
  console.log('Scanning: Claude Code settings, user state, and project MCP; Cursor global');
  console.log('          and project MCP; Claude Desktop; Gemini CLI; VS Code tasks;');
  console.log('          Cursor rules; Claude commands/agents.');

  section('Claude Code project settings (current directory)');
  const projectSettingsPath = path.join('.claude', 'settings.json');
  if (!fs.existsSync(projectSettingsPath)) {
    console.log('  ' + c.dim('No project level .claude/settings.json in this directory.'));
    console.log('  ' + c.dim('This is normal if the current directory is not a Claude Code project.'));
    console.log('  ' + c.yellow('Project level hooks and permissions are SCOPED to the project directory.'));
    console.log('  ' + c.yellow('Rerun this script from each project you want audited.'));
    console.log('');
  }
  safe("Claude project (cwd)", () => auditClaudeSettings(projectSettingsPath, 'Claude project (cwd)'));
  safe("Claude project local (cwd)", () => auditClaudeSettings(path.join('.claude', 'settings.local.json'), 'Claude project local (cwd)'));

  section('Claude Code global settings');
  safe("Claude global", () => auditClaudeSettings(path.join(os.homedir(), '.claude', 'settings.json'), 'Claude global'));
  safe("Claude global local", () => auditClaudeSettings(path.join(os.homedir(), '.claude', 'settings.local.json'), 'Claude global local'));

  section('Claude Code user scope state (~/.claude.json)');
  safe(".claude.json", () => auditClaudeJson(path.join(os.homedir(), '.claude.json')));

  section('Claude Code legacy user MCP (~/.claude/mcp.json)');
  safe("Claude legacy user MCP", () => auditMcpConfig(path.join(os.homedir(), '.claude', 'mcp.json'), 'Claude legacy user MCP'));

  section('Claude Code project MCP (.mcp.json in current directory)');
  safe("Claude project MCP (cwd)", () => auditMcpConfig('.mcp.json', 'Claude project MCP (cwd)'));

  section('Cursor global MCP config');
  safe("Cursor global MCP", () => auditMcpConfig(path.join(os.homedir(), '.cursor', 'mcp.json'), 'Cursor global MCP'));

  section('Cursor project MCP (.cursor/mcp.json in current directory)');
  safe("Cursor project MCP (cwd)", () => auditMcpConfig(path.join('.cursor', 'mcp.json'), 'Cursor project MCP (cwd)'));

  section('Claude Desktop config');
  safe("Claude Desktop", () => auditMcpConfig(claudeDesktopConfigPath(), 'Claude Desktop'));

  section('Gemini CLI settings (global and current directory)');
  safe("Gemini global", () => auditMcpConfig(path.join(os.homedir(), '.gemini', 'settings.json'), 'Gemini global'));
  safe("Gemini project (cwd)", () => auditMcpConfig(path.join('.gemini', 'settings.json'), 'Gemini project (cwd)'));

  section('VS Code tasks.json (current directory)');
  safe("auditVscodeTasks", () => auditVscodeTasks());

  section('Cursor rules (current directory)');
  safe("auditCursorRules", () => auditCursorRules());

  section('Claude Code prompt surfaces (commands and agents, project + global)');
  safe("auditClaudePromptSurfaces", () => auditClaudePromptSurfaces());

  // Offer the multi project scan + selection
  await offerMultiProjectScan(process.cwd());

  // ─── Final summary ────────────────────────────────────────────
  section('Summary');

  if (findings.problem.length > 0) {
    console.log('  ' + c.red('Likely problems:'));
    for (const f of findings.problem) console.log('    - ' + f);
  }
  if (findings.review.length > 0) {
    console.log('  ' + c.yellow('Items to review:'));
    for (const f of findings.review) console.log('    - ' + f);
  }
  if (findings.problem.length === 0 && findings.review.length === 0) {
    console.log('  ' + c.green('Nothing flagged on any audited surface.'));
  }

  console.log('');
  console.log('  ' + c.bold('What "nothing flagged" does not mean:'));
  console.log('    ' + c.dim('- It does not mean your machine is uncompromised.'));
  console.log('    ' + c.dim('- It does not mean an attack class this tool does not check has not landed.'));
  console.log('    ' + c.dim('- It does not mean a future install will not introduce something.'));
  console.log('    ' + c.dim('- It only means the specific files we checked, for the specific patterns'));
  console.log('    ' + c.dim('  we know about today, came back clean.'));
  console.log('');
  console.log('  ' + c.bold('This tool is one layer. Pair it with:'));
  console.log('    ' + c.dim('- min-release-age=3 in your .npmrc (or use pnpm 11 defaults)'));
  console.log('    ' + c.dim('- ignore-scripts=true (with the binding.gyp caveat)'));
  console.log('    ' + c.dim('- Secrets manager references (${ENV_VAR}, op://) for MCP env values'));
  console.log('    ' + c.dim('- Rerunning this tool after every news cycle that names a new variant'));
  console.log('');
  console.log('  ' + c.dim('Full background: https://shaunbonk.com/articles/your-mcp-config-is-the-new-env'));
  console.log('');

  process.exitCode = findings.problem.length > 0 ? 2 : (findings.review.length > 0 ? 1 : 0);
}

main().catch((e) => {
  console.error(c.red('Unexpected error: ') + e.message);
  process.exit(3);
});
