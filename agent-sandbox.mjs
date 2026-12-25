#!/usr/bin/env node
// Agent Sandbox — a zero-install seatbelt for coding agents.
// Runs one command with a scrubbed environment (no real secrets), a fake
// HOME, a command/network policy check before anything executes, a
// before/after workspace snapshot diff, and a hash-chained audit log of
// every decision. 100% local, zero dependencies, no network of its own.
//
// Honest limit: this is a seatbelt, not OS isolation. It cannot stop a
// determined process from opening a socket or reading a file by absolute
// path — for hard isolation use a container/VM sandbox. What it does do:
// secrets never enter the child env, dangerous commands are refused
// before they run, and everything that happened is logged and diffed.
import { spawn } from "node:child_process";
import { createHash } from "node:crypto";
import {
  existsSync, mkdirSync, readdirSync, readFileSync, statSync,
  appendFileSync, writeFileSync, mkdtempSync, rmSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { basename, dirname, isAbsolute, join, relative, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";

// === AGENT SANDBOX CORE START ===
// Pure policy/audit logic. Embedded verbatim into index.html by
// scripts/build-demo.mjs so the browser demo and the CLI never drift.

const DEFAULT_POLICY = {
  // Only these env vars may enter the child. Everything else is dropped,
  // and secret-looking names are dropped even if listed here.
  envAllow: ["PATH", "LANG", "LC_ALL", "TERM", "TZ", "NODE_ENV", "CI"],
  // If non-empty, only these commands may run (basename match).
  commandAllow: [],
  // Always refused, even if allowlisted.
  commandDeny: ["sudo", "su", "doas", "shutdown", "reboot", "mkfs", "dd"],
  // Network tools: refused unless network.mode is "allowlist" AND every
  // host named in the arguments is on network.hosts.
  networkTools: ["curl", "wget", "ssh", "scp", "sftp", "nc", "ncat", "netcat", "telnet", "ftp", "rsync"],
  network: { mode: "off", hosts: [] },
  // Workspace paths the child must not create/change/delete (glob-ish:
  // "*" matches within a segment, trailing "/" means the whole folder).
  forbiddenPaths: [".env", ".env.*", "*.pem", "*.key", "id_rsa*", ".ssh/", ".aws/", ".git/config", ".git/hooks/"],
  timeoutMs: 120000,
  maxOutputBytes: 65536,
};

const SECRET_ENV_RE = /(KEY|TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIAL|AUTH|PRIVATE|SESSION|COOKIE|API_?KEY|ACCESS|CERT|SIGNING|WEBHOOK|DSN|DATABASE_URL|CONNECTION)/i;
const SHELL_WRAPPERS = new Set(["sh", "bash", "zsh", "fish", "cmd", "powershell", "pwsh"]);
const DESTRUCTIVE_RE = [
  { re: /\brm\s+(-[a-z]*r[a-z]*f|-[a-z]*f[a-z]*r)\b/i, why: "recursive force delete" },
  { re: /\bchmod\s+(-R\s+)?777\b/, why: "world-writable permissions" },
  { re: />\s*\/dev\/(sd|nvme|hd)/, why: "writing to a raw disk device" },
  { re: /\bgit\s+push\b.*(--force|-f)\b/, why: "force push rewrites remote history" },
  { re: /\bgit\s+reset\s+--hard\b/, why: "hard reset discards work" },
];
const SECRET_FILE_RE = /(^|[\/\\])(\.env(\..*)?|\.ssh|\.aws|\.gnupg|id_rsa.*|id_ed25519.*|.*\.pem|.*\.key|credentials.*)$/i;

function normalizePolicy(input) {
  const p = { ...DEFAULT_POLICY, ...(input && typeof input === "object" ? input : {}) };
  p.network = { ...DEFAULT_POLICY.network, ...(p.network || {}) };
  for (const k of ["envAllow", "commandAllow", "commandDeny", "networkTools", "forbiddenPaths"]) {
    p[k] = Array.isArray(p[k]) ? p[k].map(String) : [...DEFAULT_POLICY[k]];
  }
  p.network.hosts = Array.isArray(p.network.hosts) ? p.network.hosts.map((h) => String(h).toLowerCase()) : [];
  p.network.mode = p.network.mode === "allowlist" ? "allowlist" : "off";
  p.timeoutMs = Number.isFinite(p.timeoutMs) && p.timeoutMs > 0 ? p.timeoutMs : DEFAULT_POLICY.timeoutMs;
  p.maxOutputBytes = Number.isFinite(p.maxOutputBytes) && p.maxOutputBytes > 0 ? p.maxOutputBytes : DEFAULT_POLICY.maxOutputBytes;
  return p;
}

function parsePolicy(text) {
  if (!text || !String(text).trim()) return { policy: normalizePolicy(null), error: null };
  try {
    return { policy: normalizePolicy(JSON.parse(text)), error: null };
  } catch (e) {
    return { policy: null, error: `policy is not valid JSON: ${e.message}` };
  }
}

// env: object (name->value) or array of names. Values are never inspected
// for the decision and never returned for dropped vars.
function scrubEnv(env, policy) {
  const names = Array.isArray(env) ? env.map(String) : Object.keys(env || {});
  const allow = new Set(policy.envAllow);
  const kept = [], dropped = [];
  for (const name of names) {
    if (SECRET_ENV_RE.test(name)) dropped.push({ name, reason: "secret-looking name — never passed, even if allowlisted" });
    else if (!allow.has(name)) dropped.push({ name, reason: "not on the env allowlist" });
    else kept.push(name);
  }
  return { kept: kept.sort(), dropped: dropped.sort((a, b) => a.name.localeCompare(b.name)) };
}

function commandName(argv0) {
  return String(argv0 || "").split(/[\/\\]/).pop().toLowerCase().replace(/\.(exe|cmd|bat)$/, "");
}

function hostsInArgs(args) {
  const hosts = [];
  for (const a of args) {
    for (const m of String(a).matchAll(/https?:\/\/([^\/\s:'"]+)/gi)) hosts.push(m[1].toLowerCase());
    // user@host / user@host:path only — a bare "file.mjs" is not a host.
    const ssh = String(a).match(/^[\w.-]+@([a-z0-9.-]+\.[a-z]{2,})(?::.*)?$/i);
    if (ssh) hosts.push(ssh[1].toLowerCase());
  }
  return [...new Set(hosts)];
}

// findings: {level: "block"|"warn", code, message}
function checkCommand(argv, policy) {
  const findings = [];
  const add = (level, code, message) => findings.push({ level, code, message });
  if (!Array.isArray(argv) || argv.length === 0 || !String(argv[0]).trim()) {
    add("block", "empty-command", "No command given.");
    return findings;
  }
  const cmd = commandName(argv[0]);
  const args = argv.slice(1).map(String);
  const joined = argv.map(String).join(" ");

  if (policy.commandDeny.map((c) => c.toLowerCase()).includes(cmd)) {
    add("block", "denied-command", `"${cmd}" is on the deny list.`);
  }
  if (policy.commandAllow.length && !policy.commandAllow.map((c) => c.toLowerCase()).includes(cmd)) {
    add("block", "not-allowlisted", `"${cmd}" is not on the command allowlist (${policy.commandAllow.join(", ")}).`);
  }
  if (SHELL_WRAPPERS.has(cmd) && args.some((a) => a === "-c" || a === "/c" || a === "-Command")) {
    add("block", "shell-wrapper", "Shell wrappers (sh -c …) hide the real command from policy checks. Run the command directly.");
  }
  for (const d of DESTRUCTIVE_RE) {
    if (d.re.test(joined)) add("block", "destructive", `Destructive pattern: ${d.why}.`);
  }
  for (const a of args) {
    if (SECRET_FILE_RE.test(a)) add("block", "secret-file-arg", `Argument points at a secret file: ${a}`);
    if (a === ".." || a.startsWith("../") || a.startsWith("..\\") || a.includes("/../")) {
      add("warn", "path-escape", `Argument climbs out of the workspace: ${a} (seatbelt cannot stop absolute-path reads — see README limits).`);
    }
    if (isAbsolutePath(a) && !a.startsWith("/usr/") && !a.startsWith("/bin/") && a !== "/dev/null") {
      add("warn", "absolute-path", `Absolute path argument: ${a}`);
    }
  }
  const isNetworkTool = policy.networkTools.map((c) => c.toLowerCase()).includes(cmd);
  const hosts = hostsInArgs(args);
  if (isNetworkTool || hosts.length) {
    if (policy.network.mode !== "allowlist") {
      add("block", "network-off", `Network is off in this policy${isNetworkTool ? ` and "${cmd}" is a network tool` : ""}${hosts.length ? ` (hosts named: ${hosts.join(", ")})` : ""}.`);
    } else {
      const bad = hosts.filter((h) => !policy.network.hosts.includes(h));
      if (bad.length) add("block", "host-not-allowlisted", `Host(s) not on the network allowlist: ${bad.join(", ")} (allowed: ${policy.network.hosts.join(", ") || "none"}).`);
      else if (isNetworkTool && !hosts.length) add("warn", "network-tool-no-host", `"${cmd}" is a network tool but names no host we can check.`);
      else add("warn", "network-allowed", `Network allowed to: ${hosts.join(", ")}. Intent check only — the seatbelt cannot enforce sockets.`);
    }
  }
  if (/\|\s*(sh|bash|zsh)\b/.test(joined) || /\b(curl|wget)\b[^|]*\|\s*\w+/.test(joined)) {
    add("block", "pipe-to-shell", "Piping a download into a shell/interpreter is refused.");
  }
  return findings;
}

function isAbsolutePath(a) {
  return a.startsWith("/") || /^[a-zA-Z]:[\\\/]/.test(a);
}

function globToRegExp(glob) {
  const esc = glob.replace(/[.+^${}()|[\]\\]/g, "\\$&").replace(/\*/g, "[^/]*").replace(/\?/g, "[^/]");
  return new RegExp(`^${esc}$`, "i");
}

function isForbiddenPath(relPath, policy) {
  const p = String(relPath).replace(/\\/g, "/").replace(/^\.\//, "");
  for (const pat of policy.forbiddenPaths) {
    if (pat.endsWith("/")) {
      if (p === pat.slice(0, -1) || p.startsWith(pat) || p.includes(`/${pat}`)) return pat;
    } else if (pat.includes("/")) {
      if (globToRegExp(pat).test(p)) return pat;
    } else if (globToRegExp(pat).test(p.split("/").pop())) {
      return pat;
    }
  }
  return null;
}

// before/after: {relPath: hashString}
function diffSnapshots(before, after, policy) {
  const added = [], changed = [], deleted = [], forbidden = [];
  for (const k of Object.keys(after)) {
    if (!(k in before)) added.push(k);
    else if (before[k] !== after[k]) changed.push(k);
  }
  for (const k of Object.keys(before)) if (!(k in after)) deleted.push(k);
  for (const k of [...added, ...changed, ...deleted]) {
    const pat = isForbiddenPath(k, policy);
    if (pat) forbidden.push({ path: k, pattern: pat });
  }
  return { added: added.sort(), changed: changed.sort(), deleted: deleted.sort(), forbidden };
}

const REDACTIONS = [
  [/\b(sk-ant-[A-Za-z0-9_-]{8,}|sk-[A-Za-z0-9_-]{16,})\b/g, "[redacted-api-key]"],
  [/\b(ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b/g, "[redacted-github-token]"],
  [/\b(AKIA[0-9A-Z]{16})\b/g, "[redacted-aws-key]"],
  [/\b(xox[baprs]-[A-Za-z0-9-]{10,})\b/g, "[redacted-slack-token]"],
  [/\b(Bearer\s+)[A-Za-z0-9._-]{12,}/g, "$1[redacted]"],
  [/((?:password|passwd|secret|token|api[_-]?key)\s*[:=]\s*)\S+/gi, "$1[redacted]"],
  [/(https?:\/\/)[^@\s\/]+@/g, "$1[redacted]@"],
];
function redact(text) {
  let out = String(text ?? "");
  for (const [re, rep] of REDACTIONS) out = out.replace(re, rep);
  return out;
}

// --- SHA-256 (pure JS, so browser demo and CLI hash identically) ---
function sha256Hex(ascii) {
  const K = [0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2];
  let h = [0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19];
  const bytes = new TextEncoder().encode(ascii);
  const bitLen = bytes.length * 8;
  const padded = new Uint8Array(((bytes.length + 9 + 63) >> 6) << 6);
  padded.set(bytes); padded[bytes.length] = 0x80;
  const dv = new DataView(padded.buffer);
  dv.setUint32(padded.length - 4, bitLen >>> 0);
  dv.setUint32(padded.length - 8, Math.floor(bitLen / 4294967296));
  const w = new Uint32Array(64);
  const rotr = (x, n) => (x >>> n) | (x << (32 - n));
  for (let off = 0; off < padded.length; off += 64) {
    for (let i = 0; i < 16; i++) w[i] = dv.getUint32(off + i * 4);
    for (let i = 16; i < 64; i++) {
      const s0 = rotr(w[i-15],7) ^ rotr(w[i-15],18) ^ (w[i-15] >>> 3);
      const s1 = rotr(w[i-2],17) ^ rotr(w[i-2],19) ^ (w[i-2] >>> 10);
      w[i] = (w[i-16] + s0 + w[i-7] + s1) | 0;
    }
    let [a,b,c,d,e,f,g,hh] = h;
    for (let i = 0; i < 64; i++) {
      const S1 = rotr(e,6) ^ rotr(e,11) ^ rotr(e,25);
      const ch = (e & f) ^ (~e & g);
      const t1 = (hh + S1 + ch + K[i] + w[i]) | 0;
      const S0 = rotr(a,2) ^ rotr(a,13) ^ rotr(a,22);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const t2 = (S0 + maj) | 0;
      hh=g; g=f; f=e; e=(d+t1)|0; d=c; c=b; b=a; a=(t1+t2)|0;
    }
    h = h.map((v, i) => (v + [a,b,c,d,e,f,g,hh][i]) | 0);
  }
  return h.map((v) => (v >>> 0).toString(16).padStart(8, "0")).join("");
}

function canonical(value) {
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(canonical).join(",")}]`;
  return `{${Object.keys(value).sort().map((k) => `${JSON.stringify(k)}:${canonical(value[k])}`).join(",")}}`;
}

// Audit entries are hash-chained: each entry commits to the previous
// entry's hash, so editing or deleting a line breaks verification.
function makeAuditEntry(prevHash, seq, event) {
  const body = { seq, prev: prevHash || "GENESIS", ...event };
  return { ...body, hash: sha256Hex(canonical(body)) };
}

function verifyChain(entries) {
  let prev = "GENESIS";
  for (let i = 0; i < entries.length; i++) {
    const e = entries[i];
    if (e.seq !== i) return { ok: false, at: i, reason: `seq is ${e.seq}, expected ${i} (line deleted or reordered?)` };
    if (e.prev !== prev) return { ok: false, at: i, reason: "prev hash does not match the previous entry" };
    const { hash, ...body } = e;
    if (sha256Hex(canonical(body)) !== hash) return { ok: false, at: i, reason: "entry content was edited after logging" };
    prev = hash;
  }
  return { ok: true, entries: entries.length, head: prev };
}

function planRun({ argv, env, policy }) {
  const findings = checkCommand(argv, policy);
  const envResult = scrubEnv(env ?? [], policy);
  const blocks = findings.filter((f) => f.level === "block");
  const warns = findings.filter((f) => f.level === "warn");
  const verdict = blocks.length ? "BLOCKED" : warns.length ? "REVIEW" : "READY";
  return { verdict, argv: (argv || []).map(String), findings, env: envResult, policy };
}

function renderPlan(plan) {
  const lines = [];
  lines.push(`Verdict: ${plan.verdict}`);
  lines.push(`Command: ${plan.argv.join(" ") || "(none)"}`);
  if (plan.findings.length) {
    lines.push("", "Policy findings:");
    for (const f of plan.findings) lines.push(`  ${f.level === "block" ? "✗" : "!"} [${f.code}] ${f.message}`);
  } else lines.push("", "Policy findings: none.");
  lines.push("", `Env kept (${plan.env.kept.length}): ${plan.env.kept.join(", ") || "none"}`);
  const secretDrops = plan.env.dropped.filter((d) => d.reason.startsWith("secret"));
  lines.push(`Env dropped (${plan.env.dropped.length}, incl. ${secretDrops.length} secret-looking): ${plan.env.dropped.map((d) => d.name).join(", ") || "none"}`);
  lines.push("", "Seatbelt, not OS isolation: env is scrubbed and HOME is faked, but a determined process can still open sockets / read absolute paths. Use a container/VM sandbox for hard isolation.");
  return lines.join("\n");
}

function renderReport(report) {
  const lines = [renderPlan(report.plan), ""];
  if (report.ran) {
    lines.push(`Ran: yes — exit ${report.exitCode}${report.timedOut ? " (TIMED OUT, killed)" : ""}, ${report.durationMs}ms`);
    lines.push(`Workspace changes: +${report.diff.added.length} added, ~${report.diff.changed.length} changed, -${report.diff.deleted.length} deleted`);
    for (const p of report.diff.added) lines.push(`  + ${p}`);
    for (const p of report.diff.changed) lines.push(`  ~ ${p}`);
    for (const p of report.diff.deleted) lines.push(`  - ${p}`);
    if (report.diff.forbidden.length) {
      lines.push("", "⚠ FORBIDDEN PATHS TOUCHED:");
      for (const f of report.diff.forbidden) lines.push(`  ${f.path} (matches ${f.pattern})`);
    }
  } else {
    lines.push("Ran: no — blocked by policy before execution.");
  }
  if (report.logPath) lines.push("", `Audit log: ${report.logPath} (verify: node agent-sandbox.mjs verify ${report.logPath})`);
  return lines.join("\n");
}
// === AGENT SANDBOX CORE END ===

// ---------- Node-only runner ----------
const SKIP_DIRS = new Set([".git", "node_modules", ".agent-sandbox"]);
const MAX_SNAPSHOT_FILES = 20000;
const MAX_HASH_BYTES = 5 * 1024 * 1024;

export function snapshotWorkspace(root) {
  const out = {};
  let count = 0;
  const walk = (dir) => {
    let entries;
    try { entries = readdirSync(dir, { withFileTypes: true }); } catch { return; }
    for (const e of entries) {
      if (count >= MAX_SNAPSHOT_FILES) return;
      const full = join(dir, e.name);
      const rel = relative(root, full).split(sep).join("/");
      if (e.isDirectory()) {
        if (e.name === ".git" && dir === root) {
          // Track only the trust-handoff files inside .git, not its objects.
          for (const sub of ["config", "hooks"]) {
            const p = join(full, sub);
            if (!existsSync(p)) continue;
            if (statSync(p).isDirectory()) walk(p);
            else { try { out[`.git/${sub}`] = createHash("sha256").update(readFileSync(p)).digest("hex").slice(0, 16); } catch { out[`.git/${sub}`] = "unreadable"; } }
          }
        } else if (!SKIP_DIRS.has(e.name)) walk(full);
      }
      else if (e.isFile()) {
        count++;
        try {
          const st = statSync(full);
          out[rel] = st.size <= MAX_HASH_BYTES
            ? createHash("sha256").update(readFileSync(full)).digest("hex").slice(0, 16)
            : `big:${st.size}:${Math.round(st.mtimeMs)}`;
        } catch { out[rel] = "unreadable"; }
      } else if (e.isSymbolicLink()) {
        out[rel] = "symlink";
      }
    }
  };
  walk(root);
  return out;
}

export function appendAudit(logPath, event) {
  let entries = [];
  if (existsSync(logPath)) {
    entries = readFileSync(logPath, "utf8").split("\n").filter(Boolean).map((l) => JSON.parse(l));
    const v = verifyChain(entries);
    if (!v.ok) throw new Error(`existing audit log fails verification at entry ${v.at}: ${v.reason} — refusing to extend a broken chain`);
  }
  const prev = entries.length ? entries[entries.length - 1].hash : "GENESIS";
  const entry = makeAuditEntry(prev, entries.length, event);
  mkdirSync(dirname(resolve(logPath)), { recursive: true });
  appendFileSync(logPath, JSON.stringify(entry) + "\n");
  return entry;
}

export async function runSandboxed({ argv, policy, workspace, logPath, env = process.env }) {
  const plan = planRun({ argv, env: Object.keys(env), policy });
  const started = new Date().toISOString();
  if (plan.verdict === "BLOCKED") {
    if (logPath) appendAudit(logPath, { ts: started, type: "blocked", argv: plan.argv, findings: plan.findings, envDropped: plan.env.dropped.map((d) => d.name) });
    return { plan, ran: false, exitCode: 2, logPath };
  }
  const root = resolve(workspace || ".");
  const before = snapshotWorkspace(root);
  const fakeHome = mkdtempSync(join(tmpdir(), "agent-sandbox-home-"));
  const childEnv = {};
  for (const name of plan.env.kept) if (env[name] !== undefined) childEnv[name] = env[name];
  childEnv.HOME = fakeHome;
  childEnv.USERPROFILE = fakeHome;
  childEnv.AGENT_SANDBOX = "1";
  // Point tool config dirs at the fake home so agents don't read real logins.
  childEnv.XDG_CONFIG_HOME = join(fakeHome, ".config");
  childEnv.XDG_CACHE_HOME = join(fakeHome, ".cache");

  const t0 = Date.now();
  const result = await new Promise((resolvePromise) => {
    let out = "", err = "", timedOut = false, settled = false;
    const child = spawn(argv[0], argv.slice(1), { cwd: root, env: childEnv, shell: false, windowsHide: true });
    const timer = setTimeout(() => { timedOut = true; child.kill("SIGKILL"); }, policy.timeoutMs);
    const cap = (s) => (s.length > policy.maxOutputBytes ? s.slice(0, policy.maxOutputBytes) + "\n[output truncated]" : s);
    child.stdout?.on("data", (d) => { out = cap(out + d.toString()); });
    child.stderr?.on("data", (d) => { err = cap(err + d.toString()); });
    child.on("error", (e) => { if (!settled) { settled = true; clearTimeout(timer); resolvePromise({ code: 127, out, err: err + String(e.message), timedOut }); } });
    child.on("close", (code) => { if (!settled) { settled = true; clearTimeout(timer); resolvePromise({ code: code ?? 1, out, err, timedOut }); } });
  });
  const durationMs = Date.now() - t0;
  const after = snapshotWorkspace(root);
  const diff = diffSnapshots(before, after, policy);
  try { rmSync(fakeHome, { recursive: true, force: true }); } catch { /* temp home cleanup is best-effort */ }
  const report = {
    plan, ran: true, exitCode: result.code, timedOut: result.timedOut, durationMs, diff,
    stdout: redact(result.out), stderr: redact(result.err), logPath,
  };
  if (logPath) {
    appendAudit(logPath, {
      ts: started, type: "run", argv: plan.argv, verdict: plan.verdict,
      findings: plan.findings, envKept: plan.env.kept, envDropped: plan.env.dropped.map((d) => d.name),
      exitCode: result.code, timedOut: result.timedOut, durationMs,
      diff: { added: diff.added, changed: diff.changed, deleted: diff.deleted, forbidden: diff.forbidden },
      stdoutTail: report.stdout.slice(-2000), stderrTail: report.stderr.slice(-2000),
    });
  }
  if (diff.forbidden.length) report.exitCode = 3;
  return report;
}

export {
  DEFAULT_POLICY, normalizePolicy, parsePolicy, scrubEnv, checkCommand, planRun,
  diffSnapshots, isForbiddenPath, redact, sha256Hex, canonical,
  makeAuditEntry, verifyChain, renderPlan, renderReport, hostsInArgs,
};

// ---------- CLI ----------
const USAGE = `Agent Sandbox — seatbelt runner for coding agents (no real secrets, policy-checked, audit-logged)

Usage:
  node agent-sandbox.mjs plan   [--policy f] -- <command...>
  node agent-sandbox.mjs run    [--policy f] [--workspace dir] [--log f] [--timeout ms] -- <command...>
  node agent-sandbox.mjs verify <audit-log.jsonl>
  node agent-sandbox.mjs init-policy [file]

Options:
  --json          machine-readable output
Exit codes: 0 ok · 2 blocked by policy · 3 forbidden path touched · otherwise the child's exit code`;

function parseArgs(args) {
  const opts = { json: false };
  const rest = [];
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === "--") { rest.push(...args.slice(i + 1)); break; }
    else if (a === "--json") opts.json = true;
    else if (a === "--policy") opts.policy = args[++i];
    else if (a === "--workspace") opts.workspace = args[++i];
    else if (a === "--log") opts.log = args[++i];
    else if (a === "--timeout") opts.timeout = Number(args[++i]);
    else rest.push(a);
  }
  return { opts, rest };
}

async function main() {
  const [cmd, ...args] = process.argv.slice(2);
  const { opts, rest } = parseArgs(args);
  let policy = normalizePolicy(null);
  if (opts.policy) {
    const parsed = parsePolicy(readFileSync(opts.policy, "utf8"));
    if (parsed.error) { console.error(parsed.error); process.exit(2); }
    policy = parsed.policy;
  }
  if (opts.timeout) policy.timeoutMs = opts.timeout;

  if (cmd === "plan") {
    const plan = planRun({ argv: rest, env: Object.keys(process.env), policy });
    console.log(opts.json ? JSON.stringify(plan, null, 2) : renderPlan(plan));
    process.exit(plan.verdict === "BLOCKED" ? 2 : 0);
  } else if (cmd === "run") {
    const logPath = opts.log || join(resolve(opts.workspace || "."), ".agent-sandbox", "audit.jsonl");
    const report = await runSandboxed({ argv: rest, policy, workspace: opts.workspace || ".", logPath });
    if (opts.json) console.log(JSON.stringify(report, null, 2));
    else {
      if (report.stdout) process.stdout.write(report.stdout.endsWith("\n") ? report.stdout : report.stdout + "\n");
      if (report.stderr) process.stderr.write(report.stderr.endsWith("\n") ? report.stderr : report.stderr + "\n");
      console.log(renderReport(report));
    }
    process.exit(report.exitCode);
  } else if (cmd === "verify") {
    const file = rest[0];
    if (!file || !existsSync(file)) { console.error("verify needs an existing audit log file"); process.exit(2); }
    let entries;
    try { entries = readFileSync(file, "utf8").split("\n").filter(Boolean).map((l) => JSON.parse(l)); }
    catch (e) { console.error(`log is not valid JSONL: ${e.message}`); process.exit(2); }
    const v = verifyChain(entries);
    console.log(opts.json ? JSON.stringify(v, null, 2)
      : v.ok ? `✓ Audit chain OK — ${v.entries} entries, head ${String(v.head).slice(0, 16)}…`
             : `✗ Audit chain BROKEN at entry ${v.at}: ${v.reason}`);
    process.exit(v.ok ? 0 : 2);
  } else if (cmd === "init-policy") {
    const file = rest[0] || "agent-sandbox.policy.json";
    if (existsSync(file)) { console.error(`${file} already exists — not overwriting`); process.exit(2); }
    writeFileSync(file, JSON.stringify(DEFAULT_POLICY, null, 2) + "\n");
    console.log(`Wrote ${file} — edit it, then: node agent-sandbox.mjs run --policy ${file} -- <agent command>`);
  } else {
    console.log(USAGE);
    process.exit(cmd ? 2 : 0);
  }
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main().catch((e) => { console.error(e.message); process.exit(2); });
}
