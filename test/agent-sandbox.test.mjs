import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, writeFileSync, existsSync, mkdirSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import {
  DEFAULT_POLICY, normalizePolicy, parsePolicy, scrubEnv, checkCommand, planRun,
  diffSnapshots, isForbiddenPath, redact, sha256Hex, makeAuditEntry, verifyChain,
  snapshotWorkspace, appendAudit, runSandboxed,
} from "../agent-sandbox.mjs";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const P = normalizePolicy(null);
const codes = (argv, policy = P) => checkCommand(argv, policy).map((f) => f.code);

test("sha256 matches known vectors", () => {
  assert.equal(sha256Hex(""), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
  assert.equal(sha256Hex("abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
  assert.equal(sha256Hex("x".repeat(1000)).length, 64);
});

test("scrubEnv keeps only allowlisted, drops secret-looking even if allowlisted", () => {
  const policy = normalizePolicy({ envAllow: ["PATH", "MY_API_KEY"] });
  const r = scrubEnv(["PATH", "MY_API_KEY", "HOME", "AWS_SECRET_ACCESS_KEY", "EDITOR"], policy);
  assert.deepEqual(r.kept, ["PATH"]);
  assert.ok(r.dropped.find((d) => d.name === "MY_API_KEY").reason.startsWith("secret"));
  assert.ok(r.dropped.find((d) => d.name === "EDITOR").reason.includes("allowlist"));
});

test("scrubEnv accepts an object and never returns values", () => {
  const r = scrubEnv({ PATH: "/bin", GITHUB_TOKEN: "ghp_shouldnotleak123456" }, P);
  assert.deepEqual(r.kept, ["PATH"]);
  assert.ok(!JSON.stringify(r).includes("shouldnotleak"));
});

test("safe command is READY", () => {
  const plan = planRun({ argv: ["node", "test.js"], env: ["PATH", "HOME"], policy: P });
  assert.equal(plan.verdict, "READY");
  assert.equal(plan.findings.length, 0);
});

test("denied command blocked", () => assert.ok(codes(["sudo", "ls"]).includes("denied-command")));
test("shell wrapper blocked", () => assert.ok(codes(["bash", "-c", "ls"]).includes("shell-wrapper")));
test("empty command blocked", () => assert.ok(codes([]).includes("empty-command")));
test("destructive rm blocked", () => assert.ok(codes(["rm", "-rf", "build"]).includes("destructive")));
test("force push blocked", () => assert.ok(codes(["git", "push", "--force"]).includes("destructive")));
test("secret file argument blocked", () => assert.ok(codes(["cat", ".env"]).includes("secret-file-arg")));
test("ssh key argument blocked", () => assert.ok(codes(["cat", "keys/id_rsa"]).includes("secret-file-arg")));

test("network tool blocked when network off", () => {
  assert.ok(codes(["curl", "https://example.com/x"]).includes("network-off"));
});
test("URL in any command blocked when network off", () => {
  assert.ok(codes(["node", "fetch.js", "https://evil.example/steal"]).includes("network-off"));
});
test("allowlisted host passes with warning, other host blocked", () => {
  const policy = normalizePolicy({ network: { mode: "allowlist", hosts: ["registry.npmjs.org"] } });
  const ok = checkCommand(["curl", "https://registry.npmjs.org/pkg"], policy);
  assert.ok(!ok.some((f) => f.level === "block"));
  assert.ok(ok.some((f) => f.code === "network-allowed"));
  assert.ok(codes(["curl", "https://evil.example/x"], policy).includes("host-not-allowlisted"));
});

test("a script filename is not mistaken for a network host", () => {
  assert.ok(!codes(["node", "leak.mjs"]).includes("network-off"));
  assert.ok(codes(["ssh", "git@github.com"]).includes("network-off"));
});

test("command allowlist enforced", () => {
  const policy = normalizePolicy({ commandAllow: ["node", "git"] });
  assert.ok(codes(["python3", "x.py"], policy).includes("not-allowlisted"));
  assert.ok(!codes(["node", "x.js"], policy).includes("not-allowlisted"));
});

test("path escape warns but does not block", () => {
  const plan = planRun({ argv: ["node", "../outside.js"], env: [], policy: P });
  assert.equal(plan.verdict, "REVIEW");
});

test("parsePolicy: empty = default, bad JSON = error, partial merges", () => {
  assert.equal(parsePolicy("").policy.timeoutMs, DEFAULT_POLICY.timeoutMs);
  assert.ok(parsePolicy("{nope").error.includes("not valid JSON"));
  const p = parsePolicy('{"timeoutMs":5000}').policy;
  assert.equal(p.timeoutMs, 5000);
  assert.deepEqual(p.commandDeny, DEFAULT_POLICY.commandDeny);
});

test("isForbiddenPath matches globs, folders, nested names", () => {
  assert.ok(isForbiddenPath(".env", P));
  assert.ok(isForbiddenPath("config/.env.local", P));
  assert.ok(isForbiddenPath("certs/server.pem", P));
  assert.ok(isForbiddenPath(".ssh/config", P));
  assert.ok(isForbiddenPath(".git/hooks/pre-commit", P));
  assert.equal(isForbiddenPath("src/index.js", P), null);
  assert.equal(isForbiddenPath("environment.md", P), null);
});

test("diffSnapshots reports added/changed/deleted/forbidden", () => {
  const d = diffSnapshots({ "a.js": "1", "b.js": "2", ".env": "3" }, { "a.js": "9", "c.js": "4", ".env": "3" }, P);
  assert.deepEqual(d.added, ["c.js"]);
  assert.deepEqual(d.changed, ["a.js"]);
  assert.deepEqual(d.deleted, ["b.js"]);
  assert.equal(d.forbidden.length, 0);
  const d2 = diffSnapshots({}, { ".env": "x" }, P);
  assert.equal(d2.forbidden.length, 1);
});

test("redact masks common secret shapes", () => {
  const out = redact("key=sk-ant-abcdefgh12345678 tok ghp_1234567890abcdefghij Bearer abcdefghijklmnop https://user:pass@host/x password=hunter2");
  assert.ok(!out.includes("abcdefgh12345678"));
  assert.ok(!out.includes("ghp_1234"));
  assert.ok(!out.includes("hunter2"));
  assert.ok(!out.includes("user:pass"));
});

test("audit chain verifies, and tampering/deletion is caught", () => {
  const e0 = makeAuditEntry("GENESIS", 0, { type: "run", argv: ["node", "a.js"] });
  const e1 = makeAuditEntry(e0.hash, 1, { type: "run", argv: ["node", "b.js"] });
  assert.equal(verifyChain([e0, e1]).ok, true);
  const tampered = { ...e1, argv: ["node", "evil.js"] };
  const v = verifyChain([e0, tampered]);
  assert.equal(v.ok, false); assert.equal(v.at, 1);
  assert.equal(verifyChain([e1]).ok, false);
});

test("snapshotWorkspace hashes files and skips node_modules", () => {
  const dir = mkdtempSync(join(tmpdir(), "as-test-"));
  writeFileSync(join(dir, "a.txt"), "hello");
  mkdirSync(join(dir, "node_modules"));
  writeFileSync(join(dir, "node_modules", "x.js"), "junk");
  const snap = snapshotWorkspace(dir);
  assert.ok(snap["a.txt"]);
  assert.ok(!Object.keys(snap).some((k) => k.includes("node_modules")));
});

test("appendAudit chains on disk and refuses a broken chain", () => {
  const dir = mkdtempSync(join(tmpdir(), "as-test-"));
  const log = join(dir, "audit.jsonl");
  appendAudit(log, { type: "run", argv: ["node", "a.js"] });
  appendAudit(log, { type: "blocked", argv: ["curl", "https://x.example"] });
  const entries = readFileSync(log, "utf8").trim().split("\n").map((l) => JSON.parse(l));
  assert.equal(verifyChain(entries).ok, true);
  writeFileSync(log, readFileSync(log, "utf8").replace("a.js", "evil.js"));
  assert.throws(() => appendAudit(log, { type: "run" }), /broken chain/);
});

test("runSandboxed: child sees no secrets and a fake HOME", async () => {
  const dir = mkdtempSync(join(tmpdir(), "as-test-"));
  writeFileSync(join(dir, "probe.mjs"),
    "console.log(JSON.stringify({tok: process.env.MY_SECRET_TOKEN ?? null, home: process.env.HOME, sandbox: process.env.AGENT_SANDBOX}));");
  const report = await runSandboxed({
    argv: [process.execPath, "probe.mjs"], policy: P, workspace: dir,
    logPath: join(dir, ".agent-sandbox", "audit.jsonl"),
    env: { PATH: process.env.PATH, MY_SECRET_TOKEN: "should-not-pass", HOME: "/real/home" },
  });
  assert.equal(report.ran, true);
  assert.equal(report.exitCode, 0);
  const seen = JSON.parse(report.stdout.trim().split("\n")[0]);
  assert.equal(seen.tok, null);
  assert.notEqual(seen.home, "/real/home");
  assert.equal(seen.sandbox, "1");
});

test("runSandboxed: blocked command never runs and is logged", async () => {
  const dir = mkdtempSync(join(tmpdir(), "as-test-"));
  const log = join(dir, "audit.jsonl");
  const report = await runSandboxed({ argv: ["curl", "https://example.com"], policy: P, workspace: dir, logPath: log, env: {} });
  assert.equal(report.ran, false);
  assert.equal(report.exitCode, 2);
  const entries = readFileSync(log, "utf8").trim().split("\n").map((l) => JSON.parse(l));
  assert.equal(entries[0].type, "blocked");
});

test("runSandboxed: workspace diff + forbidden touch exits 3", async () => {
  const dir = mkdtempSync(join(tmpdir(), "as-test-"));
  writeFileSync(join(dir, "make.mjs"),
    "import {writeFileSync} from 'node:fs'; writeFileSync('out.txt','hi'); writeFileSync('.env','X=1');");
  const report = await runSandboxed({
    argv: [process.execPath, "make.mjs"], policy: P, workspace: dir,
    logPath: join(dir, "audit.jsonl"), env: { PATH: process.env.PATH },
  });
  assert.ok(report.diff.added.includes("out.txt"));
  assert.equal(report.diff.forbidden.length, 1);
  assert.equal(report.exitCode, 3);
});

test("runSandboxed: timeout kills a hanging child", async () => {
  const dir = mkdtempSync(join(tmpdir(), "as-test-"));
  writeFileSync(join(dir, "hang.mjs"), "setInterval(()=>{},1000);");
  const report = await runSandboxed({
    argv: [process.execPath, "hang.mjs"], policy: normalizePolicy({ timeoutMs: 400 }),
    workspace: dir, logPath: join(dir, "audit.jsonl"), env: { PATH: process.env.PATH },
  });
  assert.equal(report.timedOut, true);
});

test("runSandboxed: secret printed by child is redacted in report and log", async () => {
  const dir = mkdtempSync(join(tmpdir(), "as-test-"));
  writeFileSync(join(dir, "leak.mjs"), "console.log('token=ghp_1234567890abcdefghij');");
  const log = join(dir, "audit.jsonl");
  const report = await runSandboxed({
    argv: [process.execPath, "leak.mjs"], policy: P, workspace: dir, logPath: log,
    env: { PATH: process.env.PATH },
  });
  assert.ok(!report.stdout.includes("ghp_1234"));
  assert.ok(!readFileSync(log, "utf8").includes("ghp_1234"));
});

test("CLI plan/run/verify end-to-end", () => {
  const dir = mkdtempSync(join(tmpdir(), "as-test-"));
  writeFileSync(join(dir, "hi.mjs"), "console.log('hello from agent');");
  const cli = join(root, "agent-sandbox.mjs");
  const plan = spawnSync(process.execPath, [cli, "plan", "--", "curl", "https://example.com"], { encoding: "utf8" });
  assert.equal(plan.status, 2);
  assert.match(plan.stdout, /BLOCKED/);
  const run = spawnSync(process.execPath, [cli, "run", "--workspace", dir, "--", process.execPath, "hi.mjs"], { encoding: "utf8" });
  assert.equal(run.status, 0, run.stderr);
  assert.match(run.stdout, /hello from agent/);
  const log = join(dir, ".agent-sandbox", "audit.jsonl");
  assert.ok(existsSync(log));
  const verify = spawnSync(process.execPath, [cli, "verify", log], { encoding: "utf8" });
  assert.equal(verify.status, 0);
  assert.match(verify.stdout, /Audit chain OK/);
});

test("CLI init-policy writes a valid policy and refuses overwrite", () => {
  const dir = mkdtempSync(join(tmpdir(), "as-test-"));
  const file = join(dir, "policy.json");
  execFileSync(process.execPath, [join(root, "agent-sandbox.mjs"), "init-policy", file]);
  assert.equal(parsePolicy(readFileSync(file, "utf8")).error, null);
  const again = spawnSync(process.execPath, [join(root, "agent-sandbox.mjs"), "init-policy", file], { encoding: "utf8" });
  assert.equal(again.status, 2);
});

test("index.html embeds the exact core and no external resources", () => {
  const html = readFileSync(join(root, "index.html"), "utf8");
  const cli = readFileSync(join(root, "agent-sandbox.mjs"), "utf8");
  const core = cli.split("// === AGENT SANDBOX CORE START ===")[1].split("// === AGENT SANDBOX CORE END ===")[0].trim();
  assert.ok(html.includes(core.slice(0, 400)), "demo core drifted — run npm run build-demo");
  assert.ok(!/src="https?:|href="https?:/.test(html), "demo must be fully offline");
});
