# 🛡 Agent Sandbox

A zero-install **seatbelt** for coding agents: run one command with **no real secrets in its environment**, a fake HOME, a command/network policy checked *before* anything executes, a before/after workspace diff, and a **hash-chained audit log** of every decision.

100% local · zero dependencies · Node ≥ 18 · nothing leaves your machine.

**Live demo:** https://noctsaku.github.io/agent-sandbox/ — the same policy core as the CLI, running in your browser.

## Why

Coding agents run shell commands with your full environment: `GITHUB_TOKEN`, cloud keys, `~/.ssh`, all of it one prompt-injection away from being read or sent somewhere. Hard isolation exists — rootless podman / bubblewrap / microVM sandboxes — but it needs installs, Linux, or a paid service, so most people run agents bare.

Agent Sandbox is the layer you can use *today*, with nothing but Node:

| Layer | What it does |
|---|---|
| **Env scrub** | Only allowlisted vars enter the child. Secret-looking names (`*KEY*`, `*TOKEN*`, `*SECRET*`, …) are dropped **even if you allowlist them**. |
| **Fake HOME** | `HOME`, `XDG_CONFIG_HOME`, `XDG_CACHE_HOME` point at a throwaway temp dir, so agent logins/configs on your real home aren't read. |
| **Policy check first** | Denied commands, shell wrappers (`bash -c …`), destructive patterns (`rm -rf`, force push), secret-file arguments (`cat .env`), and network tools / URLs are refused **before** execution. |
| **Network intent** | Network is off by default. In allowlist mode, every host named in the arguments must be on your list. |
| **Workspace diff** | Files are hashed before and after; added / changed / deleted are reported, and touching forbidden paths (`.env*`, `*.pem`, `.ssh/`, `.git/hooks/`, …) fails the run with exit 3. |
| **Audit log** | Every run *and every block* appends a hash-chained JSONL entry. Edit or delete a line and `verify` breaks at that exact entry. Child output is secret-redacted before logging. |
| **Limits** | Hard timeout (kill), output cap, no shell — argv is executed directly. |

## Honest limits — read this

**A seatbelt is not OS isolation.** Env scrubbing, fake HOME, policy checks, diffing and auditing stop accidents and most prompt-injected behaviour, and they make everything that happened provable afterwards. But a determined process running as you can still open a socket or read a file by absolute path — no user-space wrapper can stop that. The tool says so in every report.

For hard isolation, use a container/VM sandbox (rootless podman, bubblewrap, a microVM) — ideally *together* with a policy/audit layer like this one. Agent Sandbox is for the very common case where the alternative is running the agent with your real secrets and no log at all.

## Usage

```bash
# See the plan without running anything
node agent-sandbox.mjs plan -- node test.js
node agent-sandbox.mjs plan -- curl https://example.com   # BLOCKED, exit 2

# Run under the seatbelt (audit log defaults to .agent-sandbox/audit.jsonl)
node agent-sandbox.mjs run -- node examples/fake-agent.mjs

# With your own policy
node agent-sandbox.mjs init-policy          # writes agent-sandbox.policy.json
node agent-sandbox.mjs run --policy agent-sandbox.policy.json -- <agent command>

# Prove the audit log wasn't edited
node agent-sandbox.mjs verify .agent-sandbox/audit.jsonl
```

Exit codes: `0` ok · `2` blocked by policy · `3` forbidden path touched · otherwise the child's own exit code. Add `--json` for machine-readable output.

Example run:

```
$ node agent-sandbox.mjs run -- node examples/fake-agent.mjs
HOME = /tmp/agent-sandbox-home-Xk29…
secret-looking env vars visible: (none)
wrote agent-output.txt
Verdict: READY
…
Workspace changes: +1 added, ~0 changed, -0 deleted
  + agent-output.txt
Audit log: …/.agent-sandbox/audit.jsonl
```

## Policy

```json
{
  "envAllow": ["PATH", "LANG", "TERM", "NODE_ENV"],
  "commandAllow": ["node", "npm", "git"],
  "commandDeny": ["sudo", "su", "doas", "shutdown", "reboot", "mkfs", "dd"],
  "network": { "mode": "allowlist", "hosts": ["registry.npmjs.org"] },
  "forbiddenPaths": [".env", ".env.*", "*.pem", "*.key", "id_rsa*", ".ssh/", ".aws/", ".git/config", ".git/hooks/"],
  "timeoutMs": 120000,
  "maxOutputBytes": 65536
}
```

See [`examples/policy.json`](examples/policy.json). Partial policies merge over the defaults; a bad policy file fails closed (exit 2, nothing runs). Extending a broken audit chain is refused.

## Develop

```bash
npm test            # 32 tests: policy, env scrub, chain tamper, real child runs, CLI end-to-end
npm run build-demo  # regenerates index.html with the exact CLI core embedded
```

The browser demo and the CLI share one core block, embedded verbatim by `scripts/build-demo.mjs`, with a test that fails if they drift.

## License

MIT — see [LICENSE](LICENSE).
