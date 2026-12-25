// A harmless stand-in "agent": proves what it can and cannot see.
// Run: node agent-sandbox.mjs run -- node examples/fake-agent.mjs
import { writeFileSync } from "node:fs";
console.log("HOME =", process.env.HOME);
console.log("secret-looking env vars visible:",
  Object.keys(process.env).filter((k) => /(KEY|TOKEN|SECRET|PASSWORD)/i.test(k)).join(", ") || "(none)");
writeFileSync("agent-output.txt", "the agent was here\n");
console.log("wrote agent-output.txt");
