#!/usr/bin/env node
"use strict";

const crypto = require("node:crypto");
const fs = require("node:fs");

function usage() {
  console.log(`Usage: node hmac-sign.js <secret> [file|-] [--algo sha256] [--verify sig]

Generate or verify HMAC signatures for payloads using Node crypto.`);
}

const args = process.argv.slice(2);
if (args.includes("--help") || args.includes("-h") || args.length === 0) {
  usage();
  process.exit(args.length === 0 ? 1 : 0);
}

const secret = args[0];
let algo = "sha256", verify = null, file = null;
for (let i = 1; i < args.length; i++) {
  if (args[i] === "--algo" && args[i + 1]) algo = args[++i];
  else if (args[i] === "--verify" && args[i + 1]) verify = args[++i];
  else file = args[i];
}

const payload = file && file !== "-" ? fs.readFileSync(file) : fs.readFileSync(0);
const sig = crypto.createHmac(algo, secret).update(payload).digest("hex");

if (verify !== null) {
  const a = Buffer.from(sig, "hex");
  const b = Buffer.from(verify.trim(), "hex");
  const ok = a.length === b.length && crypto.timingSafeEqual(a, b);
  console.log(ok ? "VALID" : "INVALID");
  process.exit(ok ? 0 : 1);
}
console.log(sig);
