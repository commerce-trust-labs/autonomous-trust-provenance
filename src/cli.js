#!/usr/bin/env node
// atp — attest / bundle / gate. Exit codes from `gate`: 0 allow, 2 require_gate, 1 deny.

import { readFileSync, writeFileSync, mkdirSync, readdirSync } from "node:fs";
import { join, basename } from "node:path";
import { generateSigningKeyPair, keyId } from "./dsse.js";
import { createEvidenceAttestation, assembleBundle } from "./attest.js";
import { evaluateGate, EXIT_CODES } from "./gate.js";

function parseArgs(argv) {
  const args = { _: [] };
  for (let i = 0; i < argv.length; i++) {
    if (argv[i].startsWith("--")) args[argv[i].slice(2)] = argv[++i];
    else args._.push(argv[i]);
  }
  return args;
}

function need(args, names) {
  for (const n of names) if (!args[n]) fail(`missing --${n}`);
}

function fail(msg) {
  console.error(`atp: ${msg}`);
  process.exit(1);
}

const [cmd, ...rest] = process.argv.slice(2);
const args = parseArgs(rest);

switch (cmd) {
  case "keygen": {
    need(args, ["out"]);
    mkdirSync(args.out, { recursive: true });
    const { privatePem, publicPem, keyid } = generateSigningKeyPair();
    writeFileSync(join(args.out, "signing.key"), privatePem, { mode: 0o600 });
    writeFileSync(join(args.out, "signing.pub"), publicPem);
    console.log(JSON.stringify({ keyid, privateKey: join(args.out, "signing.key"), publicKey: join(args.out, "signing.pub") }, null, 2));
    break;
  }

  case "attest": {
    need(args, ["content", "type", "status", "producer", "producer-type", "task", "key", "out"]);
    mkdirSync(args.out, { recursive: true });
    const { item, envelopeBytes } = createEvidenceAttestation(
      {
        contentBytes: readFileSync(args.content),
        name: basename(args.content),
        type: args.type,
        status: args.status,
        producedBy: { type: args["producer-type"], id: args.producer },
        producedAt: new Date().toISOString(),
        taskRef: args.task,
        uri: args.uri,
      },
      readFileSync(args.key, "utf8"),
    );
    const stem = item.digest.replace(/^sha256:/, "").slice(0, 12);
    writeFileSync(join(args.out, `${stem}.dsse.json`), envelopeBytes);
    writeFileSync(join(args.out, `${stem}.item.json`), JSON.stringify(item, null, 2) + "\n");
    console.log(JSON.stringify({ attested: item.type, digest: item.digest, attestation: item.attestation.digest }, null, 2));
    break;
  }

  case "bundle": {
    need(args, ["task", "items", "required", "out"]);
    const items = readdirSync(args.items)
      .filter((f) => f.endsWith(".item.json"))
      .map((f) => JSON.parse(readFileSync(join(args.items, f), "utf8")));
    if (items.length === 0) fail(`no *.item.json files in ${args.items}`);
    const bundle = assembleBundle({
      taskRef: args.task,
      items,
      requiredTypes: args.required.split(",").map((s) => s.trim()),
      producedAt: new Date().toISOString(),
    });
    writeFileSync(args.out, JSON.stringify(bundle, null, 2) + "\n");
    console.log(JSON.stringify({ bundleId: bundle.bundleId, items: items.length, missing: bundle.completeness.missing }, null, 2));
    break;
  }

  case "gate": {
    need(args, ["bundle", "attestations", "policy", "tier", "executor"]);
    const config = JSON.parse(readFileSync(args.policy, "utf8"));
    const trustedKeys = {};
    for (const f of config.trustedKeyFiles ?? []) {
      const pem = readFileSync(f, "utf8");
      trustedKeys[keyId(pem)] = pem;
    }
    if (args.pubkey) {
      const pem = readFileSync(args.pubkey, "utf8");
      trustedKeys[keyId(pem)] = pem;
    }
    const envelopes = readdirSync(args.attestations)
      .filter((f) => f.endsWith(".dsse.json"))
      .map((f) => readFileSync(join(args.attestations, f)));
    const { verdict } = evaluateGate({
      bundle: JSON.parse(readFileSync(args.bundle, "utf8")),
      envelopes,
      policy: { ...config, trustedKeys },
      riskTier: args.tier,
      executor: { type: "agent", id: args.executor },
    });
    if (args.out) writeFileSync(args.out, JSON.stringify(verdict, null, 2) + "\n");
    console.log(JSON.stringify(verdict, null, 2));
    process.exit(EXIT_CODES[verdict.decision]);
    break;
  }

  default:
    console.error("usage: atp <keygen|attest|bundle|gate> [--flag value ...]");
    process.exit(1);
}
