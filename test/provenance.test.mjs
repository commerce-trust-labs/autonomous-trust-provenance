import { test, before } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, mkdtempSync, writeFileSync } from "node:fs";
import { join, dirname } from "node:path";
import { tmpdir } from "node:os";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import Ajv2020 from "ajv/dist/2020.js";
import addFormats from "ajv-formats";

import { generateSigningKeyPair } from "../src/dsse.js";
import { createEvidenceAttestation, assembleBundle } from "../src/attest.js";
import { evaluateGate } from "../src/gate.js";

const here = dirname(fileURLToPath(import.meta.url));
const repoRoot = join(here, "..");

const EXECUTOR = { type: "agent", id: "agt:executor" };
const CI = { type: "service", id: "svc:ci-runner" };
const REVIEWER = { type: "human", id: "hum:reviewer" };

let trusted, rogue, policy, validateBundle, validateVerdict;

function makePolicy(trustedKeys) {
  return {
    policyId: "provenance-gate",
    policyVersion: "1.4.0",
    trustedKeys,
    maxEvidenceAgeSeconds: 3600,
    verdictTtlSeconds: 600,
    tiers: {
      R0: { requiredEvidence: [], onComplete: "allow" },
      R1: { requiredEvidence: ["test"], onComplete: "allow" },
      R2: { requiredEvidence: ["test", "review"], onComplete: "allow", approverRole: "senior-engineer" },
      R3: { requiredEvidence: ["test", "review", "approval"], onComplete: "require_gate", approverRole: "release-manager" },
    },
  };
}

// A signed test+review pair produced by CI and a human reviewer — the honest case.
function honestEvidence({ signWith = trusted, producedAt = new Date().toISOString() } = {}) {
  const testAtt = createEvidenceAttestation(
    { contentBytes: Buffer.from('{"suite":"unit","passed":42,"failed":0}'), name: "test-results.json", type: "test", status: "pass", producedBy: CI, producedAt, taskRef: "task_prov0001" },
    signWith.privatePem,
  );
  const reviewAtt = createEvidenceAttestation(
    { contentBytes: Buffer.from("APPROVED: change is consistent with ADR-12"), name: "review.txt", type: "review", status: "pass", producedBy: REVIEWER, producedAt, taskRef: "task_prov0001" },
    signWith.privatePem,
  );
  return [testAtt, reviewAtt];
}

function gateOn(attestations, { tier = "R2", requiredTypes = ["test", "review"], mutateBundle, mutateItems } = {}) {
  let items = attestations.map((a) => a.item);
  if (mutateItems) items = mutateItems(items);
  const bundle = assembleBundle({ taskRef: "task_prov0001", items, requiredTypes, producedAt: new Date().toISOString() });
  if (mutateBundle) mutateBundle(bundle);
  return evaluateGate({
    bundle,
    envelopes: attestations.map((a) => a.envelopeBytes),
    policy,
    riskTier: tier,
    executor: EXECUTOR,
  });
}

before(() => {
  trusted = generateSigningKeyPair();
  rogue = generateSigningKeyPair();
  policy = makePolicy({ [trusted.keyid]: trusted.publicPem });

  const schemaDir = join(repoRoot, "node_modules", "autonomous-trust-contracts", "schemas", "v1");
  const ajv = new Ajv2020({ strict: true, strictRequired: false, allErrors: true });
  addFormats(ajv);
  ajv.addSchema(JSON.parse(readFileSync(join(schemaDir, "common.schema.json"), "utf8")));
  validateBundle = ajv.compile(JSON.parse(readFileSync(join(schemaDir, "evidence-bundle.schema.json"), "utf8")));
  validateVerdict = ajv.compile(JSON.parse(readFileSync(join(schemaDir, "policy-verdict.schema.json"), "utf8")));
});

test("verified evidence at R2 yields allow, and both documents conform to the published contracts", () => {
  const atts = honestEvidence();
  const bundle = assembleBundle({ taskRef: "task_prov0001", items: atts.map((a) => a.item), requiredTypes: ["test", "review"], producedAt: new Date().toISOString() });
  assert.ok(validateBundle(bundle), JSON.stringify(validateBundle.errors));

  const { verdict, violations } = gateOn(atts);
  assert.deepEqual(violations, []);
  assert.equal(verdict.decision, "allow");
  assert.ok(validateVerdict(verdict), JSON.stringify(validateVerdict.errors));
  assert.ok(Date.parse(verdict.expiresAt) > Date.parse(verdict.issuedAt), "verdicts expire — no standing permission");
});

test("a bundle item that disagrees with its signed statement is denied (tamper: fail flipped to pass)", () => {
  const failedTest = createEvidenceAttestation(
    { contentBytes: Buffer.from('{"passed":40,"failed":2}'), name: "test-results.json", type: "test", status: "fail", producedBy: CI, producedAt: new Date().toISOString(), taskRef: "task_prov0001" },
    trusted.privatePem,
  );
  const [, review] = honestEvidence();
  const { verdict, violations } = gateOn([failedTest, review], {
    mutateItems: (items) => items.map((i) => (i.type === "test" ? { ...i, status: "pass" } : i)),
  });
  assert.equal(verdict.decision, "deny");
  assert.ok(violations.some((v) => v.includes("disagrees with its signed statement")), violations.join("; "));
});

test("evidence signed by an untrusted key is denied — provenance requires a trusted signer", () => {
  const { verdict, violations } = gateOn(honestEvidence({ signWith: rogue }));
  assert.equal(verdict.decision, "deny");
  assert.ok(violations.some((v) => v.includes("no signature from a trusted key")), violations.join("; "));
});

test("executor-authored evidence is denied — separation of duties is structural", () => {
  const selfServing = createEvidenceAttestation(
    { contentBytes: Buffer.from("looks great, ship it"), name: "review.txt", type: "review", status: "pass", producedBy: EXECUTOR, producedAt: new Date().toISOString(), taskRef: "task_prov0001" },
    trusted.privatePem,
  );
  const [testAtt] = honestEvidence();
  const { verdict, violations } = gateOn([testAtt, selfServing]);
  assert.equal(verdict.decision, "deny");
  assert.ok(violations.some((v) => v.includes("separation of duties")), violations.join("; "));
});

test("stale evidence is denied — trust decays", () => {
  const old = new Date(Date.now() - 7200 * 1000).toISOString();
  const { verdict, violations } = gateOn(honestEvidence({ producedAt: old }));
  assert.equal(verdict.decision, "deny");
  assert.ok(violations.some((v) => v.includes("stale")), violations.join("; "));
});

test("unattested evidence is denied even when the bundle looks complete", () => {
  const atts = honestEvidence();
  const { verdict, violations } = gateOn(atts, {
    mutateItems: (items) => items.map((i) => (i.type === "review" ? { ...i, attestation: undefined } : i)),
    mutateBundle: (b) => {
      b.completeness.present = ["test", "review"];
      b.completeness.missing = [];
    },
  });
  assert.equal(verdict.decision, "deny");
  assert.ok(violations.some((v) => v.includes("no attestation")), violations.join("; "));
  assert.ok(violations.some((v) => v.includes("completeness misstated")), violations.join("; "));
});

test("missing required evidence yields require_gate with the tier's approver — humans fill the gap", () => {
  const [testAtt] = honestEvidence();
  const { verdict } = gateOn([testAtt], { tier: "R2" });
  assert.equal(verdict.decision, "require_gate");
  assert.equal(verdict.gate.approverRole, "senior-engineer");
  assert.equal(verdict.gate.riskTier, "R2");
  assert.ok(validateVerdict(verdict), JSON.stringify(validateVerdict.errors));
});

test("R3 never proceeds on evidence alone, however complete", () => {
  const approval = createEvidenceAttestation(
    { contentBytes: Buffer.from("release approved"), name: "approval.txt", type: "approval", status: "pass", producedBy: { type: "human", id: "hum:release-manager" }, producedAt: new Date().toISOString(), taskRef: "task_prov0001" },
    trusted.privatePem,
  );
  const { verdict, violations } = gateOn([...honestEvidence(), approval], { tier: "R3", requiredTypes: ["test", "review", "approval"] });
  assert.deepEqual(violations, []);
  assert.equal(verdict.decision, "require_gate");
  assert.equal(verdict.gate.approverRole, "release-manager");
});

test("CLI end-to-end: keygen → attest → bundle → gate exits 0 with an allow verdict", () => {
  const dir = mkdtempSync(join(tmpdir(), "atp-"));
  const cli = join(repoRoot, "src", "cli.js");
  const run = (cmdArgs, opts = {}) => execFileSync("node", [cli, ...cmdArgs], { encoding: "utf8", ...opts });

  run(["keygen", "--out", join(dir, "keys")]);
  writeFileSync(join(dir, "results.json"), '{"passed":42,"failed":0}');
  writeFileSync(join(dir, "review.txt"), "APPROVED");
  run(["attest", "--content", join(dir, "results.json"), "--type", "test", "--status", "pass", "--producer", "svc:ci-runner", "--producer-type", "service", "--task", "task_cli00001", "--key", join(dir, "keys", "signing.key"), "--out", join(dir, "att")]);
  run(["attest", "--content", join(dir, "review.txt"), "--type", "review", "--status", "pass", "--producer", "hum:reviewer", "--producer-type", "human", "--task", "task_cli00001", "--key", join(dir, "keys", "signing.key"), "--out", join(dir, "att")]);
  run(["bundle", "--task", "task_cli00001", "--items", join(dir, "att"), "--required", "test,review", "--out", join(dir, "bundle.json")]);

  writeFileSync(join(dir, "policy.json"), JSON.stringify({ ...makePolicy({}), trustedKeys: undefined, trustedKeyFiles: [join(dir, "keys", "signing.pub")] }));
  const out = run(["gate", "--bundle", join(dir, "bundle.json"), "--attestations", join(dir, "att"), "--policy", join(dir, "policy.json"), "--tier", "R2", "--executor", "agt:executor", "--out", join(dir, "verdict.json")]);
  const verdict = JSON.parse(out);
  assert.equal(verdict.decision, "allow");
  assert.ok(validateVerdict(JSON.parse(readFileSync(join(dir, "verdict.json"), "utf8"))), "written verdict conforms");
});
