import { test } from "node:test";
import assert from "node:assert/strict";
import { generateSigningKeyPair } from "../src/dsse.js";
import { signVerdict, checkVerdict } from "../src/verdict.js";

const COMMIT_A = "a".repeat(40);
const COMMIT_B = "b".repeat(40);
const signer = generateSigningKeyPair();
const rogue = generateSigningKeyPair();
const trustedKeys = { [signer.keyid]: signer.publicPem };

const verdict = (overrides = {}) => ({
  verdict_version: "0.1",
  task_id: "CVE-1",
  base: "c".repeat(40),
  head: COMMIT_A,
  contract: { path: "task-contract.json", sha256: "d".repeat(64), read_from: "base" },
  verifier: { name: "ctl-verify", version: "0.1.0", sha256: "e".repeat(64) },
  checks: [{ name: "pin:P1", status: "PASS" }],
  overall: "VERIFIED",
  ...overrides,
});

test("a VERIFIED verdict signed by a trusted key allows its own commit", () => {
  const envelopeBytes = signVerdict(verdict(), signer.privatePem);
  assert.equal(checkVerdict({ envelopeBytes, trustedKeys, commit: COMMIT_A }).decision, "allow");
});

test("a verdict for one commit is refused for another", () => {
  const envelopeBytes = signVerdict(verdict(), signer.privatePem);
  const result = checkVerdict({ envelopeBytes, trustedKeys, commit: COMMIT_B });
  assert.equal(result.decision, "deny");
  assert.match(result.reasons.join(" "), /not b{40}/);
});

test("a non-VERIFIED verdict is refused", () => {
  const envelopeBytes = signVerdict(verdict({ overall: "FAILED" }), signer.privatePem);
  assert.equal(checkVerdict({ envelopeBytes, trustedKeys, commit: COMMIT_A }).decision, "deny");
});

test("a verdict signed by an untrusted key is refused", () => {
  const envelopeBytes = signVerdict(verdict(), rogue.privatePem);
  assert.equal(checkVerdict({ envelopeBytes, trustedKeys, commit: COMMIT_A }).decision, "deny");
});

test("an edited verdict body breaks the signature", () => {
  const envelope = JSON.parse(signVerdict(verdict({ overall: "FAILED" }), signer.privatePem).toString("utf8"));
  const statement = JSON.parse(Buffer.from(envelope.payload, "base64").toString("utf8"));
  statement.predicate.overall = "VERIFIED";
  envelope.payload = Buffer.from(JSON.stringify(statement), "utf8").toString("base64");
  const result = checkVerdict({ envelopeBytes: Buffer.from(JSON.stringify(envelope)), trustedKeys, commit: COMMIT_A });
  assert.equal(result.decision, "deny");
});

test("a verdict from an unpinned verifier build is refused when digests are pinned", () => {
  const envelopeBytes = signVerdict(verdict(), signer.privatePem);
  const result = checkVerdict({ envelopeBytes, trustedKeys, commit: COMMIT_A, verifierDigests: ["f".repeat(64)] });
  assert.equal(result.decision, "deny");
});

test("signing refuses a verdict without a full commit SHA", () => {
  assert.throws(() => signVerdict(verdict({ head: "main" }), signer.privatePem), /full git commit SHA/);
});
