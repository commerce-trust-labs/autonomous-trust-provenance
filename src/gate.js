// The provenance gate: may this automated action proceed, and at what
// autonomy level? Input is an Evidence Bundle plus the DSSE envelopes its
// items reference; output is a contract-conformant Policy Verdict. Nothing
// is taken on assertion: every admissible item must be signed by a trusted
// key, its statement must corroborate the item field-for-field, its producer
// must not be the executor, and it must be fresh.

import { randomBytes } from "node:crypto";
import { sha256hex, verifyEnvelope } from "./dsse.js";
import { PREDICATE_TYPE } from "./attest.js";

const TIER_ORDER = ["R0", "R1", "R2", "R3"];

function indexEnvelopes(envelopeBytesList) {
  const byDigest = new Map();
  for (const bytes of envelopeBytesList) {
    byDigest.set(sha256hex(bytes), JSON.parse(bytes.toString("utf8")));
  }
  return byDigest;
}

function checkItem(item, envelopesByDigest, { trustedKeys, executor, maxEvidenceAgeSeconds, now }) {
  const label = `${item.type} (${item.digest.slice(0, 19)}…)`;

  if (!item.attestation) return `${label}: no attestation — unsigned evidence is asserted, not proven`;
  const envelope = envelopesByDigest.get(item.attestation.digest.replace(/^sha256:/, ""));
  if (!envelope) return `${label}: attestation envelope not supplied`;

  const verified = verifyEnvelope(envelope, trustedKeys);
  if (!verified.ok) return `${label}: ${verified.reason}`;

  const st = verified.statement;
  if (st._type !== "https://in-toto.io/Statement/v1" || st.predicateType !== PREDICATE_TYPE) {
    return `${label}: attestation is not an evidence statement`;
  }
  const subjectDigest = st.subject?.[0]?.digest?.sha256;
  if (`sha256:${subjectDigest}` !== item.digest) {
    return `${label}: attestation subject digest does not match the evidence digest`;
  }
  const p = st.predicate ?? {};
  if (p.evidenceType !== item.type || p.status !== item.status || p.producedBy?.id !== item.producedBy?.id) {
    return `${label}: bundle item disagrees with its signed statement (type/status/producer)`;
  }

  if (item.producedBy.id === executor.id) {
    return `${label}: produced by the executor — separation of duties violated`;
  }

  const ageSeconds = (now - Date.parse(item.producedAt)) / 1000;
  if (!(ageSeconds >= 0) || ageSeconds > maxEvidenceAgeSeconds) {
    return `${label}: evidence is stale or future-dated (age ${Math.round(ageSeconds)}s, max ${maxEvidenceAgeSeconds}s)`;
  }
  return null;
}

export function evaluateGate({ bundle, envelopes, policy, riskTier, executor, now = Date.now() }) {
  if (!TIER_ORDER.includes(riskTier)) throw new Error(`unknown risk tier: ${riskTier}`);
  const tier = policy.tiers[riskTier];
  if (!tier) throw new Error(`policy has no tier ${riskTier}`);

  const envelopesByDigest = indexEnvelopes(envelopes);
  const violations = [];
  const verifiedPass = new Set();

  for (const item of bundle.items) {
    const violation = checkItem(item, envelopesByDigest, {
      trustedKeys: policy.trustedKeys,
      executor,
      maxEvidenceAgeSeconds: policy.maxEvidenceAgeSeconds,
      now,
    });
    if (violation) violations.push(violation);
    else if (item.status === "pass") verifiedPass.add(item.type);
    else if (tier.requiredEvidence.includes(item.type)) {
      violations.push(`${item.type}: required evidence reports status "${item.status}"`);
    }
  }

  // The bundle's own completeness claim must match what verification found —
  // a bundle that overstates its evidence is itself an attack.
  const claimed = new Set(bundle.completeness.present);
  for (const t of claimed) {
    if (bundle.completeness.required.includes(t) && tier.requiredEvidence.includes(t) && !verifiedPass.has(t)) {
      violations.push(`completeness misstated: "${t}" claimed present but not verifiably passing`);
    }
  }

  const missing = tier.requiredEvidence.filter((t) => !verifiedPass.has(t));

  let decision, rationale, gate;
  if (violations.length > 0) {
    decision = "deny";
    rationale = `Evidence rejected at tier ${riskTier}: ${violations.join("; ")}.`;
  } else if (missing.length > 0) {
    decision = "require_gate";
    gate = { type: "human_approval", approverRole: tier.approverRole ?? "engineer", riskTier };
    rationale = `Tier ${riskTier} requires verified [${tier.requiredEvidence.join(", ")}]; missing [${missing.join(", ")}] — a human must supply the judgment the evidence does not.`;
  } else if (tier.onComplete === "require_gate") {
    decision = "require_gate";
    gate = { type: "human_approval", approverRole: tier.approverRole ?? "engineer", riskTier };
    rationale = `All required evidence for tier ${riskTier} is verified, but ${riskTier} actions never proceed on evidence alone by policy ${policy.policyId}.`;
  } else {
    decision = "allow";
    rationale = `All required evidence for tier ${riskTier} [${tier.requiredEvidence.join(", ") || "none"}] is signed by trusted producers, digest-verified, fresh, and independent of the executor.`;
  }

  const issuedAt = new Date(now).toISOString();
  const expiresAt = new Date(now + policy.verdictTtlSeconds * 1000).toISOString();
  const verdict = {
    contractVersion: "1.0.0",
    verdictId: `pv_${randomBytes(6).toString("hex")}`,
    taskRef: bundle.taskRef,
    decision,
    ...(gate ? { gate } : {}),
    rationale,
    policyRef: { engine: "autonomous-trust-provenance", policyId: policy.policyId, policyVersion: policy.policyVersion },
    issuedAt,
    expiresAt,
  };
  return { verdict, violations, missing };
}

export const EXIT_CODES = { allow: 0, deny: 1, require_gate: 2 };
