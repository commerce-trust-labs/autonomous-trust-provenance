// Commit-bound verdicts. A ctl-verify verdict is signed as an in-toto statement
// whose subject is the git commit it judged, so a verdict for one commit can never
// be presented for another. This is separate from the evidence gate (gate.js), whose
// subjects are evidence content digests.

import { sha256hex, signEnvelope, verifyEnvelope } from "./dsse.js";
import { STATEMENT_TYPE, serializeEnvelope } from "./attest.js";

export const VERDICT_PREDICATE_TYPE = "https://commercetrustlabs.org/attestations/verdict/v1";

export function signVerdict(verdict, privatePem) {
  if (!/^[0-9a-f]{40}$/.test(verdict?.head ?? "")) throw new Error("verdict.head must be a full git commit SHA");
  const verdictBytes = Buffer.from(JSON.stringify(verdict), "utf8");
  const statement = {
    _type: STATEMENT_TYPE,
    subject: [{ name: `git+commit:${verdict.head}`, digest: { gitCommit: verdict.head } }],
    predicateType: VERDICT_PREDICATE_TYPE,
    predicate: {
      taskId: verdict.task_id,
      base: verdict.base,
      overall: verdict.overall,
      verifier: verdict.verifier,
      contract: verdict.contract,
      verdictDigest: `sha256:${sha256hex(verdictBytes)}`,
      verdict,
    },
  };
  return Buffer.from(serializeEnvelope(signEnvelope(statement, privatePem)), "utf8");
}

// Returns { decision: "allow" | "deny", reasons[] }. Allows only a trusted signature over a
// VERIFIED verdict for exactly this commit, made by a verifier whose digest is pinned.
export function checkVerdict({ envelopeBytes, trustedKeys, commit, verifierDigests = [] }) {
  const reasons = [];
  let envelope;
  try {
    envelope = JSON.parse(envelopeBytes.toString("utf8"));
  } catch {
    return { decision: "deny", reasons: ["envelope is not JSON"] };
  }
  const verified = verifyEnvelope(envelope, trustedKeys);
  if (!verified.ok) return { decision: "deny", reasons: [verified.reason] };
  const { statement } = verified;
  if (statement._type !== STATEMENT_TYPE || statement.predicateType !== VERDICT_PREDICATE_TYPE) {
    return { decision: "deny", reasons: ["not a verdict statement"] };
  }
  const subjectCommit = statement.subject?.[0]?.digest?.gitCommit;
  if (subjectCommit !== commit) reasons.push(`verdict is for commit ${subjectCommit}, not ${commit}`);
  const { predicate } = statement;
  if (predicate.verdictDigest !== `sha256:${sha256hex(Buffer.from(JSON.stringify(predicate.verdict), "utf8"))}`) {
    reasons.push("verdict body does not match its digest");
  }
  if (predicate.verdict?.head !== subjectCommit) reasons.push("verdict body names a different commit than its subject");
  if (predicate.overall !== "VERIFIED") reasons.push(`verdict is ${predicate.overall}`);
  if (verifierDigests.length && !verifierDigests.includes(predicate.verifier?.sha256)) {
    reasons.push("verdict was produced by an unpinned verifier build");
  }
  return { decision: reasons.length ? "deny" : "allow", reasons, keyid: verified.keyid };
}
