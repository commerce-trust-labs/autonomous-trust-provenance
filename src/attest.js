// Evidence-as-attestation: an evidence item is only admissible when a signed
// in-toto statement binds (content digest, type, status, producer) together.
// The bundle item carries the digest of the DSSE envelope, so the gate can
// find the attestation and refuse anything the statement does not corroborate.

import { PAYLOAD_TYPE, sha256hex, signEnvelope } from "./dsse.js";

export const STATEMENT_TYPE = "https://in-toto.io/Statement/v1";
export const PREDICATE_TYPE = "https://commercetrustlabs.org/attestations/evidence/v1";

export function serializeEnvelope(envelope) {
  // One serializer everywhere: attestation digests are over these exact bytes.
  return JSON.stringify(envelope, null, 2) + "\n";
}

export function createEvidenceAttestation(
  { contentBytes, name, type, status, producedBy, producedAt, taskRef, uri },
  privatePem,
) {
  const contentDigest = sha256hex(contentBytes);
  const statement = {
    _type: STATEMENT_TYPE,
    subject: [{ name, digest: { sha256: contentDigest } }],
    predicateType: PREDICATE_TYPE,
    predicate: { evidenceType: type, status, producedBy, producedAt, taskRef },
  };
  const envelope = signEnvelope(statement, privatePem);
  const envelopeBytes = Buffer.from(serializeEnvelope(envelope), "utf8");
  const item = {
    type,
    status,
    ...(uri ? { uri } : {}),
    digest: `sha256:${contentDigest}`,
    attestation: { format: "in-toto/v1", digest: `sha256:${sha256hex(envelopeBytes)}` },
    producedBy,
    producedAt,
  };
  return { item, envelope, envelopeBytes };
}

export function assembleBundle({ taskRef, items, requiredTypes, producedAt }) {
  const passing = new Set(items.filter((i) => i.status === "pass").map((i) => i.type));
  const present = requiredTypes.filter((t) => passing.has(t));
  return {
    contractVersion: "1.0.0",
    bundleId: `eb_${sha256hex(Buffer.from(taskRef + producedAt)).slice(0, 12)}`,
    taskRef,
    items,
    completeness: {
      required: requiredTypes,
      present,
      missing: requiredTypes.filter((t) => !passing.has(t)),
    },
    producedAt,
  };
}

export { PAYLOAD_TYPE };
