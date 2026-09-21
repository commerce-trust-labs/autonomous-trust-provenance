// DSSE (Dead Simple Signing Envelope) over ed25519, using only node:crypto.
// PAE encoding per https://github.com/secure-systems-lab/dsse/blob/master/protocol.md

import {
  createHash,
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  sign as edSign,
  verify as edVerify,
} from "node:crypto";

export const PAYLOAD_TYPE = "application/vnd.in-toto+json";

export function sha256hex(bytes) {
  return createHash("sha256").update(bytes).digest("hex");
}

export function pae(payloadType, payloadBytes) {
  return Buffer.concat([
    Buffer.from(`DSSEv1 ${Buffer.byteLength(payloadType)} ${payloadType} ${payloadBytes.length} `, "utf8"),
    payloadBytes,
  ]);
}

// keyid: first 16 hex chars of sha256 over the SPKI DER of the public key.
export function keyId(publicKeyPem) {
  const der = createPublicKey(publicKeyPem).export({ type: "spki", format: "der" });
  return sha256hex(der).slice(0, 16);
}

export function generateSigningKeyPair() {
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  const privatePem = privateKey.export({ type: "pkcs8", format: "pem" });
  const publicPem = publicKey.export({ type: "spki", format: "pem" });
  return { privatePem, publicPem, keyid: keyId(publicPem) };
}

export function signEnvelope(statement, privatePem) {
  const key = createPrivateKey(privatePem);
  const publicPem = createPublicKey(key).export({ type: "spki", format: "pem" });
  const payload = Buffer.from(JSON.stringify(statement), "utf8");
  const sig = edSign(null, pae(PAYLOAD_TYPE, payload), key);
  return {
    payloadType: PAYLOAD_TYPE,
    payload: payload.toString("base64"),
    signatures: [{ keyid: keyId(publicPem), sig: sig.toString("base64") }],
  };
}

// trustedKeys: { [keyid]: publicKeyPem }. Returns { ok, statement?, keyid?, reason? }.
export function verifyEnvelope(envelope, trustedKeys) {
  if (!envelope || envelope.payloadType !== PAYLOAD_TYPE) {
    return { ok: false, reason: "unsupported payloadType" };
  }
  const payload = Buffer.from(envelope.payload, "base64");
  const paeBytes = pae(envelope.payloadType, payload);
  for (const s of envelope.signatures ?? []) {
    const pem = trustedKeys[s.keyid];
    if (!pem) continue;
    if (keyId(pem) !== s.keyid) continue; // config lies about the key it names
    const ok = edVerify(null, paeBytes, createPublicKey(pem), Buffer.from(s.sig, "base64"));
    if (ok) return { ok: true, statement: JSON.parse(payload.toString("utf8")), keyid: s.keyid };
  }
  return { ok: false, reason: "no signature from a trusted key verifies" };
}
