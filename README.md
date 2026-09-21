# Autonomous Trust — Provenance-Based Automation (v1.4)

**Whoever writes evidence mints autonomy.** The fourth and final deliverable of the [Autonomous Trust](https://commercetrustlabs.org/reference-architecture.html) pluggability roadmap (§8.5): **evidence as signed attestations, plus the CI gate** — the trust kernel's first input.

Automation here is *provenance-based*: an automated action (a merge, a deploy, an agent task) proceeds only when the evidence for it is **signed by a trusted producer, digest-verified, fresh, and independent of the executor** — and the decision is emitted as a contract-conformant [Policy Verdict](https://github.com/commerce-trust-labs/autonomous-trust-contracts) whose exit code drives CI.

```
producer (CI runner, reviewer — never the executor)
      │  atp attest        → in-toto Statement in a DSSE envelope (ed25519)
      ▼
Evidence Bundle (v1 contract) + attestation envelopes
      │  atp gate --tier R2 --executor agt:...
      ▼
Policy Verdict (v1 contract) ── exit 0 allow · 2 require_gate · 1 deny
```

## Provenance is verified, not asserted

The red-team findings this gate makes mechanical:

- **Unsigned evidence is asserted, not proven.** Every admissible item must reference a DSSE envelope whose in-toto statement corroborates the item **field-for-field** — content digest, type, status, producer. A `fail` flipped to `pass` in the bundle is caught because the signed statement disagrees.
- **Separation of duties is structural.** Evidence produced by the executor's own identity is denied outright — an agent can never author the evidence that widens its own autonomy.
- **Trust decays.** Evidence past `maxEvidenceAgeSeconds` is rejected; verdicts carry `expiresAt` — there is no standing permission.
- **The bundle itself is untrusted input.** A completeness claim the attestations don't back ("review: present") is a violation, not a bookkeeping error.
- **Evidence never buys unlimited autonomy.** Risk tiers set required evidence *and* the ceiling: R3 actions yield `require_gate` even with a complete, verified bundle — by policy, not by exception.

## CLI

| Command | Does |
|---|---|
| `atp keygen` | ed25519 signing pair + keyid |
| `atp attest` | Wraps one piece of evidence content in a signed in-toto/DSSE attestation and emits the matching bundle item |
| `atp bundle` | Assembles items into an Evidence Bundle (v1 contract) with computed completeness |
| `atp gate` | Verifies everything, applies the tier policy, writes the Policy Verdict, exits 0/2/1 |

## Quickstart

```bash
npm install
npx atp keygen --out keys/
npm test 2>&1 | tee results.txt
npx atp attest --content results.txt --type test --status pass \
  --producer svc:ci-runner --producer-type service \
  --task task_demo0001 --key keys/signing.key --out attestations/
npx atp bundle --task task_demo0001 --items attestations/ --required test --out bundle.json
cp policy.config.example.json policy.config.json
npx atp gate --bundle bundle.json --attestations attestations/ \
  --policy policy.config.json --tier R1 --executor agt:executor --out verdict.json
```

See [examples/gate-pr.example.yml](examples/gate-pr.example.yml) for the PR-gating shape: CI attests, the gate decides, exit codes drive the workflow.

## Policy is data

`policy.config.json` declares trusted signer keys, evidence freshness, verdict TTL, and per-tier requirements (R0 read-only → R3 irreversible). The reference gate evaluates it directly; in an estate with OPA or Cedar, the same tier model compiles to your PDP and this gate becomes the evidence-verification front end.

## Honest limitations

Reference implementation: file-based keys (bring your KMS or keyless signing in production), a single-signature trust model (no thresholds or key rotation), and freshness by wall clock (no transparency log). The contracts, not this code, are the interface.
