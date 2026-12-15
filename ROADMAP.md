# Roadmap — Quantum Core Institute Fork

This roadmap applies exclusively to the Quantum-Core-Institute-Inc fork of QuantumAgility. All development stays in this repository. The upstream project is not modified.

**Vision:** Evolve the fork into a complete cryptographic agility platform: continuous, evidence-backed inventory + readiness scoring + guided migration + continuous monitoring for organizations preparing for Q-Day.

## Phase 0 — Foundation & Ownership (Week 1–2)
**Goal:** Make the fork clearly owned by Quantum Core Institute and ready for aggressive development.

- Update NOTICE, README, and package metadata to reflect Quantum Core Institute ownership while preserving required Apache-2.0 attribution.
- Establish branch protection, CI baseline, and contribution model for the fork.
- Audit and document current capabilities vs. limitations (especially the experimental assessment rubric and “unknown ≠ failed” philosophy).
- Set up project board / issue tracking for this roadmap.

## Phase 1 — Observation & Inventory Hardening (Months 1–3)
**Goal:** Dramatically expand what can be observed and inventoried while keeping the evidence-first model.

- Broader TLS/SSH coverage + more hybrid groups and ML-DSA/ML-KEM variants.
- Certificate & key inventory depth (chains, key sizes, validity, SNI diversity, SSH host key rotation).
- Application-level and software CBOM integration (align with qci-pqc-scanner / CBOM-Benchmark).
- Fleet-scale CBOM + drift detection.
- Additional protocols (DTLS, QUIC, IPsec/IKEv2, selected VPN and messaging protocols).
- Structured policy engine for desired crypto posture.

## Phase 2 — Actionable Crypto-Agility (Months 3–6)
**Goal:** Move from “observe and score” to “prove and guide migration.”

- Evolve assessment rubric into multi-dimensional agility score incorporating configuration evidence, dependency inventory, and measured change/rollback.
- Guided migration playbooks and runbooks.
- Measured agility drills at scale.
- Integration points for KMS / HSM / cloud key management (observation first).
- Compliance mapping overlays (NIST PQC, CNSA 2.0, etc.).

## Phase 3 — Platform Scale & Enterprise Features (Months 6–12)
**Goal:** Make it usable for real organizations.

- Modernize dashboard UX and visualizations.
- Multi-tenancy, stronger RBAC, asset hierarchies.
- Public API + webhooks for SIEM / GRC / ticketing.
- Continuous monitoring improvements and anomaly detection.
- Better packaging (Helm, air-gapped, reproducible builds).
- Performance and concurrency for large fleets.

## Phase 4 — Advanced Assurance & Continuous Agility (12+ months)
**Goal:** Become a reference platform for cryptographic agility.

- Stronger evidence and attestation.
- Automated remediation recommendations (where authorized).
- AI-assisted analysis (evidence-grounded).
- Full software + infrastructure + network crypto bill of materials with provenance.
- Independent security review and formal threat modeling.

## Guiding Principles
- Evidence over inference (“unknown ≠ failed”).
- Authorized scanning only; strong network isolation remains non-negotiable.
- Self-hosted by default; no mandatory telemetry.
- Explicit separation of observation, assessment, and any future action.
- Full Apache-2.0 compliance and clear attribution.

No dates or feature guarantees are implied beyond the directional priorities above.
