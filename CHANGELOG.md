# Changelog

## 1.16.0 — work-in-progress checkpoint

Partial code published for continued development. Known issues: STATUS.md.

## 1.15.0 — work-in-progress checkpoint

Partial code published for continued development. Known issues: STATUS.md.

## 1.14.0 — work-in-progress checkpoint

### Fixed

- Fixed `export_csv` in `compliance_bundle.py`: changed `snap["assets"]` to `snap.get("assets", [])` to prevent KeyError when snapshots have no assets list; backward-compatible, all 57 tests pass.

Partial code published for continued development. Known issues: STATUS.md.

## 1.13.0 — work-in-progress checkpoint

Partial code published for continued development. Known issues: STATUS.md.

## 1.12.0 — work-in-progress checkpoint

Partial code published for continued development. Known issues: STATUS.md.

## 1.11.0 — work-in-progress checkpoint

Partial code published for continued development. Known issues: STATUS.md.

## 1.10.0 — work-in-progress checkpoint

Partial code published for continued development. Known issues: STATUS.md.

## 1.9.0 — work-in-progress checkpoint

Partial code published for continued development. Known issues: STATUS.md.

## 1.8.0 — work-in-progress checkpoint

Partial code published for continued development. Known issues: STATUS.md.

## 1.7.0 — work-in-progress checkpoint

Partial code published for continued development. Known issues: STATUS.md.

## 1.6.0 — work-in-progress checkpoint

Partial code published for continued development. Known issues: STATUS.md.

## 1.5.0 — work-in-progress checkpoint

### Added
- Exportable signed compliance audit bundles with JSON-LD Verifiable Credential format and CSV exports.
- Compliance bundle generation API: `POST /api/compliance/bundle` collecting snapshot lineage, diff evidence, OPA policy violations, ML risk evaluations, and audit logs.
- Bundle verification API: `POST /api/compliance/bundle/verify` with RSA-PSS SHA256 cryptographic proof validation.
- JSON-LD output following W3C Verifiable Credential data model with `@context`, `type`, and `proof` fields.
- CSV exports for snapshots, assets, diffs, diff items, OPA violations, ML evaluations, and audit logs.
- `ComplianceBundleService` with cryptographic signing using RSA-PSS SHA256 and JWK public key exposure.
- Full test coverage in `backend/tests/test_compliance_bundle.py` (14 tests).

Partial code published for continued development. Known issues: STATUS.md.
## 1.4.0 — work-in-progress checkpoint

### Added
- Open Policy Agent (OPA) Rego compliance evaluation for canonical assets and diffs.
- Policy management API: `POST /api/policies` (load), `GET /api/policies` (list), `DELETE /api/policies/{id}` (remove), `POST /api/policies/load-defaults` (load built-in policies).
- Policy evaluation API: `POST /api/policies/evaluate` against snapshots or diffs with optional policy filtering.
- Default Rego policies for: public exposure detection, unowned resources, overly permissive IAM (roles/owner, wildcard roles), unencrypted storage (S3, GCS), public S3 buckets, security groups open to world (SSH/RDP), diff exposure escalation, diff unowned new resources.
- OPA service (`backend/app/services/opa_service.py`) with connection health check, policy CRUD, and batch evaluation.
- Request/response schemas for policy management and evaluation.
- Full test coverage in `backend/tests/test_opa.py` (14 tests).

Partial code published for continued development. Known issues: STATUS.md.

## 1.3.0 — work-in-progress checkpoint

### Added
- Audit logging for webhook ingestion (INGEST_WEBHOOK action) recording provider, assets processed, baseline snapshot, changes detected, and diff ID.

Partial code published for continued development. Known issues: STATUS.md.

## 1.2.0 — work-in-progress checkpoint

### Added
- Real-time cloud inventory webhook ingestion with HMAC-SHA256 authentication for AWS, GCP, and Azure asset change notifications.
- Automated diff calculation against the latest baseline snapshot upon webhook receipt.
- Per-provider HMAC secret configuration with timestamp-based replay protection (5-minute drift window).
- Operator-role protected webhook endpoint `POST /api/webhooks/{provider}` with full test coverage.

Partial code published for continued development. Known issues: STATUS.md.
## 1.1.0 — work-in-progress checkpoint

Partial code published for continued development. Known issues: STATUS.md.

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.1.0] - 2026-10-12

### Added
- Snapshot pair comparator enabling pairwise drift analysis between arbitrary baseline and target inventory snapshots.
- Historical diff query endpoint `GET /api/diffs` supporting pagination (`limit`, `offset`) and snapshot filtering (`snapshot_id`).
- Recent Comparison Runs table on the Snapshots page linking directly to detailed diff inspections.
- Frontend and backend test coverage for pairwise comparison workflows, validation of distinct snapshots, and diff history retrieval.

### Fixed
- Demo login client now forwards the selected role/username and maps the backend `access_token` envelope to `AuthState` (`token`, `isAuthenticated`), restoring an authenticated session after local demo sign-in.

## [1.0.0] - 2026-10-09

### Added
- Unified multi-cloud asset export parser and canonical normalizer for AWS Config / Resource Explorer, GCP Cloud Asset Inventory, and Azure Resource Graph.
- Deterministic snapshot diffing engine calculating added, removed, and modified assets with field-level attribute delta tracking.
- Exposure escalation and ownership grouping algorithms clustering drift by team/owner and network blast radius.
- Supervised machine learning drift severity classifier (LOW, MEDIUM, HIGH, CRITICAL) and configuration anomaly scoring engine.
- Reproducible offline ML benchmark evaluation script and labeled validation dataset measuring precision, recall, F1, and confusion matrix.
- Opt-in LLM remediation advisory synthesis supporting OpenAI-compatible, Anthropic, Gemini, and Ollama providers with strict grounding and credential redaction.
- OIDC authorization-code PKCE authentication architecture integrated with Keycloak and SAML identity brokering support.
- Role-based authorization (`viewer`, `operator`, `admin`) on all data endpoints with local demo mode safeguards.
- SQLite persistent relational storage, transactional mutations, pagination, and audit logging.
- React TypeScript Vite frontend dashboard featuring snapshot management, interactive visual diff inspections, ML risk metrics, and audit log exploration.
- Containerized packaging with nonroot Dockerfiles, Docker Compose environment, and GitHub Actions CI workflow.
