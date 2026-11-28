# nhi-gate

A **Common Lisp (SBCL)** Non-Human Identity (**NHI**) Policy Decision & Enforcement Point (**PDP/PEP**) and **Upstream Key-Isolation Proxy**, targeting **Google Cloud Run** and **Firestore**.

`nhi-gate` federates human OIDC identities (Google / GitHub) to mint short-lived, capability-scoped NHI JWTs (`typ: "nhi+jwt"`), evaluates every inference and lifecycle request through a deterministic fail-closed Cedar/PARC policy engine, records tamper-evident SHA-256 hash-chained audit events, and isolates upstream LLM API keys in-memory at the egress proxy boundary.

---

## Architecture

```text
Human (Google / GitHub OIDC ID Token)
  │
  ▼  POST /v1/nhi/mint  (Slice 3)
┌─────────────────────────────────────────────────────────────┐
│ nhi-gate (SBCL)                                             │
│                                                             │
│  Slice 1 — Cryptographic & Identity Core                    │
│   • src/crypto.lisp    Strict Base64URL, RFC 8259 JSON,     │
│                        HS256 / RS256 / ES256 (RFC 6979)     │
│   • src/oidc.lisp      JWKS cache (kid rotation) +          │
│                        Google & GitHub OIDC verification    │
│   • src/nhi-token.lisp Scoped NHI JWT mint/verify, keyring  │
│                        rotation, revocation & replay guard  │
│                                                             │
│  Slice 2 — Deterministic PARC Policy Engine & Audit Chain   │
│   • src/policy.lisp    Pure evaluate-parc (FORBID > PERMIT, │
│                        default DENY, fail-closed), default  │
│                        tiering/PII/quota policies, and      │
│                        SHA-256 hash-chained audit-ledger    │
│                                                             │
│  Slice 3 (Planned) — HTTP PEP & Key-Isolation Proxy         │
│   • src/proxy.lisp     In-memory egress key injection,      │
│                        rate/budget counters                 │
│   • src/server.lisp    Hunchentoot API + HTMX audit view    │
│                                                             │
│  Slice 4 (Planned) — Persistence & Cloud Run Deployment     │
│   • src/store.lisp, src/store-firestore.lisp, src/main.lisp │
│   • Dockerfile, ops/deploy.sh (Cloud Run + Firestore REST)  │
└─────────────────────────────────────────────────────────────┘
```

### Key Security Invariants

- **Fail-closed cryptography & parsing**: Strict Base64URL (no padding/whitespace), strict RFC 8259 JSON validation, explicit `typ: "nhi+jwt"` (RFC 8725) to prevent cross-JWT confusion, minimum RSA modulus & HMAC key-length checks, and deterministic RFC 6979 ECDSA (ES256).
- **Cedar/PARC semantics**: Explicit `:forbid` always overrides `:permit`; unmatched requests default to `:deny`; runtime/type errors inside `:forbid` predicates fail closed (match), while errors inside `:permit` predicates do not match.
- **Separation of duties**: NHI principals are unconditionally forbidden from minting or revoking tokens (`forbid-nhi-lifecycle-mutation`).
- **Tamper-evident audit ledger**: Every policy decision is appended to a thread-safe SHA-256 hash chain (`audit-ledger`) verifiable via `verify-audit-chain`.

---

## Upstream Provider Tiering

`nhi-gate` classifies upstream LLM providers into three tiers (`*known-providers*`) and enforces a four-level data sensitivity lattice (`*sensitivity-levels*`: `public` < `internal` < `confidential` < `restricted`):

| Tier | Intended Upstream | Security & Budget Guardrails |
| :--- | :--- | :--- |
| `bulk-free` | Untrusted / low-cost free proxy (`HMS_API_KEY`) | **Hard FORBID** (`forbid-bulk-free-sensitive-or-pii`): denies any request with `sensitivity >= confidential` (`confidential`, `restricted`, or invalid) **or** `contains_pii = true`. |
| `trusted-gcp` | Google Cloud / Gemini (`GEMINI_API_KEY`) | Scoped to NHI token's `allowed_providers`, `allowed_models`, `max_sensitivity`, per-minute rate limit, and USD budget cap. |
| `high-reasoning` | Paid high-reasoning tier / Anthropic (`ANTHROPIC_API_KEY`) | Requires an explicit strictly positive `max_budget_usd` (`forbid-high-reasoning-without-budget`) in addition to all standard capability, rate, and budget checks. |

---

## Running Tests

### Prerequisites

- **SBCL** (Steel Bank Common Lisp)
- **Quicklisp** installed at `~/quicklisp/setup.lisp` (or set `QUICKLISP_SETUP`) with dependencies: `ironclad`, `yason`, `babel`, `bordeaux-threads`, `dexador`, and `fiveam`.

### Execute the Suite

```bash
./ops/run-tests.sh
```

This runs the `nhi-gate/tests` FiveAM suite (262 checks covering Slices 1 and 2) non-interactively via ASDF.

---

## Repository Layout

```text
nhi-gate/
├── nhi-gate.asd         # ASDF system definitions (nhi-gate, nhi-gate/tests)
├── ops/
│   └── run-tests.sh     # Non-interactive SBCL/Quicklisp FiveAM test runner
├── src/
│   ├── package.lisp     # Package exports and public API
│   ├── crypto.lisp      # Base64URL, RFC 8259 JSON, HS256/RS256/ES256 + RFC 6979
│   ├── oidc.lisp        # JWKS cache with kid rotation & Google/GitHub OIDC verifier
│   ├── nhi-token.lisp   # NHI capability JWT mint/verify, keyring, revocation/replay
│   └── policy.lisp      # Pure PARC policy engine, default policies, SHA-256 audit chain
└── test/
    └── suite.lisp       # FiveAM test suite (262 checks)
```
