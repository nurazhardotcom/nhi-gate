;;;; src/package.lisp --- Package definition and public API for nhi-gate

(defpackage #:nhi-gate
  (:nicknames #:nhi)
  (:use #:cl)
  (:export
   ;; Unified fail-closed authentication result
   #:auth-result
   #:auth-result-p
   #:auth-result-decision
   #:auth-result-reason
   #:auth-result-detail
   #:auth-result-header
   #:auth-result-claims
   #:auth-result-allow-p
   #:auth-result-deny-p
   #:auth-result-to-plist
   #:make-allow-result
   #:make-deny-result

   ;; Time & configuration constants
   #:+unix-epoch-offset+
   #:current-unix-time
   #:*max-jwt-bytes*
   #:*max-jwks-bytes*
   #:*min-rsa-modulus-bits*
   #:*min-hmac-key-bytes*

   ;; Crypto conditions
   #:base64url-error
   #:json-error
   #:crypto-error

   ;; Encoding, UTF-8, hashing, HMAC, randomness
   #:octet-vector
   #:base64url-encode
   #:base64url-decode
   #:string-to-utf8-octets
   #:utf8-octets-to-string
   #:ascii-string-to-octets
   #:octets-to-integer-be
   #:integer-to-octets-be
   #:sha256-octets
   #:sha256-hex
   #:hmac-sha256
   #:constant-time-equal-octets
   #:random-octets
   #:generate-jti

   ;; Strict RFC 8259 JSON
   #:validate-json-rfc8259
   #:parse-json-strict
   #:parse-json-object-strict
   #:encode-json-to-string

   ;; Key generation & asymmetric/symmetric JWT crypto (HS256, RS256, ES256)
   #:generate-rsa-keypair
   #:generate-es256-keypair
   #:generate-hs256-key
   #:sign-hs256
   #:verify-hs256
   #:sign-rs256
   #:verify-rs256
   #:sign-es256
   #:verify-es256
   #:public-key-to-jwk
   #:jwk-to-public-key

   ;; Raw JWT parsing, signing, verification
   #:parsed-jwt
   #:parsed-jwt-p
   #:parsed-jwt-header
   #:parsed-jwt-payload
   #:parsed-jwt-alg
   #:parsed-jwt-kid
   #:parsed-jwt-typ
   #:parsed-jwt-signing-input-octets
   #:parsed-jwt-signature-octets
   #:parse-jwt-raw
   #:sign-jwt
   #:verify-jwt-signature

   ;; OIDC JWKS cache & Human OIDC ID token verifier
   #:jwk-entry
   #:jwk-entry-p
   #:jwk-entry-kid
   #:jwk-entry-kty
   #:jwk-entry-alg
   #:jwk-entry-use
   #:jwk-entry-key-ops
   #:jwk-entry-public-key
   #:jwk-entry-rejection-reason
   #:parse-jwk-entry
   #:parse-jwks-json
   #:jwks-cache
   #:make-jwks-cache
   #:jwks-cache-jwks-uri
   #:jwks-cache-get-key
   #:jwks-cache-refresh
   #:jwks-cache-key-count
   #:default-jwks-http-fetcher
   #:oidc-provider-config
   #:make-oidc-provider-config
   #:make-google-oidc-config
   #:make-github-oidc-config
   #:oidc-principal
   #:oidc-principal-p
   #:oidc-principal-sub
   #:oidc-principal-iss
   #:oidc-principal-aud
   #:oidc-principal-email
   #:oidc-principal-email-verified
   #:oidc-principal-exp
   #:oidc-principal-iat
   #:oidc-principal-nbf
   #:oidc-principal-jti
   #:oidc-principal-raw-claims
   #:verify-oidc-id-token

   ;; NHI Capability Tokens, Keyring, and Revocation / Replay Registry
   #:+nhi-jwt-typ+
   #:*known-providers*
   #:*sensitivity-levels*
   #:valid-provider-p
   #:valid-sensitivity-p
   #:sensitivity-rank
   #:sensitivity<=
   #:nhi-signing-key
   #:nhi-signing-key-kid
   #:nhi-signing-key-alg
   #:nhi-signing-key-status
   #:make-nhi-es256-key
   #:make-nhi-hs256-key
   #:nhi-keyring
   #:make-nhi-keyring
   #:nhi-keyring-issuer
   #:nhi-keyring-audience
   #:nhi-keyring-active-kid
   #:nhi-keyring-default-ttl-seconds
   #:nhi-keyring-min-ttl-seconds
   #:nhi-keyring-max-ttl-seconds
   #:nhi-keyring-clock-skew-seconds
   #:nhi-keyring-add-key
   #:nhi-keyring-rotate-key
   #:nhi-keyring-remove-key
   #:nhi-keyring-export-jwks
   #:nhi-claims
   #:nhi-claims-p
   #:nhi-claims-iss
   #:nhi-claims-aud
   #:nhi-claims-sub
   #:nhi-claims-exp
   #:nhi-claims-nbf
   #:nhi-claims-iat
   #:nhi-claims-jti
   #:nhi-claims-parent-human-sub
   #:nhi-claims-allowed-providers
   #:nhi-claims-allowed-models
   #:nhi-claims-max-sensitivity
   #:nhi-claims-max-requests-per-min
   #:nhi-claims-max-budget-usd
   #:nhi-claims-to-plist
   #:nhi-grant-record
   #:nhi-grant-record-jti
   #:nhi-grant-record-claims
   #:nhi-grant-record-minted-at
   #:nhi-grant-record-revoked-at
   #:nhi-grant-record-revocation-reason
   #:revocation-registry
   #:make-revocation-registry
   #:revoke-jti
   #:jti-revoked-p
   #:record-and-check-replay-p
   #:record-nhi-grant
   #:list-nhi-grants
   #:prune-expired-entries
   #:mint-nhi-token
   #:verify-nhi-token

   ;; Deterministic PARC Policy Engine & Tamper-Evident Audit Hash Chain (Slice 2)
   #:normalize-principal
   #:parc-policy
   #:parc-policy-p
   #:parc-policy-id
   #:parc-policy-effect
   #:parc-policy-description
   #:parc-policy-reason-code
   #:make-parc-policy
   #:evaluate-parc
   #:decision-allow-p
   #:decision-deny-p
   #:decision-value
   #:decision-determining-policies
   #:decision-reason
   #:decision-reason-code
   #:decision-timestamp
   #:make-default-nhi-policies
   #:+audit-genesis-hash+
   #:audit-event
   #:audit-event-p
   #:audit-event-seq
   #:audit-event-timestamp
   #:audit-event-decision
   #:audit-event-reason-code
   #:audit-event-reason
   #:audit-event-determining-policies
   #:audit-event-principal-type
   #:audit-event-principal-sub
   #:audit-event-jti
   #:audit-event-parent-human-sub
   #:audit-event-action
   #:audit-event-provider
   #:audit-event-model
   #:audit-event-sensitivity
   #:audit-event-contains-pii
   #:audit-event-estimated-cost-usd
   #:audit-event-estimated-savings-usd
   #:audit-event-prev-hash
   #:audit-event-event-hash
   #:audit-event-canonical-payload
   #:compute-audit-event-hash
   #:make-chained-audit-event
   #:audit-event-to-plist
   #:verify-audit-chain
   #:audit-ledger
   #:make-audit-ledger
   #:audit-ledger-head-hash
   #:audit-ledger-append
   #:audit-ledger-events
   #:audit-ledger-verify
   #:audit-ledger-stats
   #:evaluate-and-audit))
