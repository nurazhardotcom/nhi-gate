;;;; src/nhi-token.lisp --- Scoped Non-Human Identity (NHI) Capability JWT Minting,
;;;;                        Fail-Closed Verification, Keyring Rotation, & Revocation

(in-package #:nhi-gate)

;;; ============================================================================
;;; Domain Constants: Explicit JWT Type, Providers, Sensitivity Lattice
;;; ============================================================================

(defparameter +nhi-jwt-typ+ "nhi+jwt"
  "RFC 8725 Section 3.11 explicit media type preventing cross-JWT confusion with OIDC tokens.")

(defparameter *known-providers*
  '("bulk-free" "trusted-gcp" "high-reasoning")
  "Canonical upstream provider tiers recognized by nhi-gate.")

(defparameter *sensitivity-levels*
  '("public" "internal" "confidential" "restricted")
  "Ordered data sensitivity lattice (lowest to highest).")

(defparameter *max-requests-per-min-cap* 100000
  "Hard upper bound on per-minute request quota in an NHI token.")

(defparameter *max-budget-usd-cap* 10000.0d0
  "Hard upper bound on USD budget cap in an NHI token.")

(defun valid-provider-p (provider)
  (and (stringp provider)
       (member provider *known-providers* :test #'string=)
       t))

(defun valid-sensitivity-p (level)
  (and (stringp level)
       (member level *sensitivity-levels* :test #'string=)
       t))

(defun sensitivity-rank (level)
  "Return integer rank (0..3) of sensitivity LEVEL, or NIL if invalid."
  (when (stringp level)
    (position level *sensitivity-levels* :test #'string=)))

(defun sensitivity<= (a b)
  "Return T iff sensitivity A is less than or equal to sensitivity B."
  (let ((ra (sensitivity-rank a))
        (rb (sensitivity-rank b)))
    (and ra rb (<= ra rb))))

;;; ============================================================================
;;; NHI Local Signing Keyring (ES256 & HS256 with kid Rotation)
;;; ============================================================================

(defstruct (nhi-signing-key (:constructor %make-nhi-signing-key))
  "A local NHI signing/verification key entry in NHI-KEYRING."
  (kid "" :type string)
  (alg "" :type string) ; "ES256" or "HS256"
  (signing-key nil)     ; private key or HMAC secret (may be NIL for verify-only asymmetric key)
  (verify-key nil)      ; public key or HMAC secret
  (status :active :type (member :active :verify-only)))

(defun make-nhi-es256-key (kid &key private-key public-key (status :active))
  "Construct an ES256 NHI signing key. Generates a fresh P-256 keypair if keys are omitted."
  (unless (and (stringp kid) (plusp (length kid)))
    (error "kid must be a non-empty string"))
  (multiple-value-bind (priv pub)
      (cond
        ((and private-key public-key) (values private-key public-key))
        (private-key
         (unless (typep private-key 'ironclad:secp256r1-private-key)
           (error "Expected Ironclad secp256r1-private-key"))
         (values private-key
                 (ironclad:make-public-key :secp256r1 :y (ironclad:secp256r1-key-y private-key))))
        (public-key
         (unless (typep public-key 'ironclad:secp256r1-public-key)
           (error "Expected Ironclad secp256r1-public-key"))
         (values nil public-key))
        (t (generate-es256-keypair)))
    (%make-nhi-signing-key :kid kid
                           :alg "ES256"
                           :signing-key priv
                           :verify-key pub
                           :status (if priv status :verify-only))))

(defun make-nhi-hs256-key (kid &key secret-octets (status :active))
  "Construct an HS256 NHI signing key (enforces >= 32 byte secret). Generates random 32B secret if omitted."
  (unless (and (stringp kid) (plusp (length kid)))
    (error "kid must be a non-empty string"))
  (let ((secret (if secret-octets
                    (ensure-octet-vector secret-octets)
                    (generate-hs256-key 32))))
    (unless (>= (length secret) *min-hmac-key-bytes*)
      (error 'crypto-error
             :reason :weak-key
             :detail (format nil "HS256 secret must be at least ~D bytes" *min-hmac-key-bytes*)))
    (%make-nhi-signing-key :kid kid
                           :alg "HS256"
                           :signing-key secret
                           :verify-key secret
                           :status status)))

(defstruct (nhi-keyring (:constructor %make-nhi-keyring))
  "Thread-safe local keyring for minting and verifying NHI capability JWTs."
  (issuer "nhi-gate" :type string)
  (audience "nhi-gate-pep" :type string)
  (active-kid nil)
  (keys (make-hash-table :test #'equal) :type hash-table)
  (default-ttl-seconds 1800 :type (integer 1 *))
  (min-ttl-seconds 60 :type (integer 1 *))
  (max-ttl-seconds 3600 :type (integer 1 *))
  (clock-skew-seconds 30 :type (integer 0 *))
  (lock (bt:make-lock "nhi-gate-keyring")))

(defun make-nhi-keyring (&key (issuer "nhi-gate")
                              (audience "nhi-gate-pep")
                              (default-ttl-seconds 1800)
                              (min-ttl-seconds 60)
                              (max-ttl-seconds 3600)
                              (clock-skew-seconds 30)
                              initial-key)
  (unless (and (stringp issuer) (plusp (length issuer)))
    (error "issuer must be a non-empty string"))
  (unless (and (stringp audience) (plusp (length audience)))
    (error "audience must be a non-empty string"))
  (unless (and (integerp min-ttl-seconds) (integerp default-ttl-seconds) (integerp max-ttl-seconds)
               (<= 1 min-ttl-seconds default-ttl-seconds max-ttl-seconds))
    (error "Invalid TTL bounds: require 1 <= min <= default <= max"))
  (unless (and (integerp clock-skew-seconds) (>= clock-skew-seconds 0))
    (error "clock-skew-seconds must be a non-negative integer"))
  (let ((kr (%make-nhi-keyring :issuer issuer
                               :audience audience
                               :default-ttl-seconds default-ttl-seconds
                               :min-ttl-seconds min-ttl-seconds
                               :max-ttl-seconds max-ttl-seconds
                               :clock-skew-seconds clock-skew-seconds)))
    (when initial-key
      (nhi-keyring-add-key kr initial-key :make-active t))
    kr))

(defun nhi-keyring-add-key (keyring key &key (make-active nil))
  "Register KEY in KEYRING. If MAKE-ACTIVE is true (or no active key exists), sets active-kid."
  (check-type key nhi-signing-key)
  (bt:with-lock-held ((nhi-keyring-lock keyring))
    (setf (gethash (nhi-signing-key-kid key) (nhi-keyring-keys keyring)) key)
    (when (and (or make-active (null (nhi-keyring-active-kid keyring)))
               (nhi-signing-key-signing-key key)
               (eq (nhi-signing-key-status key) :active))
      (setf (nhi-keyring-active-kid keyring) (nhi-signing-key-kid key)))
    key))

(defun nhi-keyring-rotate-key (keyring new-key)
  "Install NEW-KEY as active signing key and demote previous active key to :VERIFY-ONLY."
  (check-type new-key nhi-signing-key)
  (unless (nhi-signing-key-signing-key new-key)
    (error "Cannot rotate to a key without signing material"))
  (bt:with-lock-held ((nhi-keyring-lock keyring))
    (let* ((old-kid (nhi-keyring-active-kid keyring))
           (old-key (and old-kid (gethash old-kid (nhi-keyring-keys keyring)))))
      (when old-key
        (setf (nhi-signing-key-status old-key) :verify-only))
      (setf (nhi-signing-key-status new-key) :active
            (gethash (nhi-signing-key-kid new-key) (nhi-keyring-keys keyring)) new-key
            (nhi-keyring-active-kid keyring) (nhi-signing-key-kid new-key))
      new-key)))

(defun nhi-keyring-remove-key (keyring kid)
  "Remove KID from KEYRING, immediately invalidating all tokens signed by KID."
  (bt:with-lock-held ((nhi-keyring-lock keyring))
    (when (and (nhi-keyring-active-kid keyring)
               (string= (nhi-keyring-active-kid keyring) kid))
      (setf (nhi-keyring-active-kid keyring) nil))
    (remhash kid (nhi-keyring-keys keyring))))

(defun %keyring-get-active-key (keyring)
  (bt:with-lock-held ((nhi-keyring-lock keyring))
    (let ((kid (nhi-keyring-active-kid keyring)))
      (when kid
        (gethash kid (nhi-keyring-keys keyring))))))

(defun %keyring-get-key (keyring kid)
  (bt:with-lock-held ((nhi-keyring-lock keyring))
    (gethash kid (nhi-keyring-keys keyring))))

(defun nhi-keyring-export-jwks (keyring)
  "Export asymmetric (ES256) public keys from KEYRING as a JWKS JSON string.
HS256 symmetric secrets are NEVER exported."
  (let ((jwks nil))
    (bt:with-lock-held ((nhi-keyring-lock keyring))
      (maphash (lambda (kid key)
                 (when (string= (nhi-signing-key-alg key) "ES256")
                   (push (public-key-to-jwk (nhi-signing-key-verify-key key)
                                            :kid kid
                                            :alg "ES256"
                                            :use "sig")
                         jwks)))
               (nhi-keyring-keys keyring)))
    (encode-json-to-string
     (list (cons "keys" (coerce (nreverse jwks) 'vector))))))

;;; ============================================================================
;;; NHI Claims & Revocation / Replay Registry
;;; ============================================================================

(defstruct (nhi-claims (:constructor make-nhi-claims))
  "Validated, immutable-by-convention capability claims for a Non-Human Identity."
  (iss "" :type string)
  (aud "" :type string)
  (sub "" :type string)
  (exp 0 :type integer)
  (nbf 0 :type integer)
  (iat 0 :type integer)
  (jti "" :type string)
  (parent-human-sub "" :type string)
  (allowed-providers nil :type list)
  (allowed-models nil :type list)
  (max-sensitivity "public" :type string)
  (max-requests-per-min 1 :type integer)
  (max-budget-usd 0.0d0 :type double-float))

(defun nhi-claims-to-plist (claims)
  (list :iss (nhi-claims-iss claims)
        :aud (nhi-claims-aud claims)
        :sub (nhi-claims-sub claims)
        :exp (nhi-claims-exp claims)
        :nbf (nhi-claims-nbf claims)
        :iat (nhi-claims-iat claims)
        :jti (nhi-claims-jti claims)
        :parent-human-sub (nhi-claims-parent-human-sub claims)
        :allowed-providers (nhi-claims-allowed-providers claims)
        :allowed-models (nhi-claims-allowed-models claims)
        :max-sensitivity (nhi-claims-max-sensitivity claims)
        :max-requests-per-min (nhi-claims-max-requests-per-min claims)
        :max-budget-usd (nhi-claims-max-budget-usd claims)))

(defstruct (nhi-grant-record (:constructor make-nhi-grant-record))
  "Audit metadata for a minted NHI capability token."
  (jti "" :type string)
  (claims nil)
  (minted-at 0 :type integer)
  (revoked-at nil)
  (revocation-reason nil))

(defstruct (revocation-registry (:constructor %make-revocation-registry))
  "Thread-safe in-memory revocation set, replay tracker, and grant ledger."
  (revoked (make-hash-table :test #'equal) :type hash-table) ; jti -> (revoked-at . exp-or-nil)
  (seen (make-hash-table :test #'equal) :type hash-table)    ; jti -> (seen-at . exp-or-nil)
  (grants (make-hash-table :test #'equal) :type hash-table)  ; jti -> nhi-grant-record
  (lock (bt:make-lock "nhi-gate-revocation-registry")))

(defun make-revocation-registry ()
  (%make-revocation-registry))

(defun record-nhi-grant (registry claims &key (now (current-unix-time)))
  (bt:with-lock-held ((revocation-registry-lock registry))
    (let ((rec (make-nhi-grant-record :jti (nhi-claims-jti claims)
                                      :claims claims
                                      :minted-at now)))
      (setf (gethash (nhi-claims-jti claims) (revocation-registry-grants registry)) rec)
      rec)))

(defun revoke-jti (registry jti &key (now (current-unix-time)) (reason "revoked-by-human") exp)
  "Immediately add JTI to the active revocation set."
  (unless (and (stringp jti) (plusp (length jti)))
    (error "jti must be a non-empty string"))
  (bt:with-lock-held ((revocation-registry-lock registry))
    (let* ((grant (gethash jti (revocation-registry-grants registry)))
           (effective-exp (or exp (and grant (nhi-claims-exp (nhi-grant-record-claims grant))))))
      (setf (gethash jti (revocation-registry-revoked registry))
            (cons now effective-exp))
      (when grant
        (setf (nhi-grant-record-revoked-at grant) now
              (nhi-grant-record-revocation-reason grant) reason))
      t)))

(defun jti-revoked-p (registry jti)
  (when (and registry (stringp jti))
    (bt:with-lock-held ((revocation-registry-lock registry))
      (nth-value 1 (gethash jti (revocation-registry-revoked registry))))))

(defun record-and-check-replay-p (registry jti &key (now (current-unix-time)) exp)
  "Atomically check whether JTI has already been seen; if not, record it.
Returns T if JTI is a replay, NIL if this is the first observed use."
  (bt:with-lock-held ((revocation-registry-lock registry))
    (if (nth-value 1 (gethash jti (revocation-registry-seen registry)))
        t
        (progn
          (setf (gethash jti (revocation-registry-seen registry)) (cons now exp))
          nil))))

(defun list-nhi-grants (registry)
  "Return a snapshot list of recorded NHI-GRANT-RECORDs."
  (bt:with-lock-held ((revocation-registry-lock registry))
    (let ((out nil))
      (maphash (lambda (k v) (declare (ignore k)) (push v out))
               (revocation-registry-grants registry))
      (sort out #'> :key #'nhi-grant-record-minted-at))))

(defun prune-expired-entries (registry &key (now (current-unix-time)) (grace-seconds 60))
  "Prune revoked/seen JTI entries whose known EXP + GRACE-SECONDS is in the past."
  (let ((pruned 0))
    (bt:with-lock-held ((revocation-registry-lock registry))
      (dolist (tbl (list (revocation-registry-revoked registry)
                         (revocation-registry-seen registry)))
        (let ((to-remove nil))
          (maphash (lambda (jti entry)
                     (let ((exp (cdr entry)))
                       (when (and (integerp exp) (> now (+ exp grace-seconds)))
                         (push jti to-remove))))
                   tbl)
          (dolist (jti to-remove)
            (remhash jti tbl)
            (incf pruned)))))
    pruned))

;;; ============================================================================
;;; Minting Scoped NHI Capability JWTs
;;; ============================================================================

(defun %dedup-strings (seq)
  (let ((seen (make-hash-table :test #'equal))
        (out nil))
    (map nil (lambda (s)
               (unless (gethash s seen)
                 (setf (gethash s seen) t)
                 (push s out)))
         seq)
    (nreverse out)))

(defun mint-nhi-token (keyring &key parent-human-sub
                                    sub
                                    allowed-providers
                                    allowed-models
                                    (max-sensitivity "public")
                                    (max-requests-per-min 60)
                                    (max-budget-usd 0.0d0)
                                    ttl-seconds
                                    jti
                                    (now (current-unix-time))
                                    (revocation-registry nil))
  "Mint a short-lived, scope-restricted NHI capability JWT signed by KEYRING's active key.
Strictly validates all capability parameters fail-closed before signing.
Returns (VALUES jwt-string nhi-claims)."
  (let ((active-key (%keyring-get-active-key keyring)))
    (unless (and active-key (nhi-signing-key-signing-key active-key))
      (error 'crypto-error :reason :no-active-signing-key :detail "NHI keyring has no active signing key"))
    (unless (and (stringp parent-human-sub) (plusp (length parent-human-sub)))
      (error 'crypto-error :reason :invalid-parent-human-sub :detail "parent-human-sub must be a non-empty string"))
    (let* ((effective-jti (or jti (generate-jti)))
           (effective-sub (or sub (concatenate 'string "nhi:agent:" effective-jti)))
           (effective-ttl (or ttl-seconds (nhi-keyring-default-ttl-seconds keyring)))
           (providers (if (or (listp allowed-providers) (vectorp allowed-providers))
                          (%dedup-strings allowed-providers)
                          nil))
           (models (if (or (listp allowed-models) (vectorp allowed-models))
                       (%dedup-strings allowed-models)
                       nil)))
      (unless (and (stringp effective-jti) (plusp (length effective-jti)))
        (error 'crypto-error :reason :invalid-jti :detail "jti must be a non-empty string"))
      (unless (and (stringp effective-sub) (plusp (length effective-sub)))
        (error 'crypto-error :reason :invalid-sub :detail "sub must be a non-empty string"))
      (unless (and (integerp effective-ttl)
                   (<= (nhi-keyring-min-ttl-seconds keyring)
                       effective-ttl
                       (nhi-keyring-max-ttl-seconds keyring)))
        (error 'crypto-error
               :reason :token-ttl-exceeded
               :detail (format nil "Requested TTL ~S outside allowed bounds [~D, ~D]"
                               effective-ttl
                               (nhi-keyring-min-ttl-seconds keyring)
                               (nhi-keyring-max-ttl-seconds keyring))))
      (unless (and (plusp (length providers)) (every #'valid-provider-p providers))
        (error 'crypto-error
               :reason :invalid-allowed-providers
               :detail (format nil "allowed-providers must be non-empty subset of ~S" *known-providers*)))
      (unless (and (plusp (length models))
                   (every (lambda (m) (and (stringp m) (plusp (length m)))) models))
        (error 'crypto-error
               :reason :invalid-allowed-models
               :detail "allowed-models must be a non-empty sequence of non-empty strings"))
      (unless (valid-sensitivity-p max-sensitivity)
        (error 'crypto-error
               :reason :invalid-max-sensitivity
               :detail (format nil "max-sensitivity must be one of ~S" *sensitivity-levels*)))
      (unless (and (integerp max-requests-per-min)
                   (<= 1 max-requests-per-min *max-requests-per-min-cap*))
        (error 'crypto-error
               :reason :invalid-max-requests-per-min
               :detail "max-requests-per-min must be a positive integer within bounds"))
      (unless (and (realp max-budget-usd)
                   (not (complexp max-budget-usd))
                   (<= 0.0d0 (coerce max-budget-usd 'double-float) *max-budget-usd-cap*))
        (error 'crypto-error
               :reason :invalid-max-budget-usd
               :detail "max-budget-usd must be a non-negative finite real within bounds"))
      (let* ((budget-d (coerce max-budget-usd 'double-float))
             (iat now)
             (nbf now)
             (exp (+ now effective-ttl))
             (iss (nhi-keyring-issuer keyring))
             (aud (nhi-keyring-audience keyring))
             (payload (list (cons "iss" iss)
                            (cons "aud" aud)
                            (cons "sub" effective-sub)
                            (cons "iat" iat)
                            (cons "nbf" nbf)
                            (cons "exp" exp)
                            (cons "jti" effective-jti)
                            (cons "parent_human_sub" parent-human-sub)
                            (cons "allowed_providers" (coerce providers 'vector))
                            (cons "allowed_models" (coerce models 'vector))
                            (cons "max_sensitivity" max-sensitivity)
                            (cons "max_requests_per_min" max-requests-per-min)
                            (cons "max_budget_usd" budget-d)))
             (jwt (sign-jwt payload
                            (nhi-signing-key-signing-key active-key)
                            :alg (nhi-signing-key-alg active-key)
                            :kid (nhi-signing-key-kid active-key)
                            :typ +nhi-jwt-typ+))
             (claims (make-nhi-claims :iss iss
                                      :aud aud
                                      :sub effective-sub
                                      :exp exp
                                      :nbf nbf
                                      :iat iat
                                      :jti effective-jti
                                      :parent-human-sub parent-human-sub
                                      :allowed-providers providers
                                      :allowed-models models
                                      :max-sensitivity max-sensitivity
                                      :max-requests-per-min max-requests-per-min
                                      :max-budget-usd budget-d)))
        (when revocation-registry
          (record-nhi-grant revocation-registry claims :now now))
        (values jwt claims)))))

;;; ============================================================================
;;; Fail-Closed NHI Capability JWT Verification
;;; ============================================================================

(defun %finite-real-p (val)
  (and (realp val)
       (not (complexp val))
       (or (not (floatp val))
           (and #+sbcl (not (sb-ext:float-nan-p val))
                #+sbcl (not (sb-ext:float-infinity-p val))
                #-sbcl t))))

(defun verify-nhi-token (token keyring
                         &key (now (current-unix-time))
                              (revocation-registry nil)
                              (enforce-replay-check nil)
                              (allowed-algs '("ES256" "HS256")))
  "Verify an NHI capability JWT strictly fail-closed.
Enforces header typ='nhi+jwt', explicit algorithm allowlist, kid lookup, signature,
all standard claims (iss, aud, sub, exp, nbf, iat, jti, max TTL), all 6 custom NHI claims,
and active revocation / optional replay check.
Always returns an AUTH-RESULT (:ALLOW with NHI-CLAIMS or :DENY with deterministic reason)."
  (multiple-value-bind (jwt parse-deny) (parse-jwt-raw token)
    (when parse-deny
      (return-from verify-nhi-token parse-deny))
    (let* ((header (parsed-jwt-header jwt))
           (payload (parsed-jwt-payload jwt))
           (alg (parsed-jwt-alg jwt))
           (kid (parsed-jwt-kid jwt))
           (typ (parsed-jwt-typ jwt))
           (skew (nhi-keyring-clock-skew-seconds keyring)))
      ;; 1. Explicit JWT typing check (RFC 8725 Section 3.11)
      (unless (and (stringp typ) (string= typ +nhi-jwt-typ+))
        (return-from verify-nhi-token
          (make-deny-result :invalid-nhi-typ
                            (format nil "Expected header typ=~S, got ~S" +nhi-jwt-typ+ typ)
                            :header header)))
      ;; 2. Algorithm allowlist check
      (unless (member alg allowed-algs :test #'string=)
        (return-from verify-nhi-token
          (make-deny-result :algorithm-not-allowed
                            (format nil "NHI algorithm ~S is not allowed" alg)
                            :header header)))
      ;; 3. Key ID presence and keyring lookup
      (unless (and (stringp kid) (plusp (length kid)))
        (return-from verify-nhi-token
          (make-deny-result :missing-kid "NHI JWT header missing non-empty 'kid'" :header header)))
      (let ((key-entry (%keyring-get-key keyring kid)))
        (unless key-entry
          (return-from verify-nhi-token
            (make-deny-result :unknown-kid
                              (format nil "Unknown NHI signing kid ~S" kid)
                              :header header)))
        ;; 4. Key-to-algorithm strict binding
        (unless (string= (nhi-signing-key-alg key-entry) alg)
          (return-from verify-nhi-token
            (make-deny-result :key-algorithm-mismatch
                              (format nil "Key ~S is bound to ~S, not ~S"
                                      kid (nhi-signing-key-alg key-entry) alg)
                              :header header)))
        ;; 5. Cryptographic signature verification
        (multiple-value-bind (sig-ok sig-reason)
            (verify-jwt-signature jwt (nhi-signing-key-verify-key key-entry)
                                  :allowed-algs allowed-algs)
          (unless sig-ok
            (return-from verify-nhi-token
              (make-deny-result sig-reason "NHI JWT signature verification failed" :header header)))))
      ;; 6. Strict standard claims enforcement (ALL required!)
      (multiple-value-bind (iss iss-p) (gethash "iss" payload)
        (unless iss-p
          (return-from verify-nhi-token
            (make-deny-result :missing-iss "Missing required 'iss' claim" :header header)))
        (unless (and (stringp iss) (string= iss (nhi-keyring-issuer keyring)))
          (return-from verify-nhi-token
            (make-deny-result :invalid-iss "NHI 'iss' claim mismatch" :header header)))
        (multiple-value-bind (aud aud-p) (gethash "aud" payload)
          (unless aud-p
            (return-from verify-nhi-token
              (make-deny-result :missing-aud "Missing required 'aud' claim" :header header)))
          (multiple-value-bind (aud-match aud-valid)
              (%audience-matches-p aud (list (nhi-keyring-audience keyring)))
            (unless (and aud-valid aud-match)
              (return-from verify-nhi-token
                (make-deny-result :invalid-aud "NHI 'aud' claim mismatch" :header header))))
          (multiple-value-bind (sub sub-p) (gethash "sub" payload)
            (unless sub-p
              (return-from verify-nhi-token
                (make-deny-result :missing-sub "Missing required 'sub' claim" :header header)))
            (unless (and (stringp sub) (plusp (length sub)))
              (return-from verify-nhi-token
                (make-deny-result :invalid-sub "'sub' must be a non-empty string" :header header)))
            (multiple-value-bind (exp exp-p) (gethash "exp" payload)
              (unless exp-p
                (return-from verify-nhi-token
                  (make-deny-result :missing-exp "Missing required 'exp' claim" :header header)))
              (unless (integerp exp)
                (return-from verify-nhi-token
                  (make-deny-result :invalid-exp "'exp' must be an integer timestamp" :header header)))
              (when (> now (+ exp skew))
                (return-from verify-nhi-token
                  (make-deny-result :token-expired "NHI token has expired" :header header)))
              (multiple-value-bind (nbf nbf-p) (gethash "nbf" payload)
                (unless nbf-p
                  (return-from verify-nhi-token
                    (make-deny-result :missing-nbf "Missing required 'nbf' claim" :header header)))
                (unless (integerp nbf)
                  (return-from verify-nhi-token
                    (make-deny-result :invalid-nbf "'nbf' must be an integer timestamp" :header header)))
                (when (> nbf exp)
                  (return-from verify-nhi-token
                    (make-deny-result :invalid-nbf "'nbf' cannot be after 'exp'" :header header)))
                (when (< (+ now skew) nbf)
                  (return-from verify-nhi-token
                    (make-deny-result :token-not-yet-valid "NHI token is not valid yet (nbf)" :header header)))
                (multiple-value-bind (iat iat-p) (gethash "iat" payload)
                  (unless iat-p
                    (return-from verify-nhi-token
                      (make-deny-result :missing-iat "Missing required 'iat' claim" :header header)))
                  (unless (integerp iat)
                    (return-from verify-nhi-token
                      (make-deny-result :invalid-iat "'iat' must be an integer timestamp" :header header)))
                  (when (> iat (+ now skew))
                    (return-from verify-nhi-token
                      (make-deny-result :token-issued-in-future "NHI token 'iat' exceeds clock skew tolerance" :header header)))
                  (when (> iat exp)
                    (return-from verify-nhi-token
                      (make-deny-result :invalid-iat "'iat' cannot be after 'exp'" :header header)))
                  ;; Enforce hard maximum token lifetime bound
                  (when (> (- exp nbf) (nhi-keyring-max-ttl-seconds keyring))
                    (return-from verify-nhi-token
                      (make-deny-result :token-ttl-exceeded
                                        "NHI token lifetime exceeds keyring max TTL"
                                        :header header)))
                  (multiple-value-bind (jti jti-p) (gethash "jti" payload)
                    (unless jti-p
                      (return-from verify-nhi-token
                        (make-deny-result :missing-jti "Missing required 'jti' claim" :header header)))
                    (unless (and (stringp jti) (plusp (length jti)))
                      (return-from verify-nhi-token
                        (make-deny-result :invalid-jti "'jti' must be a non-empty string" :header header)))
                    ;; 7. Strict custom NHI capability claims enforcement (ALL 6 required!)
                    (multiple-value-bind (parent parent-p) (gethash "parent_human_sub" payload)
                      (unless parent-p
                        (return-from verify-nhi-token
                          (make-deny-result :missing-parent-human-sub
                                            "Missing required 'parent_human_sub' claim"
                                            :header header)))
                      (unless (and (stringp parent) (plusp (length parent)))
                        (return-from verify-nhi-token
                          (make-deny-result :invalid-parent-human-sub
                                            "'parent_human_sub' must be a non-empty string"
                                            :header header)))
                      (multiple-value-bind (providers-raw prov-p) (gethash "allowed_providers" payload)
                        (unless prov-p
                          (return-from verify-nhi-token
                            (make-deny-result :missing-allowed-providers
                                              "Missing required 'allowed_providers' claim"
                                              :header header)))
                        (unless (and (vectorp providers-raw)
                                     (not (stringp providers-raw))
                                     (plusp (length providers-raw))
                                     (every #'valid-provider-p providers-raw))
                          (return-from verify-nhi-token
                            (make-deny-result :invalid-allowed-providers
                                              "'allowed_providers' must be a non-empty array of known providers"
                                              :header header)))
                        (multiple-value-bind (models-raw models-p) (gethash "allowed_models" payload)
                          (unless models-p
                            (return-from verify-nhi-token
                              (make-deny-result :missing-allowed-models
                                                "Missing required 'allowed_models' claim"
                                                :header header)))
                          (unless (and (vectorp models-raw)
                                       (not (stringp models-raw))
                                       (plusp (length models-raw))
                                       (every (lambda (m) (and (stringp m) (plusp (length m)))) models-raw))
                            (return-from verify-nhi-token
                              (make-deny-result :invalid-allowed-models
                                                "'allowed_models' must be a non-empty array of non-empty strings"
                                                :header header)))
                          (multiple-value-bind (max-sens sens-p) (gethash "max_sensitivity" payload)
                            (unless sens-p
                              (return-from verify-nhi-token
                                (make-deny-result :missing-max-sensitivity
                                                  "Missing required 'max_sensitivity' claim"
                                                  :header header)))
                            (unless (valid-sensitivity-p max-sens)
                              (return-from verify-nhi-token
                                (make-deny-result :invalid-max-sensitivity
                                                  "'max_sensitivity' must be a recognized sensitivity level"
                                                  :header header)))
                            (multiple-value-bind (rpm rpm-p) (gethash "max_requests_per_min" payload)
                              (unless rpm-p
                                (return-from verify-nhi-token
                                  (make-deny-result :missing-max-requests-per-min
                                                    "Missing required 'max_requests_per_min' claim"
                                                    :header header)))
                              (unless (and (integerp rpm) (<= 1 rpm *max-requests-per-min-cap*))
                                (return-from verify-nhi-token
                                  (make-deny-result :invalid-max-requests-per-min
                                                    "'max_requests_per_min' must be a positive integer within bounds"
                                                    :header header)))
                              (multiple-value-bind (budget budget-p) (gethash "max_budget_usd" payload)
                                (unless budget-p
                                  (return-from verify-nhi-token
                                    (make-deny-result :missing-max-budget-usd
                                                      "Missing required 'max_budget_usd' claim"
                                                      :header header)))
                                (unless (and (%finite-real-p budget)
                                             (<= 0.0d0 (coerce budget 'double-float) *max-budget-usd-cap*))
                                  (return-from verify-nhi-token
                                    (make-deny-result :invalid-max-budget-usd
                                                      "'max_budget_usd' must be a non-negative finite number"
                                                      :header header)))
                                ;; 8. Active revocation and replay protection (performed last so invalid tokens cannot pollute replay cache)
                                (when revocation-registry
                                  (when (jti-revoked-p revocation-registry jti)
                                    (return-from verify-nhi-token
                                      (make-deny-result :token-revoked
                                                        "NHI token 'jti' has been revoked"
                                                        :header header)))
                                  (when (and enforce-replay-check
                                             (record-and-check-replay-p revocation-registry jti :now now :exp exp))
                                    (return-from verify-nhi-token
                                      (make-deny-result :token-replayed
                                                        "NHI token 'jti' replay detected"
                                                        :header header))))
                                (make-allow-result
                                 :header header
                                 :claims (make-nhi-claims
                                          :iss iss
                                          :aud (nhi-keyring-audience keyring)
                                          :sub sub
                                          :exp exp
                                          :nbf nbf
                                          :iat iat
                                          :jti jti
                                          :parent-human-sub parent
                                          :allowed-providers (%dedup-strings providers-raw)
                                          :allowed-models (%dedup-strings models-raw)
                                          :max-sensitivity max-sens
                                          :max-requests-per-min rpm
                                          :max-budget-usd (coerce budget 'double-float)))))))))))))))))))
