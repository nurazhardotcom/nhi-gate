;;;; src/oidc.lisp --- OIDC JWKS Cache (with kid rotation) & Human ID Token Verifier
;;;;
;;;; Verifies federated human OIDC ID tokens (Google, GitHub, or generic OIDC provider)
;;;; against public JWKS endpoints using RS256/ES256. Never stores passwords or sessions.

(in-package #:nhi-gate)

(declaim (ftype (function (t t) t) jti-revoked-p))

;;; ============================================================================
;;; JWK & JWKS Parsing
;;; ============================================================================

(defstruct (jwk-entry (:constructor make-jwk-entry))
  "Parsed entry in a JWKS keyset. If REJECTION-REASON is non-nil, lookup fails closed."
  (kid "" :type string)
  (kty nil)
  (alg nil)
  (use nil)
  (key-ops nil)
  (public-key nil)
  (rejection-reason nil)
  (rejection-detail ""))

(defun %jwk-kty-matches-alg-p (kty alg)
  (or (and (string= kty "RSA") (string= alg "RS256"))
      (and (string= kty "EC")  (string= alg "ES256"))))

(defun %json-optional-string (ht key)
  "Extract optional string field; returns (VALUES value-or-nil valid-p)."
  (multiple-value-bind (val present) (gethash key ht)
    (cond
      ((or (not present) (eq val :null)) (values nil t))
      ((stringp val) (values val t))
      (t (values nil nil)))))

(defun parse-jwk-entry (jwk-ht)
  "Parse a single JWK hash-table into a JWK-ENTRY.
Returns NIL only if the JWK has no usable string 'kid' (cannot be indexed by kid).
Keys with bad 'use', 'key_ops', mismatched 'alg', or invalid key material are returned
with REJECTION-REASON set so referencing that kid fails closed deterministically."
  (unless (hash-table-p jwk-ht)
    (return-from parse-jwk-entry nil))
  (let ((kid (gethash "kid" jwk-ht)))
    (unless (and (stringp kid) (plusp (length kid)))
      (return-from parse-jwk-entry nil))
    (multiple-value-bind (kty kty-ok) (%json-optional-string jwk-ht "kty")
      (multiple-value-bind (alg alg-ok) (%json-optional-string jwk-ht "alg")
        (multiple-value-bind (use use-ok) (%json-optional-string jwk-ht "use")
          (multiple-value-bind (key-ops key-ops-present) (gethash "key_ops" jwk-ht)
            (cond
              ((or (not kty-ok) (null kty))
               (make-jwk-entry :kid kid
                               :rejection-reason :invalid-jwk
                               :rejection-detail "JWK missing string 'kty'"))
              ((not alg-ok)
               (make-jwk-entry :kid kid :kty kty
                               :rejection-reason :invalid-jwk
                               :rejection-detail "JWK 'alg' must be a string"))
              ((not use-ok)
               (make-jwk-entry :kid kid :kty kty :alg alg
                               :rejection-reason :invalid-jwk
                               :rejection-detail "JWK 'use' must be a string"))
              ((and use (not (string= use "sig")))
               (make-jwk-entry :kid kid :kty kty :alg alg :use use
                               :rejection-reason :key-algorithm-mismatch
                               :rejection-detail (format nil "JWK use=~S is not 'sig'" use)))
              ((and key-ops-present
                    (not (eq key-ops :null))
                    (not (and (vectorp key-ops)
                              (not (stringp key-ops))
                              (every #'stringp key-ops)
                              (find "verify" key-ops :test #'string=))))
               (make-jwk-entry :kid kid :kty kty :alg alg :use use :key-ops key-ops
                               :rejection-reason :key-algorithm-mismatch
                               :rejection-detail "JWK key_ops does not permit 'verify'"))
              ((and alg (not (%jwk-kty-matches-alg-p kty alg)))
               (make-jwk-entry :kid kid :kty kty :alg alg :use use :key-ops key-ops
                               :rejection-reason :key-algorithm-mismatch
                               :rejection-detail (format nil "JWK kty=~S incompatible with alg=~S" kty alg)))
              (t
               (handler-case
                   (let ((pub (jwk-to-public-key jwk-ht)))
                     (make-jwk-entry :kid kid
                                     :kty kty
                                     :alg alg
                                     :use use
                                     :key-ops key-ops
                                     :public-key pub))
                 (crypto-error (e)
                   (make-jwk-entry :kid kid :kty kty :alg alg :use use :key-ops key-ops
                                   :rejection-reason (crypto-error-reason e)
                                   :rejection-detail (crypto-error-detail e)))
                 (error (e)
                   (make-jwk-entry :kid kid :kty kty :alg alg :use use :key-ops key-ops
                                   :rejection-reason :invalid-jwk
                                   :rejection-detail (princ-to-string e))))))))))))

(defun parse-jwks-json (json-string)
  "Strictly parse a JWKS JSON document into a hash-table mapping kid -> JWK-ENTRY.
Duplicate kids in the same JWKS are marked fail-closed (:INVALID-JWK).
Signals CRYPTO-ERROR with :JWKS-FETCH-FAILED if the JWKS envelope is malformed."
  (when (or (not (stringp json-string))
            (> (length json-string) *max-jwks-bytes*))
    (error 'crypto-error
           :reason :jwks-fetch-failed
           :detail "JWKS payload is missing or exceeds maximum size"))
  (let* ((doc (handler-case (parse-json-object-strict json-string)
                (error (e)
                  (error 'crypto-error
                         :reason :jwks-fetch-failed
                         :detail (format nil "Malformed JWKS JSON: ~A" e)))))
         (keys-vec (gethash "keys" doc)))
    (unless (and (vectorp keys-vec) (not (stringp keys-vec)))
      (error 'crypto-error
             :reason :jwks-fetch-failed
             :detail "JWKS document missing 'keys' array"))
    (let ((table (make-hash-table :test #'equal)))
      (loop for item across keys-vec
            for entry = (parse-jwk-entry item)
            when entry
              do (let ((kid (jwk-entry-kid entry)))
                   (if (nth-value 1 (gethash kid table))
                       ;; Ambiguous duplicate kid in JWKS -> mark fail-closed
                       (setf (gethash kid table)
                             (make-jwk-entry :kid kid
                                             :rejection-reason :invalid-jwk
                                             :rejection-detail (format nil "Duplicate kid ~S in JWKS" kid)))
                       (setf (gethash kid table) entry))))
      table)))

;;; ============================================================================
;;; Thread-Safe JWKS Cache with Rotation & Refresh Rate-Limiting
;;; ============================================================================

(defun %parse-cache-control-max-age (cache-control)
  "Extract integer max-age seconds from HTTP Cache-Control header, or NIL."
  (when (stringp cache-control)
    (let* ((lower (string-downcase cache-control))
           (pos (search "max-age=" lower)))
      (when pos
        (let* ((start (+ pos 8))
               (end (loop for i from start below (length lower)
                          while (%ascii-digit-p (char lower i))
                          finally (return i))))
          (when (> end start)
            (ignore-errors (parse-integer lower :start start :end end))))))))

(defun default-jwks-http-fetcher (jwks-uri)
  "Fetch JWKS JSON over HTTPS via Dexador. Returns (VALUES body-string cache-control-header)."
  (multiple-value-bind (body status headers)
      (dexador:get jwks-uri
                   :connect-timeout 5
                   :read-timeout 5
                   :keep-alive nil
                   :insecure nil)
    (unless (= status 200)
      (error 'crypto-error
             :reason :jwks-fetch-failed
             :detail (format nil "JWKS HTTP status ~D from ~A" status jwks-uri)))
    (let ((body-str (etypecase body
                      (string body)
                      ((vector (unsigned-byte 8)) (utf8-octets-to-string body))))
          (cc (and (hash-table-p headers) (gethash "cache-control" headers))))
      (when (> (length body-str) *max-jwks-bytes*)
        (error 'crypto-error
               :reason :jwks-fetch-failed
               :detail "JWKS HTTP response exceeds maximum allowed bytes"))
      (values body-str cc))))

(defstruct (jwks-cache (:constructor %make-jwks-cache))
  "Thread-safe JWKS cache supporting TTL expiry, kid-miss key rotation, and DoS throttling."
  (jwks-uri "" :type string)
  (fetcher #'default-jwks-http-fetcher :type function)
  (default-ttl-seconds 300 :type (integer 1 *))
  (min-ttl-seconds 30 :type (integer 1 *))
  (max-ttl-seconds 3600 :type (integer 1 *))
  (min-refresh-interval-seconds 10 :type (integer 0 *))
  (keys (make-hash-table :test #'equal) :type hash-table)
  (fetched-at nil)
  (expires-at 0 :type integer)
  (last-refresh-attempt-at 0 :type integer)
  (lock (bt:make-lock "nhi-gate-jwks-cache")))

(defun make-jwks-cache (jwks-uri &key (fetcher #'default-jwks-http-fetcher)
                                      (default-ttl-seconds 300)
                                      (min-ttl-seconds 30)
                                      (max-ttl-seconds 3600)
                                      (min-refresh-interval-seconds 10))
  (%make-jwks-cache :jwks-uri jwks-uri
                    :fetcher fetcher
                    :default-ttl-seconds default-ttl-seconds
                    :min-ttl-seconds min-ttl-seconds
                    :max-ttl-seconds max-ttl-seconds
                    :min-refresh-interval-seconds min-refresh-interval-seconds))

(defun jwks-cache-key-count (cache)
  (bt:with-lock-held ((jwks-cache-lock cache))
    (hash-table-count (jwks-cache-keys cache))))

(defun %jwks-cache-refresh-unlocked (cache now)
  "Perform JWKS fetch and parse. Caller must hold CACHE lock."
  (setf (jwks-cache-last-refresh-attempt-at cache) now)
  (handler-case
      (multiple-value-bind (body cache-control)
          (funcall (jwks-cache-fetcher cache) (jwks-cache-jwks-uri cache))
        (let* ((parsed-keys (parse-jwks-json body))
               (cc-age (%parse-cache-control-max-age cache-control))
               (raw-ttl (or cc-age (jwks-cache-default-ttl-seconds cache)))
               (clamped-ttl (max (jwks-cache-min-ttl-seconds cache)
                                 (min (jwks-cache-max-ttl-seconds cache) raw-ttl))))
          (setf (jwks-cache-keys cache) parsed-keys
                (jwks-cache-fetched-at cache) now
                (jwks-cache-expires-at cache) (+ now clamped-ttl))
          (values t :ok "")))
    (crypto-error (e)
      (values nil :jwks-fetch-failed (crypto-error-detail e)))
    (error (e)
      (values nil :jwks-fetch-failed (princ-to-string e)))))

(defun jwks-cache-refresh (cache &key (now (current-unix-time)))
  "Force refresh of JWKS cache."
  (bt:with-lock-held ((jwks-cache-lock cache))
    (%jwks-cache-refresh-unlocked cache now)))

(defun jwks-cache-get-key (cache kid &key (now (current-unix-time)))
  "Look up KID in CACHE, automatically refreshing on cold/expired cache or unknown KID rotation.
Returns (VALUES jwk-entry :OK \"\") or (VALUES NIL reason-keyword detail-string)."
  (unless (and (stringp kid) (plusp (length kid)))
    (return-from jwks-cache-get-key
      (values nil :missing-kid "JWT header missing non-empty 'kid'")))
  (bt:with-lock-held ((jwks-cache-lock cache))
    (let* ((warm-p (and (jwks-cache-fetched-at cache)
                        (< now (jwks-cache-expires-at cache))))
           (cached (when warm-p (gethash kid (jwks-cache-keys cache)))))
      ;; Fast path: warm cache hit
      (when cached
        (return-from jwks-cache-get-key (values cached :ok "")))
      ;; Slow path: cold/expired cache OR key rotation (unknown kid)
      (let ((can-refresh-p
              (or (not warm-p)
                  (>= (- now (jwks-cache-last-refresh-attempt-at cache))
                      (jwks-cache-min-refresh-interval-seconds cache)))))
        (when can-refresh-p
          (multiple-value-bind (ok reason detail)
              (%jwks-cache-refresh-unlocked cache now)
            (unless ok
              (if warm-p
                  (return-from jwks-cache-get-key
                    (values nil :unknown-kid
                            (format nil "Unknown kid ~S (rotation refresh failed: ~A)" kid detail)))
                  (return-from jwks-cache-get-key
                    (values nil reason detail))))))
        ;; Look up after refresh (or throttled miss)
        (let ((entry (gethash kid (jwks-cache-keys cache))))
          (if entry
              (values entry :ok "")
              (values nil :unknown-kid
                      (format nil "Key ID ~S not present in JWKS" kid))))))))

;;; ============================================================================
;;; OIDC Provider Configuration & Human ID Token Verification
;;; ============================================================================

(defstruct (oidc-provider-config (:constructor %make-oidc-provider-config))
  "Fail-closed configuration for verifying federated Human OIDC ID tokens."
  (name "oidc" :type string)
  (allowed-issuers nil :type list)
  (allowed-audiences nil :type list)
  (allowed-algs '("RS256" "ES256") :type list)
  (jwks-cache nil :type jwks-cache)
  (clock-skew-seconds 30 :type (integer 0 *))
  (max-token-age-seconds nil)
  (require-nbf nil :type boolean)
  (require-jti nil :type boolean)
  (require-email-verified nil :type boolean)
  (allowed-subs nil :type list))

(defun %ensure-string-list (val label)
  (let ((lst (cond
               ((null val) nil)
               ((stringp val) (list val))
               ((listp val) val)
               ((vectorp val) (coerce val 'list))
               (t (error "Invalid ~A: expected string or list of strings" label)))))
    (unless (every (lambda (s) (and (stringp s) (plusp (length s)))) lst)
      (error "Invalid ~A: all entries must be non-empty strings" label))
    lst))

(defun make-oidc-provider-config (&key (name "oidc")
                                       allowed-issuers
                                       audience
                                       allowed-audiences
                                       jwks-uri
                                       jwks-cache
                                       (fetcher #'default-jwks-http-fetcher)
                                       (allowed-algs '("RS256" "ES256"))
                                       (clock-skew-seconds 30)
                                       (max-token-age-seconds nil)
                                       (require-nbf nil)
                                       (require-jti nil)
                                       (require-email-verified nil)
                                       (allowed-subs nil)
                                       (jwks-default-ttl-seconds 300)
                                       (jwks-min-refresh-interval-seconds 10))
  (let ((issuers (%ensure-string-list allowed-issuers "allowed-issuers"))
        (auds (%ensure-string-list (or allowed-audiences audience) "audience"))
        (algs (%ensure-string-list allowed-algs "allowed-algs"))
        (subs (%ensure-string-list allowed-subs "allowed-subs")))
    (unless issuers (error "OIDC provider requires at least one allowed issuer"))
    (unless auds (error "OIDC provider requires at least one allowed audience"))
    ;; Fail-closed: OIDC federation MUST use asymmetric signatures only (RS256/ES256)
    (unless (and algs (every (lambda (a) (member a '("RS256" "ES256") :test #'string=)) algs))
      (error "OIDC allowed-algs may only include RS256 and/or ES256, got ~S" algs))
    (unless (and (integerp clock-skew-seconds) (>= clock-skew-seconds 0))
      (error "clock-skew-seconds must be a non-negative integer"))
    (let ((cache (or jwks-cache
                     (progn
                       (unless (and (stringp jwks-uri) (plusp (length jwks-uri)))
                         (error "OIDC provider requires :jwks-uri or :jwks-cache"))
                       (make-jwks-cache jwks-uri
                                        :fetcher fetcher
                                        :default-ttl-seconds jwks-default-ttl-seconds
                                        :min-refresh-interval-seconds jwks-min-refresh-interval-seconds)))))
      (%make-oidc-provider-config :name name
                                  :allowed-issuers issuers
                                  :allowed-audiences auds
                                  :allowed-algs algs
                                  :jwks-cache cache
                                  :clock-skew-seconds clock-skew-seconds
                                  :max-token-age-seconds max-token-age-seconds
                                  :require-nbf require-nbf
                                  :require-jti require-jti
                                  :require-email-verified require-email-verified
                                  :allowed-subs subs))))

(defun make-google-oidc-config (&key audience allowed-audiences
                                     (fetcher #'default-jwks-http-fetcher)
                                     jwks-cache
                                     (clock-skew-seconds 30)
                                     (require-email-verified t)
                                     (allowed-subs nil))
  "Preset OIDC config for Google Accounts ID tokens."
  (make-oidc-provider-config :name "google"
                             :allowed-issuers '("https://accounts.google.com")
                             :audience audience
                             :allowed-audiences allowed-audiences
                             :jwks-uri "https://www.googleapis.com/oauth2/v3/certs"
                             :jwks-cache jwks-cache
                             :fetcher fetcher
                             :allowed-algs '("RS256" "ES256")
                             :clock-skew-seconds clock-skew-seconds
                             :require-nbf nil
                             :require-jti nil
                             :require-email-verified require-email-verified
                             :allowed-subs allowed-subs))

(defun make-github-oidc-config (&key audience allowed-audiences
                                     (fetcher #'default-jwks-http-fetcher)
                                     jwks-cache
                                     (clock-skew-seconds 30)
                                     (allowed-subs nil))
  "Preset OIDC config for GitHub OIDC tokens."
  (make-oidc-provider-config :name "github"
                             :allowed-issuers '("https://token.actions.githubusercontent.com")
                             :audience audience
                             :allowed-audiences allowed-audiences
                             :jwks-uri "https://token.actions.githubusercontent.com/.well-known/jwks"
                             :jwks-cache jwks-cache
                             :fetcher fetcher
                             :allowed-algs '("RS256" "ES256")
                             :clock-skew-seconds clock-skew-seconds
                             :require-nbf t
                             :require-jti t
                             :require-email-verified nil
                             :allowed-subs allowed-subs))

(defstruct (oidc-principal (:constructor make-oidc-principal))
  "Verified federated human principal extracted from an OIDC ID token."
  (sub "" :type string)
  (iss "" :type string)
  (aud nil)
  (email nil)
  (email-verified nil :type boolean)
  (exp 0 :type integer)
  (iat nil)
  (nbf nil)
  (jti nil)
  (raw-claims nil :type hash-table))

(defun %audience-matches-p (aud-claim allowed-audiences)
  "RFC 7519 Section 4.1.3: 'aud' may be a single string or a non-empty array of strings.
Returns (VALUES matched-p valid-type-p)."
  (cond
    ((and (stringp aud-claim) (plusp (length aud-claim)))
     (values (and (member aud-claim allowed-audiences :test #'string=) t) t))
    ((and (vectorp aud-claim)
          (not (stringp aud-claim))
          (plusp (length aud-claim))
          (every (lambda (x) (and (stringp x) (plusp (length x)))) aud-claim))
     (values (and (some (lambda (x) (member x allowed-audiences :test #'string=)) aud-claim) t) t))
    (t
     (values nil nil))))

(defun verify-oidc-id-token (token provider-config
                             &key (now (current-unix-time))
                                  (revocation-registry nil))
  "Verify a Human OIDC ID token against PROVIDER-CONFIG's JWKS cache and strict claims.
Always returns an AUTH-RESULT (:ALLOW with OIDC-PRINCIPAL, or :DENY with deterministic reason)."
  (multiple-value-bind (jwt parse-deny) (parse-jwt-raw token)
    (when parse-deny
      (return-from verify-oidc-id-token parse-deny))
    (let* ((header (parsed-jwt-header jwt))
           (payload (parsed-jwt-payload jwt))
           (alg (parsed-jwt-alg jwt))
           (kid (parsed-jwt-kid jwt))
           (allowed-algs (oidc-provider-config-allowed-algs provider-config))
           (skew (oidc-provider-config-clock-skew-seconds provider-config)))
      ;; 1. Algorithm allowlist check (blocks alg:none, HS256 confusion, etc.)
      (unless (member alg allowed-algs :test #'string=)
        (return-from verify-oidc-id-token
          (make-deny-result :algorithm-not-allowed
                            (format nil "OIDC algorithm ~S is not allowed" alg)
                            :header header)))
      ;; 2. Key ID presence check
      (unless (and (stringp kid) (plusp (length kid)))
        (return-from verify-oidc-id-token
          (make-deny-result :missing-kid "OIDC JWT header missing non-empty 'kid'" :header header)))
      ;; 3. JWKS cache lookup with key-rotation refresh
      (multiple-value-bind (jwk-entry lookup-reason lookup-detail)
          (jwks-cache-get-key (oidc-provider-config-jwks-cache provider-config) kid :now now)
        (unless jwk-entry
          (return-from verify-oidc-id-token
            (make-deny-result lookup-reason lookup-detail :header header)))
        ;; 4. JWK metadata & key-algorithm binding check
        (when (jwk-entry-rejection-reason jwk-entry)
          (return-from verify-oidc-id-token
            (make-deny-result (jwk-entry-rejection-reason jwk-entry)
                              (jwk-entry-rejection-detail jwk-entry)
                              :header header)))
        (when (and (jwk-entry-alg jwk-entry)
                   (not (string= (jwk-entry-alg jwk-entry) alg)))
          (return-from verify-oidc-id-token
            (make-deny-result :key-algorithm-mismatch
                              (format nil "JWK alg ~S does not match JWT alg ~S"
                                      (jwk-entry-alg jwk-entry) alg)
                              :header header)))
        (unless (%jwk-kty-matches-alg-p (jwk-entry-kty jwk-entry) alg)
          (return-from verify-oidc-id-token
            (make-deny-result :key-algorithm-mismatch
                              (format nil "JWK kty ~S incompatible with JWT alg ~S"
                                      (jwk-entry-kty jwk-entry) alg)
                              :header header)))
        ;; 5. Cryptographic signature verification (BEFORE trusting any payload claims)
        (multiple-value-bind (sig-ok sig-reason)
            (verify-jwt-signature jwt (jwk-entry-public-key jwk-entry) :allowed-algs allowed-algs)
          (unless sig-ok
            (return-from verify-oidc-id-token
              (make-deny-result sig-reason "OIDC JWT signature verification failed" :header header)))))
      ;; 6. Strict claim validation
      ;; iss (required)
      (multiple-value-bind (iss iss-present) (gethash "iss" payload)
        (unless iss-present
          (return-from verify-oidc-id-token
            (make-deny-result :missing-iss "Missing required 'iss' claim" :header header)))
        (unless (and (stringp iss)
                     (member iss (oidc-provider-config-allowed-issuers provider-config) :test #'string=))
          (return-from verify-oidc-id-token
            (make-deny-result :invalid-iss (format nil "Issuer ~S not in allowlist" iss) :header header)))
        ;; aud (required)
        (multiple-value-bind (aud aud-present) (gethash "aud" payload)
          (unless aud-present
            (return-from verify-oidc-id-token
              (make-deny-result :missing-aud "Missing required 'aud' claim" :header header)))
          (multiple-value-bind (aud-match aud-valid)
              (%audience-matches-p aud (oidc-provider-config-allowed-audiences provider-config))
            (unless (and aud-valid aud-match)
              (return-from verify-oidc-id-token
                (make-deny-result :invalid-aud "Audience does not match expected client ID" :header header))))
          ;; sub (required)
          (multiple-value-bind (sub sub-present) (gethash "sub" payload)
            (unless sub-present
              (return-from verify-oidc-id-token
                (make-deny-result :missing-sub "Missing required 'sub' claim" :header header)))
            (unless (and (stringp sub) (plusp (length sub)))
              (return-from verify-oidc-id-token
                (make-deny-result :invalid-sub "'sub' must be a non-empty string" :header header)))
            (when (and (oidc-provider-config-allowed-subs provider-config)
                       (not (member sub (oidc-provider-config-allowed-subs provider-config) :test #'string=)))
              (return-from verify-oidc-id-token
                (make-deny-result :unauthorized-sub "Subject is not in allowed human principals" :header header)))
            ;; exp (required)
            (multiple-value-bind (exp exp-present) (gethash "exp" payload)
              (unless exp-present
                (return-from verify-oidc-id-token
                  (make-deny-result :missing-exp "Missing required 'exp' claim" :header header)))
              (unless (integerp exp)
                (return-from verify-oidc-id-token
                  (make-deny-result :invalid-exp "'exp' must be an integer Unix timestamp" :header header)))
              (when (> now (+ exp skew))
                (return-from verify-oidc-id-token
                  (make-deny-result :token-expired "OIDC ID token has expired" :header header)))
              ;; nbf (required if configured; always strictly validated if present)
              (multiple-value-bind (nbf nbf-present) (gethash "nbf" payload)
                (when (and (not nbf-present) (oidc-provider-config-require-nbf provider-config))
                  (return-from verify-oidc-id-token
                    (make-deny-result :missing-nbf "Missing required 'nbf' claim" :header header)))
                (when nbf-present
                  (unless (integerp nbf)
                    (return-from verify-oidc-id-token
                      (make-deny-result :invalid-nbf "'nbf' must be an integer Unix timestamp" :header header)))
                  (when (> nbf exp)
                    (return-from verify-oidc-id-token
                      (make-deny-result :invalid-nbf "'nbf' cannot be after 'exp'" :header header)))
                  (when (< (+ now skew) nbf)
                    (return-from verify-oidc-id-token
                      (make-deny-result :token-not-yet-valid "OIDC ID token is not valid yet (nbf)" :header header))))
                ;; iat (always strictly validated if present)
                (multiple-value-bind (iat iat-present) (gethash "iat" payload)
                  (when iat-present
                    (unless (integerp iat)
                      (return-from verify-oidc-id-token
                        (make-deny-result :invalid-iat "'iat' must be an integer Unix timestamp" :header header)))
                    (when (> iat (+ now skew))
                      (return-from verify-oidc-id-token
                        (make-deny-result :token-issued-in-future "OIDC token 'iat' exceeds clock skew tolerance" :header header)))
                    (let ((max-age (oidc-provider-config-max-token-age-seconds provider-config)))
                      (when (and max-age (> (- now iat) (+ max-age skew)))
                        (return-from verify-oidc-id-token
                          (make-deny-result :token-expired "OIDC token exceeds maximum allowed age" :header header)))))
                  ;; jti (required if configured; validated + revocation checked if present)
                  (multiple-value-bind (jti jti-present) (gethash "jti" payload)
                    (when (and (not jti-present) (oidc-provider-config-require-jti provider-config))
                      (return-from verify-oidc-id-token
                        (make-deny-result :missing-jti "Missing required 'jti' claim" :header header)))
                    (when jti-present
                      (unless (and (stringp jti) (plusp (length jti)))
                        (return-from verify-oidc-id-token
                          (make-deny-result :invalid-jti "'jti' must be a non-empty string" :header header)))
                      (when (and revocation-registry (jti-revoked-p revocation-registry jti))
                        (return-from verify-oidc-id-token
                          (make-deny-result :token-revoked "OIDC token 'jti' has been revoked" :header header))))
                    ;; email_verified check if required
                    (let* ((email (let ((e (gethash "email" payload))) (when (stringp e) e)))
                           (email-verified (eq (gethash "email_verified" payload) 'yason:true)))
                      (when (and (oidc-provider-config-require-email-verified provider-config)
                                 (not email-verified))
                        (return-from verify-oidc-id-token
                          (make-deny-result :email-not-verified
                                            "OIDC token does not have email_verified=true"
                                            :header header)))
                      (make-allow-result
                       :header header
                       :claims (make-oidc-principal
                                :sub sub
                                :iss iss
                                :aud aud
                                :email email
                                :email-verified email-verified
                                :exp exp
                                :iat (when iat-present iat)
                                :nbf (when nbf-present nbf)
                                :jti (when jti-present jti)
                                :raw-claims payload)))))))))))))
