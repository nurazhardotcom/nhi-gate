;;;; test/suite.lisp --- Comprehensive Slice 1 Cryptographic, OIDC, & NHI Token Test Suite

(defpackage #:nhi-gate/tests
  (:use #:cl #:fiveam #:nhi-gate)
  (:export #:run-suite
           #:nhi-gate-suite))

(in-package #:nhi-gate/tests)

(def-suite nhi-gate-suite
  :description "Master test suite for nhi-gate (Slice 1: Crypto/OIDC/NHI + Slice 2: PARC Policy & Audit Chain)")

(in-suite nhi-gate-suite)

(defun run-suite ()
  "Run all nhi-gate tests and return the FiveAM results list."
  (let ((results (run 'nhi-gate-suite)))
    (explain! results)
    results))

;;; ============================================================================
;;; Test Fixtures & Helpers
;;; ============================================================================

(defparameter *test-now* 1795660000) ; Fixed deterministic Unix timestamp

(defvar *cached-rsa-keys* nil)

(defun get-test-rsa-keypair (slot)
  "Cache 2048-bit RSA keypairs across tests so suite executes quickly."
  (unless *cached-rsa-keys*
    (setf *cached-rsa-keys* (make-hash-table :test #'eq)))
  (or (gethash slot *cached-rsa-keys*)
      (multiple-value-bind (priv pub) (generate-rsa-keypair 2048)
        (setf (gethash slot *cached-rsa-keys*) (cons priv pub)))))

(defun make-jwks-json-string (&rest jwk-alists)
  (encode-json-to-string
   (list (cons "keys" (coerce jwk-alists 'vector)))))

(defun make-base-nhi-payload (&key (iss "nhi-gate")
                                   (aud "nhi-gate-pep")
                                   (sub "nhi:agent:coder-1")
                                   (iat *test-now*)
                                   (nbf *test-now*)
                                   (exp (+ *test-now* 900))
                                   (jti "nhi_test_jti_001")
                                   (parent-human-sub "google-oauth2|human-42")
                                   (allowed-providers #("bulk-free" "trusted-gcp"))
                                   (allowed-models #("deepseek-v4.1-flash-free" "gemini-2.5-flash"))
                                   (max-sensitivity "internal")
                                   (max-requests-per-min 30)
                                   (max-budget-usd 2.5d0)
                                   omit)
  "Construct an NHI payload alist with optional omitted claims for fail-closed tests."
  (let ((pairs (list (cons "iss" iss)
                     (cons "aud" aud)
                     (cons "sub" sub)
                     (cons "iat" iat)
                     (cons "nbf" nbf)
                     (cons "exp" exp)
                     (cons "jti" jti)
                     (cons "parent_human_sub" parent-human-sub)
                     (cons "allowed_providers" allowed-providers)
                     (cons "allowed_models" allowed-models)
                     (cons "max_sensitivity" max-sensitivity)
                     (cons "max_requests_per_min" max-requests-per-min)
                     (cons "max_budget_usd" max-budget-usd))))
    (remove-if (lambda (p) (member (car p) omit :test #'string=)) pairs)))

;;; ============================================================================
;;; 1. Strict Base64URL & RFC 8259 JSON Hardening Tests
;;; ============================================================================

(test base64url-roundtrip-and-strict-rejection
  ;; RFC 4648 Section 10 vectors (unpadded URL-safe)
  (is (string= "" (base64url-encode (make-array 0 :element-type '(unsigned-byte 8)))))
  (is (string= "Zg" (base64url-encode "f")))
  (is (string= "Zm8" (base64url-encode "fo")))
  (is (string= "Zm9v" (base64url-encode "foo")))
  (is (string= "Zm9vYg" (base64url-encode "foob")))
  (is (string= "Zm9vYmE" (base64url-encode "fooba")))
  (is (string= "Zm9vYmFy" (base64url-encode "foobar")))
  ;; URL-safe chars '-' and '_' instead of '+' and '/'
  (let* ((raw (make-array 3 :element-type '(unsigned-byte 8) :initial-contents '(#xFB #xFF #xBF)))
         (enc (base64url-encode raw)))
    (is (string= "-_-_" enc))
    (is (equalp raw (base64url-decode enc))))
  ;; Rejects '=' padding, standard '+' '/', whitespace, mod 4 == 1, non-canonical pad bits
  (signals base64url-error (base64url-decode "Zg=="))
  (signals base64url-error (base64url-decode "Zm8="))
  (signals base64url-error (base64url-decode "ab+c"))
  (signals base64url-error (base64url-decode "ab/c"))
  (signals base64url-error (base64url-decode "Zm9v "))
  (signals base64url-error (base64url-decode "A"))
  (signals base64url-error (base64url-decode "ABCDE"))
  ;; Non-zero trailing pad bits: "AB" has v1=1 (low 4 bits != 0); "AAB" has v2=1 (low 2 bits != 0)
  (signals base64url-error (base64url-decode "AB"))
  (signals base64url-error (base64url-decode "AAB")))

(test strict-json-hardening
  ;; Valid nested object
  (let ((ht (parse-json-object-strict
             "{\"a\":1,\"b\":true,\"c\":false,\"d\":null,\"e\":[],\"f\":[1,\"x\"]}")))
    (is (= 1 (gethash "a" ht)))
    (is (eq 'yason:true (gethash "b" ht)))
    (is (eq 'yason:false (gethash "c" ht)))
    (is (eq :null (gethash "d" ht)))
    (is (and (vectorp (gethash "e" ht)) (zerop (length (gethash "e" ht)))))
    (is (= 2 (length (gethash "f" ht)))))
  ;; Duplicate keys rejected (critical JWT hardening)
  (signals json-error (parse-json-object-strict "{\"alg\":\"RS256\",\"alg\":\"none\"}"))
  ;; Unquoted object key rejected
  (signals json-error (parse-json-object-strict "{alg:\"RS256\"}"))
  ;; Trailing comma rejected
  (signals json-error (parse-json-object-strict "{\"alg\":\"RS256\",}"))
  ;; Trailing garbage rejected
  (signals json-error (parse-json-object-strict "{\"alg\":\"RS256\"} trailing"))
  ;; Non-object top-level rejected
  (signals json-error (parse-json-object-strict "[1,2,3]"))
  ;; Leading zero number rejected
  (signals json-error (parse-json-object-strict "{\"exp\":01}"))
  ;; Exponent DoS rejected before read-from-string
  (signals json-error (parse-json-object-strict "{\"exp\":1e999999}"))
  ;; Lone surrogate rejected
  (signals json-error (parse-json-object-strict "{\"s\":\"\\uD800\"}"))
  ;; Unescaped control char rejected
  (signals json-error (parse-json-object-strict (format nil "{\"s\":\"a~Cb\"}" #\Newline)))
  ;; Excessive nesting depth rejected
  (let ((deep (concatenate 'string
                           (make-string 25 :initial-element #\[)
                           "1"
                           (make-string 25 :initial-element #\]))))
    (signals json-error (parse-json-strict deep))))

;;; ============================================================================
;;; 2. Cryptographic Primitives, RFC 6979 Vector, Attack Guards, & OpenSSL Interop
;;; ============================================================================

(test rfc6979-p256-sha256-official-vector
  "Verify sign-es256 matches RFC 6979 Appendix A.2.5 official NIST P-256 / SHA-256 vector."
  (let* ((x-hex "C9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721")
         (expected-r-hex "EFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716")
         (expected-s-hex "F7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8")
         (priv (ironclad:make-private-key :secp256r1
                                          :x (ironclad:hex-string-to-byte-array x-hex)))
         (pub (ironclad:make-public-key :secp256r1
                                        :y (ironclad:secp256r1-key-y priv)))
         (msg (string-to-utf8-octets "sample"))
         (sig (sign-es256 msg priv))
         (actual-r (string-upcase (ironclad:byte-array-to-hex-string (subseq sig 0 32))))
         (actual-s (string-upcase (ironclad:byte-array-to-hex-string (subseq sig 32 64)))))
    (is (string= expected-r-hex actual-r))
    (is (string= expected-s-hex actual-s))
    (is-true (verify-es256 msg sig pub))
    ;; Deterministic: second call yields identical signature
    (is (equalp sig (sign-es256 msg priv)))))

(test es256-psychic-signature-and-curve-guards
  "Verify CVE-2022-21449 (r=0/s=0), out-of-range scalars, and off-curve points fail closed."
  (multiple-value-bind (priv pub) (generate-es256-keypair)
    (let* ((msg (string-to-utf8-octets "nhi-gate.signing-input"))
           (good-sig (sign-es256 msg priv))
           (zeros-64 (make-array 64 :element-type '(unsigned-byte 8) :initial-element 0))
           (r0-s1 (copy-seq zeros-64))
           (r1-s0 (copy-seq zeros-64))
           (r-eq-n (copy-seq good-sig)))
      (setf (aref r0-s1 63) 1
            (aref r1-s0 31) 1)
      ;; Set r = +p256-order+ (out of valid range 1..n-1)
      (replace r-eq-n (integer-to-octets-be nhi-gate::+p256-order+ 32) :start1 0)
      (is-true (verify-es256 msg good-sig pub))
      (is-false (verify-es256 msg zeros-64 pub))
      (is-false (verify-es256 msg r0-s1 pub))
      (is-false (verify-es256 msg r1-s0 pub))
      (is-false (verify-es256 msg r-eq-n pub))
      (is-false (verify-es256 msg (subseq good-sig 0 63) pub))
      ;; Flip 1 bit in signature
      (let ((tampered (copy-seq good-sig)))
        (setf (aref tampered 10) (logxor (aref tampered 10) #x01))
        (is-false (verify-es256 msg tampered pub)))))
  ;; Off-curve JWK point rejected fail-closed
  (let ((bad-ec-jwk (parse-json-object-strict
                     (encode-json-to-string
                      (list (cons "kty" "EC")
                            (cons "crv" "P-256")
                            (cons "x" (base64url-encode (integer-to-octets-be 1 32)))
                            (cons "y" (base64url-encode (integer-to-octets-be 2 32))))))))
    (signals crypto-error (jwk-to-public-key bad-ec-jwk))))

(test rs256-sign-verify-and-attack-guards
  "Verify RS256 roundtrip, tamper detection, s>=n guard, and weak modulus rejection."
  (destructuring-bind (priv . pub) (get-test-rsa-keypair :rsa-1)
    (let* ((msg (string-to-utf8-octets "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiIxMjMifQ"))
           (sig (sign-rs256 msg priv)))
      (is (= 256 (length sig)))
      (is-true (verify-rs256 msg sig pub))
      ;; Tampered message fails
      (is-false (verify-rs256 (string-to-utf8-octets "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiI5OTkifQ")
                              sig pub))
      ;; Tampered 1-bit signature fails
      (let ((bad (copy-seq sig)))
        (setf (aref bad 128) (logxor (aref bad 128) #x80))
        (is-false (verify-rs256 msg bad pub)))
      ;; Signature >= n (all 0xFF) must return NIL cleanly without throwing assertion error
      (let ((all-ff (make-array 256 :element-type '(unsigned-byte 8) :initial-element #xFF)))
        (is-false (verify-rs256 msg all-ff pub)))
      ;; Wrong length fails
      (is-false (verify-rs256 msg (subseq sig 0 255) pub))))
  ;; Weak 1024-bit RSA JWK rejected
  (let* ((weak-n (ash 1 1023))
         (weak-jwk (parse-json-object-strict
                    (encode-json-to-string
                     (list (cons "kty" "RSA")
                           (cons "n" (base64url-encode (integer-to-octets-be (+ weak-n 1) 128)))
                           (cons "e" (base64url-encode (integer-to-octets-be 65537 3))))))))
    (signals crypto-error (jwk-to-public-key weak-jwk))))

(test hs256-min-key-length-and-verify
  (signals crypto-error (generate-hs256-key 16))
  (signals crypto-error (sign-hs256 (string-to-utf8-octets "abc")
                                    (make-array 16 :element-type '(unsigned-byte 8) :initial-element 1)))
  (let* ((k (generate-hs256-key 32))
         (msg (string-to-utf8-octets "header.payload"))
         (sig (sign-hs256 msg k)))
    (is (= 32 (length sig)))
    (is-true (verify-hs256 msg sig k))
    (is-false (verify-hs256 msg sig (make-array 16 :element-type '(unsigned-byte 8) :initial-element 1)))
    (let ((bad (copy-seq sig)))
      (setf (aref bad 0) (logxor (aref bad 0) 1))
      (is-false (verify-hs256 msg bad k)))))

(defun %read-binary-file (path)
  (with-open-file (s path :direction :input :element-type '(unsigned-byte 8))
    (let ((buf (make-array (file-length s) :element-type '(unsigned-byte 8))))
      (read-sequence buf s)
      buf)))

(defun %write-binary-file (path octets)
  (with-open-file (s path :direction :output :if-exists :supersede :element-type '(unsigned-byte 8))
    (write-sequence octets s)))

(defun %der-encode-integer (n)
  (let* ((raw (nhi-gate::%integer-to-min-be-octets n))
         (needs-zero (>= (aref raw 0) #x80))
         (content (if needs-zero
                      (concatenate '(simple-array (unsigned-byte 8) (*)) #(0) raw)
                      raw)))
    (concatenate '(simple-array (unsigned-byte 8) (*))
                 (vector #x02 (length content))
                 content)))

(defun %ecdsa-raw64-to-der (sig64)
  "Encode 64-byte raw R||S ECDSA signature to ASN.1 DER SEQUENCE for OpenSSL verify."
  (let* ((r (octets-to-integer-be (subseq sig64 0 32)))
         (s (octets-to-integer-be (subseq sig64 32 64)))
         (r-der (%der-encode-integer r))
         (s-der (%der-encode-integer s))
         (body (concatenate '(simple-array (unsigned-byte 8) (*)) r-der s-der)))
    (concatenate '(simple-array (unsigned-byte 8) (*))
                 (vector #x30 (length body))
                 body)))

(defun %ecdsa-der-to-raw64 (der)
  "Decode ASN.1 DER ECDSA signature from OpenSSL into 64-byte raw R||S."
  (assert (= (aref der 0) #x30))
  (let* ((pos 2)
         (r-tag (aref der pos))
         (r-len (aref der (1+ pos)))
         (r-bytes (subseq der (+ pos 2) (+ pos 2 r-len)))
         (pos2 (+ pos 2 r-len))
         (s-tag (aref der pos2))
         (s-len (aref der (1+ pos2)))
         (s-bytes (subseq der (+ pos2 2) (+ pos2 2 s-len))))
    (assert (and (= r-tag #x02) (= s-tag #x02)))
    (concatenate '(simple-array (unsigned-byte 8) (*))
                 (integer-to-octets-be (octets-to-integer-be r-bytes) 32)
                 (integer-to-octets-be (octets-to-integer-be s-bytes) 32))))

(test openssl-rs256-and-es256-real-interop
  "Cross-verify RS256 and ES256 bidirectionally against real OpenSSL CLI keys & signatures."
  (let ((dir (format nil "/tmp/nhi-gate-interop-~D" (random 100000000))))
    (uiop:run-program (list "mkdir" "-p" dir))
    (unwind-protect
         (progn
           ;; --- RS256: OpenSSL signs -> nhi-gate verifies ---
           (let ((rsa-priv (format nil "~A/rsa_priv.pem" dir))
                 (rsa-pub (format nil "~A/rsa_pub.pem" dir))
                 (msg-file (format nil "~A/msg.bin" dir))
                 (sig-file (format nil "~A/rsa.sig" dir))
                 (msg (string-to-utf8-octets "eyJhbGciOiJSUzI1NiIsImtpZCI6Im9zc2wtcnNhIn0.eyJzdWIiOiJodW1hbi0xIn0")))
             (%write-binary-file msg-file msg)
             (uiop:run-program (list "openssl" "genpkey" "-algorithm" "RSA"
                                     "-pkeyopt" "rsa_keygen_bits:2048" "-out" rsa-priv))
             (uiop:run-program (list "openssl" "pkey" "-in" rsa-priv "-pubout" "-out" rsa-pub))
             (uiop:run-program (list "openssl" "dgst" "-sha256" "-sign" rsa-priv "-out" sig-file msg-file))
             ;; Extract modulus hex from OpenSSL
             (let* ((mod-out (uiop:run-program
                              (list "openssl" "rsa" "-pubin" "-in" rsa-pub "-modulus" "-noout")
                              :output '(:string :stripped t)))
                    (hex (subseq mod-out (1+ (position #\= mod-out))))
                    (n (parse-integer hex :radix 16))
                    (pub (ironclad:make-public-key :rsa :n n :e 65537))
                    (sig (%read-binary-file sig-file)))
               (is-true (verify-rs256 msg sig pub))
               ;; Roundtrip through JWK serialization/parsing
               (let* ((jwk-json (encode-json-to-string (public-key-to-jwk pub :kid "ossl-rsa" :alg "RS256")))
                      (parsed-pub (jwk-to-public-key (parse-json-object-strict jwk-json))))
                 (is-true (verify-rs256 msg sig parsed-pub)))))
           ;; --- ES256: Bidirectional OpenSSL <-> nhi-gate ---
           (let ((ec-priv (format nil "~A/ec_priv.pem" dir))
                 (ec-pub (format nil "~A/ec_pub.pem" dir))
                 (msg-file (format nil "~A/ec_msg.bin" dir))
                 (der-sig-file (format nil "~A/ec_ossl.der" dir))
                 (nhi-der-file (format nil "~A/ec_nhi.der" dir))
                 (msg (string-to-utf8-octets "eyJhbGciOiJFUzI1NiIsImtpZCI6Im9zc2wtZWMifQ.eyJzdWIiOiJhZ2VudC0xIn0")))
             (%write-binary-file msg-file msg)
             (uiop:run-program (list "openssl" "ecparam" "-name" "prime256v1" "-genkey" "-noout" "-out" ec-priv))
             (uiop:run-program (list "openssl" "pkey" "-in" ec-priv "-pubout" "-out" ec-pub))
             (uiop:run-program (list "openssl" "dgst" "-sha256" "-sign" ec-priv "-out" der-sig-file msg-file))
             ;; Parse OpenSSL private key hex (priv + pub) from `openssl ec -text -noout`
             (let* ((txt (uiop:run-program (list "openssl" "ec" "-in" ec-priv "-text" "-noout")
                                           :output :string))
                    (priv-start (search "priv:" txt))
                    (pub-start (search "pub:" txt))
                    (asn1-start (search "ASN1 OID:" txt))
                    (clean-hex (lambda (s)
                                 (remove-if-not (lambda (c) (nhi-gate::%hex-digit-p c)) s)))
                    (priv-hex (funcall clean-hex (subseq txt (+ priv-start 5) pub-start)))
                    (pub-hex (funcall clean-hex (subseq txt (+ pub-start 4) asn1-start)))
                    (priv-bytes (let ((raw (ironclad:hex-string-to-byte-array priv-hex)))
                                  (integer-to-octets-be (octets-to-integer-be raw) 32)))
                    (pub-bytes (ironclad:hex-string-to-byte-array pub-hex))
                    (iron-priv (ironclad:make-private-key :secp256r1 :x priv-bytes :y pub-bytes))
                    (iron-pub (ironclad:make-public-key :secp256r1 :y pub-bytes))
                    (ossl-raw64 (%ecdsa-der-to-raw64 (%read-binary-file der-sig-file))))
               ;; 1) nhi-gate verifies OpenSSL's ES256 signature
               (is-true (verify-es256 msg ossl-raw64 iron-pub))
               ;; 2) OpenSSL verifies nhi-gate's RFC 6979 ES256 signature
               (let* ((nhi-sig64 (sign-es256 msg iron-priv))
                      (nhi-der (%ecdsa-raw64-to-der nhi-sig64)))
                 (%write-binary-file nhi-der-file nhi-der)
                 (multiple-value-bind (out err code)
                     (uiop:run-program (list "openssl" "dgst" "-sha256" "-verify" ec-pub
                                             "-signature" nhi-der-file msg-file)
                                       :output :string :error-output :string :ignore-error-status t)
                   (declare (ignore err))
                   (is (= 0 code))
                   (is (search "Verified OK" out)))))))
      (uiop:run-program (list "rm" "-rf" dir) :ignore-error-status t))))

;;; ============================================================================
;;; 3. OIDC Human ID Token Verification & JWKS Cache / Key Rotation Tests
;;; ============================================================================

(test oidc-google-rs256-happy-path-and-jwks-rotation
  (destructuring-bind (rsa1-priv . rsa1-pub) (get-test-rsa-keypair :rsa-1)
    (destructuring-bind (rsa2-priv . rsa2-pub) (get-test-rsa-keypair :rsa-2)
      (let* ((fetch-count 0)
             (active-jwks (make-jwks-json-string
                           (public-key-to-jwk rsa1-pub :kid "google-k1" :alg "RS256")))
             (fetcher (lambda (uri)
                        (declare (ignore uri))
                        (incf fetch-count)
                        (values active-jwks "public, max-age=600")))
             (cfg (make-oidc-provider-config
                   :name "google"
                   :allowed-issuers '("https://accounts.google.com")
                   :audience "nhi-gate-client.apps.googleusercontent.com"
                   :jwks-uri "https://www.googleapis.com/oauth2/v3/certs"
                   :fetcher fetcher
                   :clock-skew-seconds 30
                   :require-email-verified t
                   :jwks-min-refresh-interval-seconds 10))
             (payload (list (cons "iss" "https://accounts.google.com")
                            (cons "aud" "nhi-gate-client.apps.googleusercontent.com")
                            (cons "sub" "10769150350006150715113082367")
                            (cons "email" "operator@example.com")
                            (cons "email_verified" 'yason:true)
                            (cons "iat" (- *test-now* 60))
                            (cons "exp" (+ *test-now* 3540))))
             (tok-k1 (sign-jwt payload rsa1-priv :alg :rs256 :kid "google-k1" :typ "JWT")))
        ;; First verification fetches JWKS (fetch-count = 1)
        (let ((res (verify-oidc-id-token tok-k1 cfg :now *test-now*)))
          (is-true (auth-result-allow-p res))
          (is (eq :ok (auth-result-reason res)))
          (is (= 1 fetch-count))
          (is (string= "10769150350006150715113082367" (oidc-principal-sub (auth-result-claims res))))
          (is (string= "operator@example.com" (oidc-principal-email (auth-result-claims res))))
          (is-true (oidc-principal-email-verified (auth-result-claims res))))
        ;; Second verification uses warm cache (fetch-count stays 1)
        (let ((res (verify-oidc-id-token tok-k1 cfg :now (+ *test-now* 5))))
          (is-true (auth-result-allow-p res))
          (is (= 1 fetch-count)))
        ;; Simulate upstream key rotation to google-k2
        (setf active-jwks (make-jwks-json-string
                           (public-key-to-jwk rsa1-pub :kid "google-k1" :alg "RS256")
                           (public-key-to-jwk rsa2-pub :kid "google-k2" :alg "RS256")))
        (let ((tok-k2 (sign-jwt payload rsa2-priv :alg :rs256 :kid "google-k2" :typ "JWT")))
          ;; Within min-refresh-interval (5s < 10s), unknown kid refresh is throttled -> :unknown-kid
          (let ((throttled (verify-oidc-id-token tok-k2 cfg :now (+ *test-now* 5))))
            (is-true (auth-result-deny-p throttled))
            (is (eq :unknown-kid (auth-result-reason throttled)))
            (is (= 1 fetch-count)))
          ;; After min-refresh-interval (15s >= 10s), unknown kid triggers JWKS refresh -> :allow
          (let ((rotated (verify-oidc-id-token tok-k2 cfg :now (+ *test-now* 15))))
            (is-true (auth-result-allow-p rotated))
            (is (= 2 fetch-count))))
        ;; Completely unknown kid after refresh interval -> :unknown-kid
        (let* ((tok-unknown (sign-jwt payload rsa2-priv :alg :rs256 :kid "nonexistent-kid"))
               (res (verify-oidc-id-token tok-unknown cfg :now (+ *test-now* 30))))
          (is-true (auth-result-deny-p res))
          (is (eq :unknown-kid (auth-result-reason res)))
          (is (= 3 fetch-count)))))))

(test oidc-es256-github-and-fail-closed-attack-vectors
  (multiple-value-bind (ec-priv ec-pub) (generate-es256-keypair)
    (destructuring-bind (rsa-priv . rsa-pub) (get-test-rsa-keypair :rsa-1)
      (declare (ignore rsa-priv))
      (let* ((jwks (make-jwks-json-string
                    (public-key-to-jwk ec-pub :kid "gh-ec-1" :alg "ES256" :use "sig")
                    (public-key-to-jwk rsa-pub :kid "gh-enc-1" :alg "RS256" :use "enc")
                    (public-key-to-jwk rsa-pub :kid "gh-rsa-1" :alg "RS256" :use "sig")))
             (cfg (make-github-oidc-config
                   :audience "https://nhi-gate.internal"
                   :fetcher (lambda (u) (declare (ignore u)) (values jwks nil))
                   :clock-skew-seconds 30))
             (good-payload (list (cons "iss" "https://token.actions.githubusercontent.com")
                                 (cons "aud" #("other-aud" "https://nhi-gate.internal"))
                                 (cons "sub" "repo:org/repo:ref:refs/heads/main")
                                 (cons "iat" (- *test-now* 10))
                                 (cons "nbf" (- *test-now* 10))
                                 (cons "exp" (+ *test-now* 300))
                                 (cons "jti" "gh-jti-123")))
             (good-tok (sign-jwt good-payload ec-priv :alg :es256 :kid "gh-ec-1"))
             (rev-reg (make-revocation-registry)))
        ;; Valid ES256 GitHub OIDC token passes (including array 'aud')
        (let ((res (verify-oidc-id-token good-tok cfg :now *test-now* :revocation-registry rev-reg)))
          (is-true (auth-result-allow-p res))
          (is (string= "gh-jti-123" (oidc-principal-jti (auth-result-claims res)))))
        ;; Revoking OIDC jti denies immediately
        (revoke-jti rev-reg "gh-jti-123" :now *test-now*)
        (is (eq :token-revoked
                (auth-result-reason
                 (verify-oidc-id-token good-tok cfg :now *test-now* :revocation-registry rev-reg))))
        ;; Attack 1: alg=none with empty signature or bogus signature
        (let* ((h (base64url-encode "{\"alg\":\"none\",\"kid\":\"gh-ec-1\"}"))
               (p (base64url-encode (encode-json-to-string good-payload)))
               (none-empty (concatenate 'string h "." p "."))
               (none-sig (concatenate 'string h "." p "." (base64url-encode "sig"))))
          (is (eq :malformed-jwt-structure
                  (auth-result-reason (verify-oidc-id-token none-empty cfg :now *test-now*))))
          (is (eq :algorithm-not-allowed
                  (auth-result-reason (verify-oidc-id-token none-sig cfg :now *test-now*)))))
        ;; Attack 2: Algorithm confusion (HS256 signed with symmetric key against OIDC verifier)
        (let* ((hs-tok (sign-jwt good-payload (generate-hs256-key 32) :alg :hs256 :kid "gh-ec-1"))
               (res (verify-oidc-id-token hs-tok cfg :now *test-now*)))
          (is (eq :algorithm-not-allowed (auth-result-reason res))))
        ;; Attack 3: JWK use="enc" rejected fail-closed
        (let* ((enc-tok (sign-jwt good-payload ec-priv :alg :es256 :kid "gh-enc-1"))
               (res (verify-oidc-id-token enc-tok cfg :now *test-now*)))
          (is (eq :key-algorithm-mismatch (auth-result-reason res))))
        ;; Attack 4: JWT header alg=ES256 pointing to RSA JWK -> :key-algorithm-mismatch
        (let* ((mismatch-tok (sign-jwt good-payload ec-priv :alg :es256 :kid "gh-rsa-1"))
               (res (verify-oidc-id-token mismatch-tok cfg :now *test-now*)))
          (is (eq :key-algorithm-mismatch (auth-result-reason res))))
        ;; Attack 5: Unsupported critical header extension ('crit') -> :malformed-header
        (let* ((crit-tok (sign-jwt good-payload ec-priv :alg :es256 :kid "gh-ec-1"
                                   :extra-header-alist (list (cons "crit" #("exp")))))
               (res (verify-oidc-id-token crit-tok cfg :now *test-now*)))
          (is (eq :malformed-header (auth-result-reason res))))
        ;; Attack 6: Missing kid -> :missing-kid
        (let* ((no-kid (sign-jwt good-payload ec-priv :alg :es256))
               (res (verify-oidc-id-token no-kid cfg :now *test-now*)))
          (is (eq :missing-kid (auth-result-reason res))))
        ;; Attack 7: Expired beyond clock skew (exp = now - 31) vs within skew (exp = now - 30)
        (let ((within-skew (verify-oidc-id-token good-tok cfg :now (+ *test-now* 330)))
              (past-skew (verify-oidc-id-token good-tok cfg :now (+ *test-now* 331))))
          (is-true (auth-result-allow-p within-skew))
          (is (eq :token-expired (auth-result-reason past-skew))))
        ;; Attack 8: nbf in future outside skew
        (let* ((future-nbf-payload (substitute (cons "nbf" (+ *test-now* 31))
                                               (assoc "nbf" good-payload :test #'string=)
                                               good-payload))
               (tok (sign-jwt future-nbf-payload ec-priv :alg :es256 :kid "gh-ec-1")))
          (is (eq :token-not-yet-valid
                  (auth-result-reason (verify-oidc-id-token tok cfg :now *test-now*)))))
        ;; Attack 9: iat in future outside skew
        (let* ((future-iat-payload (substitute (cons "iat" (+ *test-now* 31))
                                               (assoc "iat" good-payload :test #'string=)
                                               good-payload))
               (tok (sign-jwt future-iat-payload ec-priv :alg :es256 :kid "gh-ec-1")))
          (is (eq :token-issued-in-future
                  (auth-result-reason (verify-oidc-id-token tok cfg :now *test-now*)))))
        ;; Attack 10: Wrong issuer & wrong audience
        (let* ((bad-iss (substitute (cons "iss" "https://evil.example.com")
                                    (assoc "iss" good-payload :test #'string=)
                                    good-payload))
               (bad-aud (substitute (cons "aud" "https://other-service.internal")
                                    (assoc "aud" good-payload :test #'string=)
                                    good-payload)))
          (is (eq :invalid-iss
                  (auth-result-reason
                   (verify-oidc-id-token (sign-jwt bad-iss ec-priv :alg :es256 :kid "gh-ec-1")
                                         cfg :now *test-now*))))
          (is (eq :invalid-aud
                  (auth-result-reason
                   (verify-oidc-id-token (sign-jwt bad-aud ec-priv :alg :es256 :kid "gh-ec-1")
                                         cfg :now *test-now*)))))
        ;; Attack 11: JWKS endpoint failure fails closed with :jwks-fetch-failed
        (let* ((broken-cfg (make-google-oidc-config
                            :audience "client-1"
                            :fetcher (lambda (u) (declare (ignore u)) (error "connection refused"))))
               (res (verify-oidc-id-token good-tok broken-cfg :now *test-now*)))
          (is (eq :jwks-fetch-failed (auth-result-reason res))))))))

;;; ============================================================================
;;; 4. NHI Capability Token Minting, Verification, Rotation, & Revocation Tests
;;; ============================================================================

(test nhi-token-es256-and-hs256-mint-verify-and-rotation
  (let* ((es-k1 (make-nhi-es256-key "nhi-es-1"))
         (hs-k2 (make-nhi-hs256-key "nhi-hs-2"))
         (kr (make-nhi-keyring :initial-key es-k1 :clock-skew-seconds 30))
         (reg (make-revocation-registry)))
    ;; 1. Mint & verify ES256 NHI token
    (multiple-value-bind (tok1 claims1)
        (mint-nhi-token kr
                        :parent-human-sub "google|alice"
                        :sub "nhi:agent:bulk-worker"
                        :allowed-providers '("bulk-free" "trusted-gcp")
                        :allowed-models '("deepseek-v4.1-flash-free" "gemini-2.5-flash")
                        :max-sensitivity "internal"
                        :max-requests-per-min 45
                        :max-budget-usd 1.25d0
                        :ttl-seconds 1200
                        :now *test-now*
                        :revocation-registry reg)
      (let ((res (verify-nhi-token tok1 kr :now *test-now* :revocation-registry reg)))
        (is-true (auth-result-allow-p res))
        (let ((c (auth-result-claims res)))
          (is (string= (nhi-claims-jti claims1) (nhi-claims-jti c)))
          (is (string= "google|alice" (nhi-claims-parent-human-sub c)))
          (is (equal '("bulk-free" "trusted-gcp") (nhi-claims-allowed-providers c)))
          (is (equal '("deepseek-v4.1-flash-free" "gemini-2.5-flash") (nhi-claims-allowed-models c)))
          (is (string= "internal" (nhi-claims-max-sensitivity c)))
          (is (= 45 (nhi-claims-max-requests-per-min c)))
          (is (= 1.25d0 (nhi-claims-max-budget-usd c)))))
      ;; Export JWKS includes ES256 key only (never HS256 secret)
      (let ((jwks-table (parse-jwks-json (nhi-keyring-export-jwks kr))))
        (is (= 1 (hash-table-count jwks-table)))
        (is (not (null (gethash "nhi-es-1" jwks-table)))))
      ;; 2. Rotate keyring to HS256 key; old ES256 token still verifies, new mints use HS256
      (nhi-keyring-rotate-key kr hs-k2)
      (is (string= "nhi-hs-2" (nhi-keyring-active-kid kr)))
      (is-true (auth-result-allow-p
                (verify-nhi-token tok1 kr :now (+ *test-now* 10) :revocation-registry reg)))
      (multiple-value-bind (tok2 claims2)
          (mint-nhi-token kr
                          :parent-human-sub "github|bob"
                          :allowed-providers '("high-reasoning")
                          :allowed-models '("claude-sonnet-4-5")
                          :max-sensitivity "confidential"
                          :max-requests-per-min 10
                          :max-budget-usd 5.0d0
                          :ttl-seconds 900
                          :now *test-now*
                          :revocation-registry reg)
        (let ((res2 (verify-nhi-token tok2 kr :now *test-now* :revocation-registry reg)))
          (is-true (auth-result-allow-p res2))
          (is (string= "HS256" (gethash "alg" (auth-result-header res2))))
          (is (string= (nhi-claims-jti claims2) (nhi-claims-jti (auth-result-claims res2)))))
        ;; JWKS export still NEVER includes HS256 secret
        (let ((jwks-table (parse-jwks-json (nhi-keyring-export-jwks kr))))
          (is (= 1 (hash-table-count jwks-table)))
          (is (null (gethash "nhi-hs-2" jwks-table))))
        ;; 3. Removing old ES256 key immediately invalidates tok1
        (nhi-keyring-remove-key kr "nhi-es-1")
        (is (eq :unknown-kid
                (auth-result-reason
                 (verify-nhi-token tok1 kr :now (+ *test-now* 10) :revocation-registry reg))))
        ;; 4. Revocation immediately blocks tok2
        (is (= 2 (length (list-nhi-grants reg))))
        (revoke-jti reg (nhi-claims-jti claims2) :now (+ *test-now* 20))
        (is (eq :token-revoked
                (auth-result-reason
                 (verify-nhi-token tok2 kr :now (+ *test-now* 25) :revocation-registry reg))))
        ;; Prune expired entries does NOT remove unexpired revocations, DOES remove expired ones
        (is (= 0 (prune-expired-entries reg :now (+ *test-now* 500))))
        (is-true (jti-revoked-p reg (nhi-claims-jti claims2)))
        (is (= 1 (prune-expired-entries reg :now (+ *test-now* 5000))))
        (is-false (jti-revoked-p reg (nhi-claims-jti claims2)))))))

(test nhi-token-replay-protection
  (let* ((k (make-nhi-es256-key "nhi-replay-k1"))
         (kr (make-nhi-keyring :initial-key k))
         (reg (make-revocation-registry)))
    (multiple-value-bind (tok claims)
        (mint-nhi-token kr
                        :parent-human-sub "google|alice"
                        :allowed-providers '("bulk-free")
                        :allowed-models '("deepseek-v4.1-flash-free")
                        :now *test-now*)
      (declare (ignore claims))
      ;; Tampered signature (valid Base64URL interior byte flip) -> :invalid-signature, no replay pollution
      (let* ((flip-idx (- (length tok) 6))
             (tampered (copy-seq tok)))
        (setf (char tampered flip-idx)
              (if (char= (char tampered flip-idx) #\A) #\B #\A))
        (let ((bad-res (verify-nhi-token tampered kr :now *test-now*
                                                     :revocation-registry reg
                                                     :enforce-replay-check t)))
          (is (eq :invalid-signature (auth-result-reason bad-res)))))
      ;; First genuine verification succeeds
      (is-true (auth-result-allow-p
                (verify-nhi-token tok kr :now *test-now*
                                         :revocation-registry reg
                                         :enforce-replay-check t)))
      ;; Second presentation of same jti under replay check is DENIED
      (is (eq :token-replayed
              (auth-result-reason
               (verify-nhi-token tok kr :now (+ *test-now* 1)
                                        :revocation-registry reg
                                        :enforce-replay-check t)))))))

(test nhi-token-fail-closed-every-missing-and-invalid-claim
  (let* ((priv-pub (multiple-value-list (generate-es256-keypair)))
         (priv (first priv-pub))
         (pub (second priv-pub))
         (key (make-nhi-es256-key "nhi-strict-1" :private-key priv :public-key pub))
         (kr (make-nhi-keyring :initial-key key :clock-skew-seconds 30 :max-ttl-seconds 3600)))
    (flet ((sign-custom (payload &key (typ +nhi-jwt-typ+) (kid "nhi-strict-1") (alg :es256))
             (sign-jwt payload priv :alg alg :kid kid :typ typ)))
      ;; Baseline valid token passes
      (is-true (auth-result-allow-p
                (verify-nhi-token (sign-custom (make-base-nhi-payload)) kr :now *test-now*)))
      ;; Cross-JWT confusion: typ="JWT" or missing typ rejected
      (is (eq :invalid-nhi-typ
              (auth-result-reason
               (verify-nhi-token (sign-custom (make-base-nhi-payload) :typ "JWT") kr :now *test-now*))))
      (is (eq :invalid-nhi-typ
              (auth-result-reason
               (verify-nhi-token (sign-custom (make-base-nhi-payload) :typ nil) kr :now *test-now*))))
      ;; Every single required claim missing -> deterministic :missing-* deny code
      (dolist (spec '(("iss" . :missing-iss)
                      ("aud" . :missing-aud)
                      ("sub" . :missing-sub)
                      ("exp" . :missing-exp)
                      ("nbf" . :missing-nbf)
                      ("iat" . :missing-iat)
                      ("jti" . :missing-jti)
                      ("parent_human_sub" . :missing-parent-human-sub)
                      ("allowed_providers" . :missing-allowed-providers)
                      ("allowed_models" . :missing-allowed-models)
                      ("max_sensitivity" . :missing-max-sensitivity)
                      ("max_requests_per_min" . :missing-max-requests-per-min)
                      ("max_budget_usd" . :missing-max-budget-usd)))
        (let* ((tok (sign-custom (make-base-nhi-payload :omit (list (car spec)))))
               (res (verify-nhi-token tok kr :now *test-now*)))
          (is-true (auth-result-deny-p res))
          (is (eq (cdr spec) (auth-result-reason res))
              "Expected ~S when omitting ~S, got ~S" (cdr spec) (car spec) (auth-result-reason res))))
      ;; Clock skew & lifetime bounds
      ;; exp = *test-now* + 900; at *test-now* + 930 allowed, at +931 denied
      (let ((tok (sign-custom (make-base-nhi-payload))))
        (is-true (auth-result-allow-p (verify-nhi-token tok kr :now (+ *test-now* 930))))
        (is (eq :token-expired
                (auth-result-reason (verify-nhi-token tok kr :now (+ *test-now* 931)))))
        ;; nbf = *test-now*; at *test-now* - 30 allowed, at -31 denied
        (is-true (auth-result-allow-p (verify-nhi-token tok kr :now (- *test-now* 30))))
        (is (eq :token-not-yet-valid
                (auth-result-reason (verify-nhi-token tok kr :now (- *test-now* 31))))))
      ;; Forged perpetual token (exp - nbf > max-ttl-seconds) -> :token-ttl-exceeded
      (is (eq :token-ttl-exceeded
              (auth-result-reason
               (verify-nhi-token (sign-custom (make-base-nhi-payload :exp (+ *test-now* 7200)))
                                 kr :now *test-now*))))
      ;; Invalid domain values on custom NHI claims
      (is (eq :invalid-allowed-providers
              (auth-result-reason
               (verify-nhi-token (sign-custom (make-base-nhi-payload :allowed-providers #("untrusted-evil")))
                                 kr :now *test-now*))))
      (is (eq :invalid-allowed-providers
              (auth-result-reason
               (verify-nhi-token (sign-custom (make-base-nhi-payload :allowed-providers #()))
                                 kr :now *test-now*))))
      (is (eq :invalid-allowed-models
              (auth-result-reason
               (verify-nhi-token (sign-custom (make-base-nhi-payload :allowed-models #()))
                                 kr :now *test-now*))))
      (is (eq :invalid-max-sensitivity
              (auth-result-reason
               (verify-nhi-token (sign-custom (make-base-nhi-payload :max-sensitivity "top-secret"))
                                 kr :now *test-now*))))
      (is (eq :invalid-max-requests-per-min
              (auth-result-reason
               (verify-nhi-token (sign-custom (make-base-nhi-payload :max-requests-per-min 0))
                                 kr :now *test-now*))))
      (is (eq :invalid-max-budget-usd
              (auth-result-reason
               (verify-nhi-token (sign-custom (make-base-nhi-payload :max-budget-usd -0.01d0))
                                 kr :now *test-now*))))
      ;; Minting itself rejects invalid capability parameters fail-closed
      (signals crypto-error
        (mint-nhi-token kr :parent-human-sub "h1" :allowed-providers '("bulk-free")
                           :allowed-models '("m1") :ttl-seconds 99999 :now *test-now*))
      (signals crypto-error
        (mint-nhi-token kr :parent-human-sub "h1" :allowed-providers '("bogus")
                           :allowed-models '("m1") :now *test-now*))
      (signals crypto-error
        (mint-nhi-token kr :parent-human-sub "h1" :allowed-providers '("bulk-free")
                           :allowed-models '("m1") :max-budget-usd -1 :now *test-now*))
      ;; Sensitivity lattice ordering
      (is-true (sensitivity<= "public" "public"))
      (is-true (sensitivity<= "public" "internal"))
      (is-true (sensitivity<= "internal" "confidential"))
      (is-true (sensitivity<= "confidential" "restricted"))
      (is-false (sensitivity<= "confidential" "internal"))
      (is-false (sensitivity<= "restricted" "public"))
      (is-false (sensitivity<= "unknown" "public")))))

;;; ============================================================================
;;; 5. Slice 2: Deterministic PARC Policy Engine Tests
;;; ============================================================================

(test parc-core-cedar-semantics-and-purity
  "Verify Cedar semantics: FORBID overrides PERMIT, default DENY, completeness, fail-closed errors, purity."
  (let* ((principal '(:type :nhi :sub "nhi:agent:1"))
         (resource '(:provider "bulk-free" :model "deepseek-v4.1-flash-free"))
         (ctx (list :sensitivity "public" :timestamp *test-now*))
         (p-allow-1 (make-parc-policy :id "permit-1" :effect :permit :action "llm:chat.completions"))
         (p-allow-2 (make-parc-policy :id "permit-2" :effect :permit :action "llm:chat.completions"))
         (p-forbid-1 (make-parc-policy :id "forbid-1" :effect :forbid :reason-code :custom-forbid
                                       :description "Explicit deny rule 1"
                                       :action "llm:chat.completions"))
         (p-forbid-2 (make-parc-policy :id "forbid-2" :effect :forbid :reason-code :custom-forbid-2
                                       :action "llm:chat.completions"))
         (p-err-permit (make-parc-policy :id "err-permit" :effect :permit
                                         :conditions (list (lambda (p a r c)
                                                             (declare (ignore p a r c))
                                                             (error "boom in permit")))))
         (p-err-forbid (make-parc-policy :id "err-forbid" :effect :forbid :reason-code :forbid-on-err
                                         :conditions (list (lambda (p a r c)
                                                             (declare (ignore p a r c))
                                                             (error "boom in forbid"))))))
    ;; 1. Empty policy set -> Default DENY
    (let ((d (evaluate-parc principal "llm:chat.completions" resource ctx nil :timestamp *test-now*)))
      (is-true (decision-deny-p d))
      (is (eq :deny (decision-value d)))
      (is (null (decision-determining-policies d)))
      (is (eq :default-deny (decision-reason-code d)))
      (is (= *test-now* (decision-timestamp d))))
    ;; 2. Multiple matching PERMITs -> ALLOW listing ALL matching permit IDs
    (let ((d (evaluate-parc principal "llm:chat.completions" resource ctx
                            (list p-allow-1 p-allow-2) :timestamp *test-now*)))
      (is-true (decision-allow-p d))
      (is (equal '("permit-1" "permit-2") (decision-determining-policies d))))
    ;; 3. Explicit FORBID overrides PERMIT regardless of ordering, and lists ALL matching forbids
    (let ((d1 (evaluate-parc principal "llm:chat.completions" resource ctx
                             (list p-allow-1 p-forbid-1 p-allow-2 p-forbid-2) :timestamp *test-now*))
          (d2 (evaluate-parc principal "llm:chat.completions" resource ctx
                             (list p-forbid-1 p-forbid-2 p-allow-1) :timestamp *test-now*)))
      (is-true (decision-deny-p d1))
      (is-true (decision-deny-p d2))
      (is (equal '("forbid-1" "forbid-2") (decision-determining-policies d1)))
      (is (equal '("forbid-1" "forbid-2") (decision-determining-policies d2)))
      (is (eq :custom-forbid (decision-reason-code d1)))
      ;; Pure determinism: identical inputs -> equal decision plists
      (is (equal d1 d2)))
    ;; 4. Fail-closed condition error: error inside PERMIT never permits
    (let ((d (evaluate-parc principal "llm:chat.completions" resource ctx
                            (list p-err-permit) :timestamp *test-now*)))
      (is-true (decision-deny-p d))
      (is (eq :default-deny (decision-reason-code d))))
    ;; 5. Fail-closed condition error: error inside FORBID triggers forbid even with active PERMIT
    (let ((d (evaluate-parc principal "llm:chat.completions" resource ctx
                            (list p-allow-1 p-err-forbid) :timestamp *test-now*)))
      (is-true (decision-deny-p d))
      (is (equal '("err-forbid") (decision-determining-policies d)))
      (is (eq :forbid-on-err (decision-reason-code d))))
    ;; 6. Malformed policy list fails closed
    (let ((d (evaluate-parc principal "llm:chat.completions" resource ctx '(:not-a-policy) :timestamp *test-now*)))
      (is-true (decision-deny-p d))
      (is (eq :malformed-policy-set (decision-reason-code d))))))

(test parc-default-policies-tiering-pii-guard-and-delegation
  "End-to-end Slice 1 -> Slice 2: verified NHI & OIDC principals evaluated against default PARC policies."
  (let* ((policies (make-default-nhi-policies))
         (kr (make-nhi-keyring :initial-key (make-nhi-es256-key "nhi-parc-k1")))
         ;; Mint a broad NHI token (even grants max_sensitivity="restricted" and bulk-free)
         ;; to prove hard FORBID policy still blocks confidential/PII on bulk-free!
         (tok-broad (mint-nhi-token kr
                                    :parent-human-sub "google|alice"
                                    :sub "nhi:agent:harness-1"
                                    :allowed-providers '("bulk-free" "trusted-gcp" "high-reasoning")
                                    :allowed-models '("deepseek-v4.1-flash-free" "gemini-2.5-flash" "claude-sonnet-4-5")
                                    :max-sensitivity "restricted"
                                    :max-requests-per-min 10
                                    :max-budget-usd 2.0d0
                                    :now *test-now*))
         (nhi-broad (auth-result-claims (verify-nhi-token tok-broad kr :now *test-now*)))
         ;; Zero-budget bulk-only token (Zero-OpEx default)
         (tok-zero (mint-nhi-token kr
                                   :parent-human-sub "google|alice"
                                   :sub "nhi:agent:bulk-free-only"
                                   :allowed-providers '("bulk-free" "high-reasoning")
                                   :allowed-models '("deepseek-v4.1-flash-free" "claude-sonnet-4-5")
                                   :max-sensitivity "internal"
                                   :max-requests-per-min 60
                                   :max-budget-usd 0.0d0
                                   :now *test-now*))
         (nhi-zero (auth-result-claims (verify-nhi-token tok-zero kr :now *test-now*)))
         ;; Human OIDC principal
         (human-alice (nhi-gate::make-oidc-principal
                       :sub "google|alice"
                       :iss "https://accounts.google.com"
                       :aud "nhi-gate-client"
                       :email "alice@example.com"
                       :email-verified t
                       :exp (+ *test-now* 3600)
                       :raw-claims (make-hash-table :test #'equal)))
         (human-bob (nhi-gate::make-oidc-principal
                     :sub "google|bob"
                     :iss "https://accounts.google.com"
                     :aud "nhi-gate-client"
                     :email "bob@example.com"
                     :email-verified t
                     :exp (+ *test-now* 3600)
                     :raw-claims (make-hash-table :test #'equal))))
    ;; 1. bulk-free ALLOW on public & internal with contains-pii=nil (even with $0 budget)
    (is-true (decision-allow-p
              (evaluate-parc nhi-zero "llm:chat.completions"
                             '(:provider "bulk-free" :model "deepseek-v4.1-flash-free")
                             '(:sensitivity "public" :contains-pii nil :requests-in-window 0 :spent-budget-usd 0.0d0 :estimated-cost-usd 0.0d0)
                             policies :timestamp *test-now*)))
    (is-true (decision-allow-p
              (evaluate-parc nhi-zero "llm:chat.completions"
                             '(:provider "bulk-free" :model "deepseek-v4.1-flash-free")
                             '(:sensitivity "internal" :contains-pii nil)
                             policies :timestamp *test-now*)))
    ;; 2. HARD INVARIANT: bulk-free FORBID on sensitivity=confidential, restricted, OR contains_pii=true
    ;;    EVEN for nhi-broad which has max_sensitivity="restricted"!
    (let ((d-conf (evaluate-parc nhi-broad "llm:chat.completions"
                                 '(:provider "bulk-free" :model "deepseek-v4.1-flash-free")
                                 '(:sensitivity "confidential" :contains-pii nil)
                                 policies :timestamp *test-now*))
          (d-rest (evaluate-parc nhi-broad "llm:chat.completions"
                                 '(:provider "bulk-free" :model "deepseek-v4.1-flash-free")
                                 '(:sensitivity "restricted" :contains-pii nil)
                                 policies :timestamp *test-now*))
          (d-pii (evaluate-parc nhi-broad "llm:chat.completions"
                                '(:provider "bulk-free" :model "deepseek-v4.1-flash-free")
                                '(:sensitivity "public" :contains-pii t)
                                policies :timestamp *test-now*))
          (d-pii-str (evaluate-parc nhi-broad "llm:chat.completions"
                                    '(:provider "bulk-free" :model "deepseek-v4.1-flash-free")
                                    '(:sensitivity "public" :contains-pii "maybe")
                                    policies :timestamp *test-now*)))
      (dolist (d (list d-conf d-rest d-pii d-pii-str))
        (is-true (decision-deny-p d))
        (is (eq :bulk-free-untrusted-guard (decision-reason-code d)))
        (is (member "forbid-bulk-free-sensitive-or-pii" (decision-determining-policies d) :test #'string=))))
    ;; 3. trusted-gcp ALLOWS confidential + PII when within NHI scope
    (is-true (decision-allow-p
              (evaluate-parc nhi-broad "llm:chat.completions"
                             '(:provider "trusted-gcp" :model "gemini-2.5-flash")
                             '(:sensitivity "confidential" :contains-pii t :spent-budget-usd 0.1d0 :estimated-cost-usd 0.05d0)
                             policies :timestamp *test-now*)))
    ;; 4. high-reasoning requires positive max_budget_usd & stays within budget
    (is-true (decision-allow-p
              (evaluate-parc nhi-broad "llm:chat.completions"
                             '(:provider "high-reasoning" :model "claude-sonnet-4-5")
                             '(:sensitivity "confidential" :contains-pii nil :spent-budget-usd 1.5d0 :estimated-cost-usd 0.5d0)
                             policies :timestamp *test-now*)))
    (let ((d-zero-hr (evaluate-parc nhi-zero "llm:chat.completions"
                                    '(:provider "high-reasoning" :model "claude-sonnet-4-5")
                                    '(:sensitivity "public" :contains-pii nil :spent-budget-usd 0.0d0 :estimated-cost-usd 0.0d0)
                                    policies :timestamp *test-now*))
          (d-over-budget (evaluate-parc nhi-broad "llm:chat.completions"
                                        '(:provider "high-reasoning" :model "claude-sonnet-4-5")
                                        '(:sensitivity "public" :contains-pii nil :spent-budget-usd 1.8d0 :estimated-cost-usd 0.25d0)
                                        policies :timestamp *test-now*)))
      (is-true (decision-deny-p d-zero-hr))
      (is (eq :high-reasoning-requires-budget (decision-reason-code d-zero-hr)))
      (is-true (decision-deny-p d-over-budget))
      (is (eq :budget-exceeded (decision-reason-code d-over-budget))))
    ;; 5. Provider scope, model scope, sensitivity cap, missing sensitivity, and rate limit checks
    (is (eq :provider-not-allowed
            (decision-reason-code
             (evaluate-parc nhi-zero "llm:chat.completions"
                            '(:provider "trusted-gcp" :model "deepseek-v4.1-flash-free")
                            '(:sensitivity "public") policies :timestamp *test-now*))))
    (is (eq :model-not-allowed
            (decision-reason-code
             (evaluate-parc nhi-broad "llm:chat.completions"
                            '(:provider "high-reasoning" :model "claude-opus-unapproved")
                            '(:sensitivity "public") policies :timestamp *test-now*))))
    (is (eq :sensitivity-exceeds-cap
            (decision-reason-code
             (evaluate-parc nhi-zero "llm:chat.completions"
                            '(:provider "high-reasoning" :model "claude-sonnet-4-5")
                            '(:sensitivity "confidential") policies :timestamp *test-now*))))
    (is (eq :invalid-sensitivity
            (decision-reason-code
             (evaluate-parc nhi-broad "llm:chat.completions"
                            '(:provider "trusted-gcp" :model "gemini-2.5-flash")
                            '(:contains-pii nil) policies :timestamp *test-now*))))
    ;; Rate limit boundary: max=10 -> used=9 allowed, used=10 denied
    (is-true (decision-allow-p
              (evaluate-parc nhi-broad "llm:chat.completions"
                             '(:provider "trusted-gcp" :model "gemini-2.5-flash")
                             '(:sensitivity "public" :requests-in-window 9)
                             policies :timestamp *test-now*)))
    (is (eq :rate-limit-exceeded
            (decision-reason-code
             (evaluate-parc nhi-broad "llm:chat.completions"
                            '(:provider "trusted-gcp" :model "gemini-2.5-flash")
                            '(:sensitivity "public" :requests-in-window 10)
                            policies :timestamp *test-now*))))
    ;; 6. Separation of duties: humans can mint & revoke own grants; NHIs are forbidden from both
    (is-true (decision-allow-p
              (evaluate-parc human-alice "nhi:mint" '() '() policies :timestamp *test-now*)))
    (is-true (decision-allow-p
              (evaluate-parc human-alice "nhi:revoke"
                             '(:target-jti "nhi_1" :owner-human-sub "google|alice")
                             '() policies :timestamp *test-now*)))
    (is (eq :default-deny
            (decision-reason-code
             (evaluate-parc human-bob "nhi:revoke"
                            '(:target-jti "nhi_1" :owner-human-sub "google|alice")
                            '() policies :timestamp *test-now*))))
    (is (eq :nhi-lifecycle-forbidden
            (decision-reason-code
             (evaluate-parc nhi-broad "nhi:mint" '() '() policies :timestamp *test-now*))))
    (is (eq :nhi-lifecycle-forbidden
            (decision-reason-code
             (evaluate-parc nhi-broad "nhi:revoke"
                            '(:target-jti "nhi_1" :owner-human-sub "google|alice")
                            '() policies :timestamp *test-now*))))))

;;; ============================================================================
;;; 6. Slice 2: Tamper-Evident SHA-256 Audit Hash Chain Tests
;;; ============================================================================

(test audit-hash-chain-linking-stats-and-tamper-detection
  "Verify SHA-256 hash chain linkage, stats tracking, and detection of field/link/order/deletion tampering."
  (let* ((policies (make-default-nhi-policies))
         (ledger (make-audit-ledger))
         (kr (make-nhi-keyring :initial-key (make-nhi-es256-key "nhi-audit-k1")))
         (tok (mint-nhi-token kr
                              :parent-human-sub "google|alice"
                              :sub "nhi:agent:auditee"
                              :allowed-providers '("bulk-free" "trusted-gcp")
                              :allowed-models '("deepseek-v4.1-flash-free" "gemini-2.5-flash")
                              :max-sensitivity "confidential"
                              :max-requests-per-min 20
                              :max-budget-usd 1.0d0
                              :now *test-now*))
         (nhi (auth-result-claims (verify-nhi-token tok kr :now *test-now*))))
    ;; Event 1: ALLOW bulk-free (Zero-OpEx savings recorded)
    (multiple-value-bind (d1 ev1)
        (evaluate-and-audit ledger nhi "llm:chat.completions"
                            '(:provider "bulk-free" :model "deepseek-v4.1-flash-free")
                            '(:sensitivity "public" :contains-pii nil)
                            policies :timestamp *test-now*
                            :estimated-cost-usd 0.0d0
                            :estimated-savings-usd 0.015d0)
      (is-true (decision-allow-p d1))
      (is (= 1 (audit-event-seq ev1)))
      (is (string= +audit-genesis-hash+ (audit-event-prev-hash ev1)))
      (is (= 64 (length (audit-event-event-hash ev1))))
      ;; Event 2: DENY bulk-free with PII
      (multiple-value-bind (d2 ev2)
          (evaluate-and-audit ledger nhi "llm:chat.completions"
                              '(:provider "bulk-free" :model "deepseek-v4.1-flash-free")
                              '(:sensitivity "public" :contains-pii t)
                              policies :timestamp (+ *test-now* 5)
                              :estimated-cost-usd 0.0d0
                              :estimated-savings-usd 0.0d0)
        (is-true (decision-deny-p d2))
        (is (= 2 (audit-event-seq ev2)))
        (is (string= (audit-event-event-hash ev1) (audit-event-prev-hash ev2)))
        (is (not (string= (audit-event-event-hash ev1) (audit-event-event-hash ev2))))
        ;; Event 3: ALLOW trusted-gcp fallback for confidential PII
        (multiple-value-bind (d3 ev3)
            (evaluate-and-audit ledger nhi "llm:chat.completions"
                                '(:provider "trusted-gcp" :model "gemini-2.5-flash")
                                '(:sensitivity "confidential" :contains-pii t)
                                policies :timestamp (+ *test-now* 10)
                                :estimated-cost-usd 0.004d0
                                :estimated-savings-usd 0.0d0)
          (is-true (decision-allow-p d3))
          (is (= 3 (audit-event-seq ev3)))
          (is (string= (audit-event-event-hash ev2) (audit-event-prev-hash ev3)))
          ;; Whole ledger verifies cleanly
          (multiple-value-bind (ok reason bad-seq) (audit-ledger-verify ledger)
            (is-true ok)
            (is (eq :ok reason))
            (is (null bad-seq)))
          ;; Stats check (only ALLOW events count toward cost/savings)
          (let ((stats (audit-ledger-stats ledger)))
            (is (= 3 (getf stats :total)))
            (is (= 2 (getf stats :allow-count)))
            (is (= 1 (getf stats :deny-count)))
            (is (< (abs (- (getf stats :total-cost-usd) 0.004d0)) 1d-9))
            (is (< (abs (- (getf stats :total-savings-usd) 0.015d0)) 1d-9))
            (is (string= (audit-event-event-hash ev3) (getf stats :head-hash))))
          ;; Snapshot ordering & limit
          (is (equal '(3 2) (mapcar #'audit-event-seq (audit-ledger-events ledger :limit 2 :order :newest-first))))
          (is (equal '(2 3) (mapcar #'audit-event-seq (audit-ledger-events ledger :limit 2 :order :chronological))))
          ;; --- Tamper Detection Tests ---
          (let ((events (audit-ledger-events ledger)))
            ;; Tamper 1: Mutate decision on event 2 -> :event-hash-mismatch at seq 2
            (let ((copy-ev2 (copy-structure ev2)))
              (setf (audit-event-decision copy-ev2) :allow)
              (multiple-value-bind (ok reason bad-seq)
                  (verify-audit-chain (list ev1 copy-ev2 ev3))
                (is-false ok)
                (is (eq :event-hash-mismatch reason))
                (is (= 2 bad-seq)))
              ;; Tamper 2: Attacker recomputes ev2's hash after forging it, breaking ev3's prev_hash!
              (setf (audit-event-event-hash copy-ev2) (compute-audit-event-hash copy-ev2))
              (multiple-value-bind (ok reason bad-seq)
                  (verify-audit-chain (list ev1 copy-ev2 ev3))
                (is-false ok)
                (is (eq :prev-hash-mismatch reason))
                (is (= 3 bad-seq))))
            ;; Tamper 3: Delete middle event -> :seq-mismatch at seq 3
            (multiple-value-bind (ok reason bad-seq)
                (verify-audit-chain (list ev1 ev3))
              (is-false ok)
              (is (eq :seq-mismatch reason))
              (is (= 3 bad-seq)))
            ;; Tamper 4: Reorder events -> :seq-mismatch
            (multiple-value-bind (ok reason bad-seq)
                (verify-audit-chain (list ev1 ev3 ev2))
              (is-false ok)
              (is (eq :seq-mismatch reason))
              (is (= 3 bad-seq)))
            ;; Tamper 5: Wrong genesis anchor -> :prev-hash-mismatch at seq 1
            (multiple-value-bind (ok reason bad-seq)
                (verify-audit-chain events :genesis-hash (sha256-hex "wrong-genesis"))
              (is-false ok)
              (is (eq :prev-hash-mismatch reason))
              (is (= 1 bad-seq)))))))))
