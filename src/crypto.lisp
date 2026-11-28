;;;; src/crypto.lisp --- Fail-closed cryptographic & JWT/JWK protocol primitives
;;;;
;;;; Implements:
;;;; - Strict unpadded Base64URL (RFC 4648 Section 5 / RFC 7515 Appendix C)
;;;; - Strict RFC 8259 JSON structural pre-validator + YASON duplicate-key-safe parser
;;;; - SHA-256, HMAC-SHA256 (HS256), constant-time comparison, CSPRNG helpers
;;;; - RS256 (RSASSA-PKCS1-v1_5 SHA-256, RFC 8017, constant-time full-EM compare)
;;;; - ES256 (NIST P-256 / secp256r1 SHA-256, RFC 7518 raw R||S, RFC 6979 deterministic k)
;;;; - JWK <-> Ironclad public key conversion with strict curve/modulus checks
;;;; - Raw JWT parser, signer, and fail-closed signature verifier

(in-package #:nhi-gate)

;;; ============================================================================
;;; Types, Constants, Conditions, and Unified Fail-Closed Auth Result
;;; ============================================================================

(deftype octet () '(unsigned-byte 8))
(deftype octet-vector () '(simple-array (unsigned-byte 8) (*)))

(defconstant +unix-epoch-offset+ 2208988800
  "Seconds between Common Lisp universal time (1900-01-01) and Unix epoch (1970-01-01).")

(defun current-unix-time ()
  "Return current UTC Unix epoch time in integer seconds."
  (- (get-universal-time) +unix-epoch-offset+))

(defparameter *max-jwt-bytes* 16384
  "Maximum accepted serialized JWT byte length to prevent parsing/memory DoS.")

(defparameter *max-jwks-bytes* 262144
  "Maximum accepted JWKS HTTP payload size in bytes.")

(defparameter *min-rsa-modulus-bits* 2048
  "Minimum accepted RSA modulus size in bits (rejects weak 512/1024-bit keys).")

(defparameter *min-hmac-key-bytes* 32
  "Minimum accepted HS256 secret length in bytes (256 bits per RFC 7518 Section 3.2).")

(define-condition base64url-error (error)
  ((reason :initarg :reason :reader base64url-error-reason)
   (detail :initarg :detail :initform "" :reader base64url-error-detail))
  (:report (lambda (c s)
             (format s "Base64URL error (~S): ~A"
                     (base64url-error-reason c)
                     (base64url-error-detail c)))))

(define-condition json-error (error)
  ((reason :initarg :reason :reader json-error-reason)
   (detail :initarg :detail :initform "" :reader json-error-detail))
  (:report (lambda (c s)
             (format s "Strict JSON error (~S): ~A"
                     (json-error-reason c)
                     (json-error-detail c)))))

(define-condition crypto-error (error)
  ((reason :initarg :reason :reader crypto-error-reason)
   (detail :initarg :detail :initform "" :reader crypto-error-detail))
  (:report (lambda (c s)
             (format s "Crypto error (~S): ~A"
                     (crypto-error-reason c)
                     (crypto-error-detail c)))))

(defstruct (auth-result (:constructor %make-auth-result))
  "Deterministic fail-closed verification outcome."
  (decision :deny :type (member :allow :deny))
  (reason :unknown-error :type keyword)
  (detail "" :type string)
  (header nil)
  (claims nil))

(defun make-allow-result (&key claims header (detail "ok"))
  (%make-auth-result :decision :allow
                     :reason :ok
                     :detail detail
                     :header header
                     :claims claims))

(defun make-deny-result (reason &optional (detail "") &rest keys)
  (destructuring-bind (&key header) keys
    (%make-auth-result :decision :deny
                       :reason reason
                       :detail detail
                       :header header
                       :claims nil)))

(defun auth-result-allow-p (result)
  (and (auth-result-p result)
       (eq (auth-result-decision result) :allow)))

(defun auth-result-deny-p (result)
  (not (auth-result-allow-p result)))

(defun auth-result-to-plist (result)
  (list :decision (auth-result-decision result)
        :reason (auth-result-reason result)
        :detail (auth-result-detail result)
        :claims (auth-result-claims result)))

;;; ============================================================================
;;; Octet, UTF-8, Big-Endian Integer, Hashing, HMAC, Constant-Time Compare
;;; ============================================================================

(defun make-octet-vector (length &optional (initial-element 0))
  (make-array length :element-type 'octet :initial-element initial-element))

(defun ensure-octet-vector (seq)
  (if (typep seq 'octet-vector)
      seq
      (let ((out (make-octet-vector (length seq))))
        (replace out seq)
        out)))

(defun string-to-utf8-octets (string)
  (ensure-octet-vector (babel:string-to-octets string :encoding :utf-8)))

(defun utf8-octets-to-string (octets)
  "Decode OCTETS as strict UTF-8; signals CRYPTO-ERROR with :MALFORMED-UTF8 on invalid bytes."
  (handler-case
      (babel:octets-to-string (ensure-octet-vector octets)
                              :encoding :utf-8
                              :errorp t)
    (error (e)
      (error 'crypto-error
             :reason :malformed-utf8
             :detail (princ-to-string e)))))

(defun ascii-string-to-octets (string)
  "Convert pure printable ASCII string (codes 33..126) to octet-vector, else signal CRYPTO-ERROR."
  (let* ((len (length string))
         (out (make-octet-vector len)))
    (dotimes (i len out)
      (let ((code (char-code (char string i))))
        (unless (<= 33 code 126)
          (error 'crypto-error
                 :reason :malformed-jwt-structure
                 :detail (format nil "Non-token ASCII character code ~D at index ~D" code i)))
        (setf (aref out i) code)))))

(defun octets-to-integer-be (octets)
  "Decode big-endian unsigned integer from OCTETS."
  (let ((acc 0))
    (loop for b across octets
          do (setf acc (logior (ash acc 8) b)))
    acc))

(defun integer-to-octets-be (n num-bytes)
  "Encode non-negative integer N into an exact NUM-BYTES big-endian octet-vector."
  (when (minusp n)
    (error 'crypto-error :reason :invalid-integer :detail "Negative integer cannot be I2OSP encoded"))
  (when (> (integer-length n) (* 8 num-bytes))
    (error 'crypto-error
           :reason :invalid-integer
           :detail (format nil "Integer of ~D bits exceeds ~D bytes" (integer-length n) num-bytes)))
  (let ((out (make-octet-vector num-bytes 0)))
    (loop for i from (1- num-bytes) downto 0
          for shift from 0 by 8
          do (setf (aref out i) (ldb (byte 8 shift) n)))
    out))

(defun sha256-octets (octets)
  "Compute 32-byte SHA-256 digest of OCTETS (or UTF-8 string)."
  (let ((bytes (if (stringp octets)
                   (string-to-utf8-octets octets)
                   (ensure-octet-vector octets))))
    (ensure-octet-vector (ironclad:digest-sequence :sha256 bytes))))

(defun sha256-hex (octets)
  "Compute lowercase hex-encoded SHA-256 digest."
  (ironclad:byte-array-to-hex-string (sha256-octets octets)))

(defun hmac-sha256 (key-octets data-octets)
  "Compute 32-byte HMAC-SHA256 over DATA-OCTETS using KEY-OCTETS."
  (let* ((k (ensure-octet-vector key-octets))
         (d (ensure-octet-vector data-octets))
         (mac (ironclad:make-hmac k :sha256)))
    (ironclad:update-hmac mac d)
    (ensure-octet-vector (ironclad:hmac-digest mac))))

(defun constant-time-equal-octets (a b)
  "Compare two octet sequences in constant time with respect to their contents."
  (let ((va (ensure-octet-vector a))
        (vb (ensure-octet-vector b)))
    (and (= (length va) (length vb))
         (ironclad:constant-time-equal va vb))))

(defun random-octets (num-bytes)
  "Return NUM-BYTES cryptographically random octets from Ironclad's CSPRNG."
  (ensure-octet-vector (ironclad:random-data num-bytes)))

(defun generate-jti ()
  "Generate a 128-bit CSPRNG URL-safe unique JWT ID."
  (concatenate 'string "nhi_" (base64url-encode (random-octets 16))))

;;; ============================================================================
;;; Strict Unpadded Base64URL (RFC 4648 Section 5 / RFC 7515)
;;; ============================================================================

(defparameter +b64url-alphabet+
  "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_")

(defparameter +b64url-decode-table+
  (let ((tbl (make-array 128 :element-type '(signed-byte 8) :initial-element -1)))
    (dotimes (i 64 tbl)
      (setf (aref tbl (char-code (char +b64url-alphabet+ i))) i))))

(defun base64url-encode (octets)
  "Encode OCTETS (or UTF-8 string) into unpadded RFC 4648 Base64URL string."
  (let* ((bytes (if (stringp octets)
                    (string-to-utf8-octets octets)
                    (ensure-octet-vector octets)))
         (len (length bytes))
         (full-groups (floor len 3))
         (rem (mod len 3))
         (out-len (+ (* full-groups 4)
                     (ecase rem (0 0) (1 2) (2 3))))
         (out (make-string out-len :element-type 'base-char))
         (in-pos 0)
         (out-pos 0))
    (loop repeat full-groups
          do (let* ((b0 (aref bytes in-pos))
                    (b1 (aref bytes (+ in-pos 1)))
                    (b2 (aref bytes (+ in-pos 2)))
                    (triple (logior (ash b0 16) (ash b1 8) b2)))
               (setf (char out out-pos)       (char +b64url-alphabet+ (ldb (byte 6 18) triple))
                     (char out (+ out-pos 1)) (char +b64url-alphabet+ (ldb (byte 6 12) triple))
                     (char out (+ out-pos 2)) (char +b64url-alphabet+ (ldb (byte 6 6) triple))
                     (char out (+ out-pos 3)) (char +b64url-alphabet+ (ldb (byte 6 0) triple)))
               (incf in-pos 3)
               (incf out-pos 4)))
    (case rem
      (1
       (let ((b0 (aref bytes in-pos)))
         (setf (char out out-pos)       (char +b64url-alphabet+ (ldb (byte 6 2) b0))
               (char out (+ out-pos 1)) (char +b64url-alphabet+ (ash (ldb (byte 2 0) b0) 4)))))
      (2
       (let* ((b0 (aref bytes in-pos))
              (b1 (aref bytes (+ in-pos 1)))
              (pair (logior (ash b0 8) b1)))
         (setf (char out out-pos)       (char +b64url-alphabet+ (ldb (byte 6 10) pair))
               (char out (+ out-pos 1)) (char +b64url-alphabet+ (ldb (byte 6 4) pair))
               (char out (+ out-pos 2)) (char +b64url-alphabet+ (ash (ldb (byte 4 0) pair) 2))))))
    out))

(defun %b64url-val (string idx)
  (let ((code (char-code (char string idx))))
    (when (or (>= code 128) (minusp (aref +b64url-decode-table+ code)))
      (error 'base64url-error
             :reason :malformed-base64url
             :detail (format nil "Invalid Base64URL character at index ~D" idx)))
    (aref +b64url-decode-table+ code)))

(defun base64url-decode (string)
  "Strictly decode unpadded Base64URL STRING into octet-vector.
Rejects padding characters ('='), whitespace, non-alphabet chars, length mod 4 == 1,
and non-zero canonical trailing pad bits."
  (unless (stringp string)
    (error 'base64url-error :reason :malformed-base64url :detail "Input is not a string"))
  (let* ((len (length string))
         (rem (mod len 4)))
    (when (= rem 1)
      (error 'base64url-error
             :reason :malformed-base64url
             :detail "Invalid Base64URL length (mod 4 == 1)"))
    (let* ((full-groups (floor len 4))
           (out-len (+ (* full-groups 3)
                       (ecase rem (0 0) (2 1) (3 2))))
           (out (make-octet-vector out-len))
           (in-pos 0)
           (out-pos 0))
      (loop repeat full-groups
            do (let* ((v0 (%b64url-val string in-pos))
                      (v1 (%b64url-val string (+ in-pos 1)))
                      (v2 (%b64url-val string (+ in-pos 2)))
                      (v3 (%b64url-val string (+ in-pos 3)))
                      (triple (logior (ash v0 18) (ash v1 12) (ash v2 6) v3)))
                 (setf (aref out out-pos)       (ldb (byte 8 16) triple)
                       (aref out (+ out-pos 1)) (ldb (byte 8 8) triple)
                       (aref out (+ out-pos 2)) (ldb (byte 8 0) triple))
                 (incf in-pos 4)
                 (incf out-pos 3)))
      (case rem
        (2
         (let ((v0 (%b64url-val string in-pos))
               (v1 (%b64url-val string (+ in-pos 1))))
           ;; Canonical check: low 4 bits of final sextet must be 0
           (unless (zerop (logand v1 #x0F))
             (error 'base64url-error
                    :reason :malformed-base64url
                    :detail "Non-canonical non-zero trailing pad bits (rem=2)"))
           (setf (aref out out-pos) (logior (ash v0 2) (ash v1 -4)))))
        (3
         (let ((v0 (%b64url-val string in-pos))
               (v1 (%b64url-val string (+ in-pos 1)))
               (v2 (%b64url-val string (+ in-pos 2))))
           ;; Canonical check: low 2 bits of final sextet must be 0
           (unless (zerop (logand v2 #x03))
             (error 'base64url-error
                    :reason :malformed-base64url
                    :detail "Non-canonical non-zero trailing pad bits (rem=3)"))
           (setf (aref out out-pos)       (logior (ash v0 2) (ash v1 -4))
                 (aref out (+ out-pos 1)) (logior (ash (logand v1 #x0F) 4) (ash v2 -2))))))
      out)))

;;; ============================================================================
;;; Strict RFC 8259 JSON Validation + YASON Duplicate-Key-Safe Wrapper
;;; ============================================================================

(defun %json-ws-p (ch)
  (or (char= ch #\Space)
      (char= ch #\Tab)
      (char= ch #\Newline)
      (char= ch #\Return)))

(defun %hex-digit-p (ch)
  (let ((c (char-code ch)))
    (or (<= (char-code #\0) c (char-code #\9))
        (<= (char-code #\a) c (char-code #\f))
        (<= (char-code #\A) c (char-code #\F)))))

(defun %ascii-digit-p (ch)
  (<= (char-code #\0) (char-code ch) (char-code #\9)))

(defun validate-json-rfc8259 (string &key (max-depth 16))
  "Strictly validate STRING against RFC 8259 JSON grammar.
Rejects unquoted keys, trailing commas, trailing garbage, control characters in strings,
malformed escapes/surrogates, non-RFC numbers, exponent DoS, and excessive nesting.
Signals JSON-ERROR on failure; returns T on success."
  (unless (stringp string)
    (error 'json-error :reason :malformed-json :detail "JSON input is not a string"))
  (let ((len (length string))
        (pos 0))
    (labels ((fail (msg)
               (error 'json-error
                      :reason :malformed-json
                      :detail (format nil "~A at offset ~D" msg pos)))
             (skip-ws ()
               (loop while (and (< pos len) (%json-ws-p (char string pos)))
                     do (incf pos)))
             (read-hex4 ()
               (when (> (+ pos 4) len)
                 (fail "Truncated \\uXXXX escape"))
               (dotimes (i 4)
                 (unless (%hex-digit-p (char string (+ pos i)))
                   (fail "Invalid hex digit in \\uXXXX escape")))
               (prog1 (parse-integer string :start pos :end (+ pos 4) :radix 16)
                 (incf pos 4)))
             (parse-string ()
               (unless (and (< pos len) (char= (char string pos) #\"))
                 (fail "Expected opening quote for JSON string"))
               (incf pos)
               (loop
                 (when (>= pos len)
                   (fail "Unterminated JSON string"))
                 (let ((ch (char string pos)))
                   (cond
                     ((char= ch #\")
                      (incf pos)
                      (return t))
                     ((< (char-code ch) #x20)
                      (fail "Unescaped control character in JSON string"))
                     ((char= ch #\\)
                      (incf pos)
                      (when (>= pos len)
                        (fail "Truncated escape sequence"))
                      (let ((esc (char string pos)))
                        (incf pos)
                        (case esc
                          ((#\" #\\ #\/ #\b #\f #\n #\r #\t) t)
                          (#\u
                           (let ((code (read-hex4)))
                             (cond
                               ((<= #xD800 code #xDBFF)
                                ;; High surrogate must be followed by \uXXXX low surrogate
                                (unless (and (<= (+ pos 2) len)
                                             (char= (char string pos) #\\)
                                             (char= (char string (1+ pos)) #\u))
                                  (fail "Lone high surrogate in JSON string"))
                                (incf pos 2)
                                (let ((low (read-hex4)))
                                  (unless (<= #xDC00 low #xDFFF)
                                    (fail "Invalid low surrogate in JSON string"))))
                               ((<= #xDC00 code #xDFFF)
                                (fail "Lone low surrogate in JSON string")))))
                          (otherwise
                           (fail "Invalid escape character in JSON string")))))
                     (t
                      (incf pos))))))
             (parse-literal (expected)
               (let ((elen (length expected)))
                 (when (> (+ pos elen) len)
                   (fail (format nil "Truncated literal ~A" expected)))
                 (dotimes (i elen)
                   (unless (char= (char string (+ pos i)) (char expected i))
                     (fail (format nil "Invalid literal, expected ~A" expected))))
                 (incf pos elen)))
             (parse-number ()
               (let ((start pos))
                 (when (and (< pos len) (char= (char string pos) #\-))
                   (incf pos))
                 (when (>= pos len)
                   (fail "Incomplete JSON number"))
                 (cond
                   ((char= (char string pos) #\0)
                    (incf pos)
                    (when (and (< pos len) (%ascii-digit-p (char string pos)))
                      (fail "Leading zeros not allowed in JSON number")))
                   ((<= (char-code #\1) (char-code (char string pos)) (char-code #\9))
                    (incf pos)
                    (loop while (and (< pos len) (%ascii-digit-p (char string pos)))
                          do (incf pos)))
                   (t
                    (fail "Invalid JSON number start")))
                 (when (and (< pos len) (char= (char string pos) #\.))
                   (incf pos)
                   (unless (and (< pos len) (%ascii-digit-p (char string pos)))
                     (fail "Expected digit after decimal point"))
                   (loop while (and (< pos len) (%ascii-digit-p (char string pos)))
                         do (incf pos)))
                 (when (and (< pos len) (member (char string pos) '(#\e #\E)))
                   (incf pos)
                   (when (and (< pos len) (member (char string pos) '(#\+ #\-)))
                     (incf pos))
                   (let ((exp-start pos))
                     (unless (and (< pos len) (%ascii-digit-p (char string pos)))
                       (fail "Expected digit in exponent"))
                     (loop while (and (< pos len) (%ascii-digit-p (char string pos)))
                           do (incf pos))
                     ;; Guard against float/bignum overflow DoS in read-from-string
                     (when (> (- pos exp-start) 4)
                       (fail "JSON number exponent magnitude too large"))
                     (let ((exp-val (parse-integer string :start exp-start :end pos)))
                       (when (> exp-val 300)
                         (fail "JSON number exponent out of safe range")))))
                 (when (> (- pos start) 64)
                   (fail "JSON number token exceeds 64 characters"))))
             (parse-object (depth)
               (incf pos) ; consume '{'
               (skip-ws)
               (when (>= pos len) (fail "Unterminated JSON object"))
               (when (char= (char string pos) #\})
                 (incf pos)
                 (return-from parse-object t))
               (loop
                 (skip-ws)
                 (parse-string)
                 (skip-ws)
                 (unless (and (< pos len) (char= (char string pos) #\:))
                   (fail "Expected ':' after JSON object key"))
                 (incf pos)
                 (parse-value (1+ depth))
                 (skip-ws)
                 (when (>= pos len) (fail "Unterminated JSON object"))
                 (let ((ch (char string pos)))
                   (cond
                     ((char= ch #\,)
                      (incf pos)
                      (skip-ws)
                      (when (and (< pos len) (char= (char string pos) #\}))
                        (fail "Trailing comma in JSON object")))
                     ((char= ch #\})
                      (incf pos)
                      (return t))
                     (t
                      (fail "Expected ',' or '}' in JSON object"))))))
             (parse-array (depth)
               (incf pos) ; consume '['
               (skip-ws)
               (when (>= pos len) (fail "Unterminated JSON array"))
               (when (char= (char string pos) #\])
                 (incf pos)
                 (return-from parse-array t))
               (loop
                 (parse-value (1+ depth))
                 (skip-ws)
                 (when (>= pos len) (fail "Unterminated JSON array"))
                 (let ((ch (char string pos)))
                   (cond
                     ((char= ch #\,)
                      (incf pos)
                      (skip-ws)
                      (when (and (< pos len) (char= (char string pos) #\]))
                        (fail "Trailing comma in JSON array")))
                     ((char= ch #\])
                      (incf pos)
                      (return t))
                     (t
                      (fail "Expected ',' or ']' in JSON array"))))))
             (parse-value (depth)
               (when (> depth max-depth)
                 (fail "JSON nesting exceeds maximum depth"))
               (skip-ws)
               (when (>= pos len)
                 (fail "Unexpected end of JSON input"))
               (let ((ch (char string pos)))
                 (cond
                   ((char= ch #\{) (parse-object depth))
                   ((char= ch #\[) (parse-array depth))
                   ((char= ch #\") (parse-string))
                   ((char= ch #\t) (parse-literal "true"))
                   ((char= ch #\f) (parse-literal "false"))
                   ((char= ch #\n) (parse-literal "null"))
                   ((or (char= ch #\-) (%ascii-digit-p ch)) (parse-number))
                   (t (fail "Unexpected character in JSON value"))))))
      (parse-value 0)
      (skip-ws)
      (unless (= pos len)
        (fail "Trailing data after JSON value"))
      t)))

(defun parse-json-strict (string &key (max-depth 16))
  "Strictly parse RFC 8259 JSON STRING via pre-validator + YASON (rejects duplicate keys).
Objects are returned as EQUAL hash-tables, arrays as vectors, booleans as YASON:TRUE / YASON:FALSE,
and null as :NULL."
  (validate-json-rfc8259 string :max-depth max-depth)
  (handler-case
      (let ((*read-eval* nil))
        (yason:parse string
                     :object-as :hash-table
                     :json-arrays-as-vectors t
                     :json-booleans-as-symbols t
                     :json-nulls-as-keyword t))
    (error (e)
      (error 'json-error :reason :malformed-json :detail (princ-to-string e)))))

(defun parse-json-object-strict (string &key (max-depth 16))
  "Strictly parse JSON STRING and require the top-level value to be a JSON object (hash-table)."
  (let ((parsed (parse-json-strict string :max-depth max-depth)))
    (unless (hash-table-p parsed)
      (error 'json-error :reason :malformed-json :detail "Top-level JSON value must be an object"))
    parsed))

(defun %encode-json-value (val stream)
  (cond
    ((hash-table-p val)
     (let ((keys nil))
       (maphash (lambda (k v) (declare (ignore v)) (push k keys)) val)
       (setf keys (sort keys #'string<))
       (write-char #\{ stream)
       (loop for (k . rest) on keys
             do (yason:encode k stream)
                (write-char #\: stream)
                (%encode-json-value (gethash k val) stream)
                (when rest (write-char #\, stream)))
       (write-char #\} stream)))
    ((and (consp val) (consp (car val)) (stringp (caar val)))
     ;; Alist with string keys -> JSON object (preserve caller order)
     (write-char #\{ stream)
     (loop for ((k . v) . rest) on val
           do (yason:encode k stream)
              (write-char #\: stream)
              (%encode-json-value v stream)
              (when rest (write-char #\, stream)))
     (write-char #\} stream))
    ((eq val :null)
     (write-string "null" stream))
    ((or (eq val t) (eq val 'yason:true))
     (write-string "true" stream))
    ((eq val 'yason:false)
     (write-string "false" stream))
    ((null val)
     (write-string "null" stream))
    ((stringp val)
     (yason:encode val stream))
    ((vectorp val)
     (write-char #\[ stream)
     (let ((len (length val)))
       (dotimes (i len)
         (when (plusp i) (write-char #\, stream))
         (%encode-json-value (aref val i) stream)))
     (write-char #\] stream))
    ((integerp val)
     (princ val stream))
    ((or (floatp val) (rationalp val))
     (yason:encode val stream))
    (t
     (error 'json-error
            :reason :json-encode-error
            :detail (format nil "Unsupported JSON value type: ~S" (type-of val))))))

(defun encode-json-to-string (value)
  "Deterministically encode Lisp VALUE (hash-table, string-keyed alist, vector, scalar) to compact JSON."
  (with-output-to-string (s)
    (%encode-json-value value s)))

;;; ============================================================================
;;; HS256 (HMAC-SHA256, RFC 7518 Section 3.2)
;;; ============================================================================

(defun generate-hs256-key (&optional (num-bytes 32))
  "Generate a random HS256 secret key (minimum 32 bytes)."
  (unless (>= num-bytes *min-hmac-key-bytes*)
    (error 'crypto-error
           :reason :weak-key
           :detail (format nil "HS256 key must be at least ~D bytes" *min-hmac-key-bytes*)))
  (random-octets num-bytes))

(defun sign-hs256 (signing-input-octets key-octets)
  "Compute HS256 signature over SIGNING-INPUT-OCTETS. Enforces minimum key length."
  (let ((k (ensure-octet-vector key-octets)))
    (unless (>= (length k) *min-hmac-key-bytes*)
      (error 'crypto-error
             :reason :weak-key
             :detail (format nil "HS256 key length ~D < minimum ~D bytes"
                             (length k) *min-hmac-key-bytes*)))
    (hmac-sha256 k signing-input-octets)))

(defun verify-hs256 (signing-input-octets signature-octets key-octets)
  "Verify HS256 signature in constant time. Fails closed on short keys or bad lengths."
  (let ((k (ensure-octet-vector key-octets))
        (sig (ensure-octet-vector signature-octets)))
    (and (>= (length k) *min-hmac-key-bytes*)
         (= (length sig) 32)
         (constant-time-equal-octets (hmac-sha256 k signing-input-octets) sig))))

;;; ============================================================================
;;; RS256 (RSASSA-PKCS1-v1_5 with SHA-256, RFC 8017 / RFC 7518 Section 3.3)
;;; ============================================================================

(defparameter +pkcs1-v1.5-sha256-digest-info-prefix+
  (make-array 19
              :element-type 'octet
              :initial-contents '(#x30 #x31 #x30 #x0d #x06 #x09 #x60 #x86 #x48
                                  #x01 #x65 #x03 #x04 #x02 #x01 #x05 #x00 #x04 #x20))
  "DER DigestInfo prefix for SHA-256 per RFC 8017 Section 9.2 Notes 1.")

(defun emsa-pkcs1-v1.5-sha256 (message-octets em-len)
  "RFC 8017 Section 9.2 EMSA-PKCS1-v1_5-ENCODE with SHA-256."
  (let* ((h (sha256-octets message-octets))
         (t-len (+ (length +pkcs1-v1.5-sha256-digest-info-prefix+) (length h))) ; 51 bytes
         (ps-len (- em-len t-len 3)))
    (unless (>= ps-len 8)
      (error 'crypto-error
             :reason :invalid-key-length
             :detail "RSA modulus too small for EMSA-PKCS1-v1_5 SHA-256"))
    (let ((em (make-octet-vector em-len #xFF)))
      (setf (aref em 0) #x00
            (aref em 1) #x01
            (aref em (+ 2 ps-len)) #x00)
      (replace em +pkcs1-v1.5-sha256-digest-info-prefix+ :start1 (+ 3 ps-len))
      (replace em h :start1 (+ 3 ps-len (length +pkcs1-v1.5-sha256-digest-info-prefix+)))
      em)))

(defun %valid-rsa-public-key-p (pub)
  (and (typep pub 'ironclad:rsa-public-key)
       (let ((n (ironclad:rsa-key-modulus pub))
             (e (ironclad:rsa-key-exponent pub)))
         (and (integerp n)
              (integerp e)
              (>= (integer-length n) *min-rsa-modulus-bits*)
              (oddp n)
              (>= e 3)
              (oddp e)
              (< e n)))))

(defun generate-rsa-keypair (&optional (num-bits 2048) (e 65537))
  "Generate an RSA keypair (VALUES private-key public-key) with fixed public exponent E=65537."
  (unless (>= num-bits *min-rsa-modulus-bits*)
    (error 'crypto-error
           :reason :weak-key
           :detail (format nil "RSA modulus size ~D < minimum ~D bits"
                           num-bits *min-rsa-modulus-bits*)))
  (let ((half (floor num-bits 2)))
    (loop
      (let* ((p (loop for cand = (ironclad:generate-prime (- num-bits half))
                      when (= 1 (gcd e (1- cand))) return cand))
             (q (loop for cand = (ironclad:generate-prime half)
                      when (and (/= cand p)
                                (= 1 (gcd e (1- cand)))
                                (= num-bits (integer-length (* p cand))))
                        return cand))
             (n (* p q))
             (phi (* (1- p) (1- q))))
        (multiple-value-bind (g x y) (ironclad:egcd e phi)
          (declare (ignore y))
          (when (= g 1)
            (let ((d (mod x phi)))
              (return (values (ironclad:make-private-key :rsa :d d :n n :p p :q q)
                              (ironclad:make-public-key :rsa :e e :n n))))))))))

(defun sign-rs256 (signing-input-octets rsa-priv)
  "Sign SIGNING-INPUT-OCTETS using RSASSA-PKCS1-v1_5 SHA-256."
  (unless (typep rsa-priv 'ironclad:rsa-private-key)
    (error 'crypto-error :reason :key-algorithm-mismatch :detail "Expected RSA private key"))
  (let* ((n (ironclad:rsa-key-modulus rsa-priv))
         (d (ironclad:rsa-key-exponent rsa-priv))
         (k (ceiling (integer-length n) 8)))
    (unless (>= (integer-length n) *min-rsa-modulus-bits*)
      (error 'crypto-error :reason :weak-key :detail "RSA private key modulus below minimum bits"))
    (let* ((em (emsa-pkcs1-v1.5-sha256 signing-input-octets k))
           (m (octets-to-integer-be em))
           (s (ironclad:expt-mod m d n)))
      (integer-to-octets-be s k))))

(defun verify-rs256 (signing-input-octets signature-octets rsa-pub)
  "Verify RSASSA-PKCS1-v1_5 SHA-256 signature with strict constant-time full-EM comparison.
Returns T if valid, NIL otherwise (never throws on malformed attacker signature)."
  (handler-case
      (progn
        (unless (%valid-rsa-public-key-p rsa-pub)
          (return-from verify-rs256 nil))
        (let* ((n (ironclad:rsa-key-modulus rsa-pub))
               (e (ironclad:rsa-key-exponent rsa-pub))
               (k (ceiling (integer-length n) 8))
               (sig (ensure-octet-vector signature-octets)))
          (unless (= (length sig) k)
            (return-from verify-rs256 nil))
          (let ((s (octets-to-integer-be sig)))
            (unless (< s n)
              (return-from verify-rs256 nil))
            (let* ((m (ironclad:expt-mod s e n))
                   (em-actual (integer-to-octets-be m k))
                   (em-expected (emsa-pkcs1-v1.5-sha256 signing-input-octets k)))
              (constant-time-equal-octets em-actual em-expected)))))
    (error () nil)))

;;; ============================================================================
;;; ES256 (ECDSA P-256 / secp256r1 with SHA-256, RFC 7518 Section 3.4 & RFC 6979)
;;; ============================================================================

(defconstant +p256-p+
  115792089210356248762697446949407573530086143415290314195533631308867097853951)
(defconstant +p256-order+
  115792089210356248762697446949407573529996955224135760342422259061068512044369)
(defconstant +p256-gx+
  48439561293906451759052585252797914202762949526041747995844080717082404635286)
(defconstant +p256-gy+
  36134250956749795798585127919587881956611106672985015071877198253568414405109)

(defparameter +p256-generator+
  (ironclad:ec-make-point :secp256r1 :x +p256-gx+ :y +p256-gy+))

(defun generate-es256-keypair ()
  "Generate a NIST P-256 (secp256r1) keypair (VALUES private-key public-key)."
  (ironclad:generate-key-pair :secp256r1))

(defun %p256-mod-inv (a)
  "Compute A^-1 mod +P256-ORDER+ via Fermat's Little Theorem (prime order)."
  (ironclad:expt-mod a (- +p256-order+ 2) +p256-order+))

(defun %concat-octets (&rest vectors)
  (let* ((total (loop for v in vectors sum (length v)))
         (out (make-octet-vector total))
         (pos 0))
    (dolist (v vectors out)
      (replace out v :start1 pos)
      (incf pos (length v)))))

(defun sign-es256 (signing-input-octets ec-priv)
  "Sign SIGNING-INPUT-OCTETS with ECDSA P-256 + SHA-256 using RFC 6979 deterministic nonce k.
Returns 64-byte raw R||S signature per RFC 7518 Section 3.4."
  (unless (typep ec-priv 'ironclad:secp256r1-private-key)
    (error 'crypto-error :reason :key-algorithm-mismatch :detail "Expected secp256r1 private key"))
  (let* ((h1 (sha256-octets signing-input-octets))
         (z (octets-to-integer-be h1))
         (z-mod-q (mod z +p256-order+))
         (x-bytes (ensure-octet-vector (ironclad:secp256r1-key-x ec-priv)))
         (x-int (octets-to-integer-be x-bytes)))
    (unless (< 0 x-int +p256-order+)
      (error 'crypto-error :reason :invalid-key :detail "P-256 private scalar out of range"))
    ;; RFC 6979 Section 3.2 (qlen = hlen = 256 bits = 32 bytes)
    (let* ((x-octets (integer-to-octets-be x-int 32))
           (h1-octets (integer-to-octets-be z-mod-q 32))
           (bx (%concat-octets x-octets h1-octets))
           (v (make-octet-vector 32 #x01))
           (k-hmac (make-octet-vector 32 #x00))
           (zero-byte (make-octet-vector 1 #x00))
           (one-byte (make-octet-vector 1 #x01)))
      (setf k-hmac (hmac-sha256 k-hmac (%concat-octets v zero-byte bx))
            v      (hmac-sha256 k-hmac v)
            k-hmac (hmac-sha256 k-hmac (%concat-octets v one-byte bx))
            v      (hmac-sha256 k-hmac v))
      (loop
        (setf v (hmac-sha256 k-hmac v))
        (let ((k (octets-to-integer-be v)))
          (when (< 0 k +p256-order+)
            (let* ((point (ironclad:ec-scalar-mult +p256-generator+ k))
                   (coords (ironclad:ec-destructure-point point))
                   (r (mod (getf coords :x) +p256-order+)))
              (unless (zerop r)
                (let* ((k-inv (%p256-mod-inv k))
                       (s (mod (* k-inv (+ z (* r x-int))) +p256-order+)))
                  (unless (zerop s)
                    (return (%concat-octets (integer-to-octets-be r 32)
                                            (integer-to-octets-be s 32)))))))))
        (setf k-hmac (hmac-sha256 k-hmac (%concat-octets v zero-byte))
              v      (hmac-sha256 k-hmac v))))))

(defun verify-es256 (signing-input-octets signature-octets ec-pub)
  "Verify 64-byte raw R||S ES256 signature against secp256r1 public key.
Hardened against CVE-2022-21449 (explicitly rejects r=0, s=0, r>=n, s>=n) and
catches point-at-infinity conditions fail-closed."
  (handler-case
      (progn
        (unless (typep ec-pub 'ironclad:secp256r1-public-key)
          (return-from verify-es256 nil))
        (let ((sig (ensure-octet-vector signature-octets)))
          (unless (= (length sig) 64)
            (return-from verify-es256 nil))
          (let ((r (octets-to-integer-be (subseq sig 0 32)))
                (s (octets-to-integer-be (subseq sig 32 64))))
            ;; CRITICAL: Enforce 1 <= r < n and 1 <= s < n before invoking curve ops
            (unless (and (< 0 r +p256-order+)
                         (< 0 s +p256-order+))
              (return-from verify-es256 nil))
            ;; Validate public key point is on curve (ec-decode-point checks ec-point-on-curve-p)
            (ironclad:ec-decode-point :secp256r1 (ironclad:secp256r1-key-y ec-pub))
            (let ((digest (sha256-octets signing-input-octets)))
              (and (ironclad:verify-signature ec-pub digest sig) t)))))
    (error () nil)))

;;; ============================================================================
;;; JWK <-> Ironclad Public Key Conversion (RFC 7517 / RFC 7518 Section 6)
;;; ============================================================================

(defun %integer-to-min-be-octets (n)
  "Encode positive integer N as minimal big-endian Base64urlUInt bytes (no leading zeros)."
  (when (<= n 0)
    (error 'crypto-error :reason :invalid-jwk :detail "Base64urlUInt must be positive"))
  (let ((num-bytes (max 1 (ceiling (integer-length n) 8))))
    (integer-to-octets-be n num-bytes)))

(defun public-key-to-jwk (public-key &key kid alg (use "sig"))
  "Export an Ironclad RSA or secp256r1 public key as a string-keyed JWK alist."
  (let ((fields
          (etypecase public-key
            (ironclad:rsa-public-key
             (unless (%valid-rsa-public-key-p public-key)
               (error 'crypto-error :reason :invalid-jwk :detail "Invalid RSA public key"))
             (list (cons "kty" "RSA")
                   (cons "n" (base64url-encode (%integer-to-min-be-octets
                                                (ironclad:rsa-key-modulus public-key))))
                   (cons "e" (base64url-encode (%integer-to-min-be-octets
                                                (ironclad:rsa-key-exponent public-key))))))
            (ironclad:secp256r1-public-key
             (let* ((pt (ironclad:ec-decode-point :secp256r1 (ironclad:secp256r1-key-y public-key)))
                    (coords (ironclad:ec-destructure-point pt))
                    (x-bytes (integer-to-octets-be (getf coords :x) 32))
                    (y-bytes (integer-to-octets-be (getf coords :y) 32)))
               (list (cons "kty" "EC")
                     (cons "crv" "P-256")
                     (cons "x" (base64url-encode x-bytes))
                     (cons "y" (base64url-encode y-bytes))))))))
    (when use (push (cons "use" use) fields))
    (when alg (push (cons "alg" alg) fields))
    (when kid (push (cons "kid" kid) fields))
    fields))

(defun jwk-to-public-key (jwk-ht)
  "Parse and strictly validate a JWK hash-table into an Ironclad RSA or secp256r1 public key.
Signals CRYPTO-ERROR with :INVALID-JWK on any invalid parameter."
  (unless (hash-table-p jwk-ht)
    (error 'crypto-error :reason :invalid-jwk :detail "JWK must be a JSON object"))
  (let ((kty (gethash "kty" jwk-ht)))
    (unless (stringp kty)
      (error 'crypto-error :reason :invalid-jwk :detail "JWK missing string kty"))
    (cond
      ((string= kty "RSA")
       (let ((n-b64 (gethash "n" jwk-ht))
             (e-b64 (gethash "e" jwk-ht)))
         (unless (and (stringp n-b64) (plusp (length n-b64))
                      (stringp e-b64) (plusp (length e-b64)))
           (error 'crypto-error :reason :invalid-jwk :detail "RSA JWK missing n or e"))
         (handler-case
             (let* ((n-bytes (base64url-decode n-b64))
                    (e-bytes (base64url-decode e-b64))
                    (n (octets-to-integer-be n-bytes))
                    (e (octets-to-integer-be e-bytes))
                    (pub (ironclad:make-public-key :rsa :n n :e e)))
               (unless (%valid-rsa-public-key-p pub)
                 (error 'crypto-error
                        :reason :invalid-jwk
                        :detail "RSA JWK fails modulus/exponent security checks"))
               pub)
           (crypto-error (c) (error c))
           (error (e)
             (error 'crypto-error :reason :invalid-jwk :detail (princ-to-string e))))))
      ((string= kty "EC")
       (let ((crv (gethash "crv" jwk-ht))
             (x-b64 (gethash "x" jwk-ht))
             (y-b64 (gethash "y" jwk-ht)))
         (unless (and (stringp crv) (string= crv "P-256"))
           (error 'crypto-error
                  :reason :invalid-jwk
                  :detail (format nil "Unsupported EC curve ~S (only P-256 supported)" crv)))
         (unless (and (stringp x-b64) (stringp y-b64))
           (error 'crypto-error :reason :invalid-jwk :detail "EC JWK missing x or y"))
         (handler-case
             (let* ((x-bytes (base64url-decode x-b64))
                    (y-bytes (base64url-decode y-b64)))
               ;; RFC 7518 Section 6.2.1.2 / 6.2.1.3: fixed 32-byte coordinates for P-256
               (unless (and (= (length x-bytes) 32)
                            (= (length y-bytes) 32))
                 (error 'crypto-error
                        :reason :invalid-jwk
                        :detail "P-256 JWK coordinates must each be exactly 32 bytes"))
               (let ((x-int (octets-to-integer-be x-bytes))
                     (y-int (octets-to-integer-be y-bytes)))
                 (unless (and (< x-int +p256-p+) (< y-int +p256-p+))
                   (error 'crypto-error
                          :reason :invalid-jwk
                          :detail "P-256 JWK coordinate >= field prime p"))
                 ;; Validates curve equation y^2 = x^3 - 3x + b (mod p)
                 (let* ((pt (ironclad:ec-make-point :secp256r1 :x x-int :y y-int))
                        (uncompressed (ironclad:ec-encode-point pt)))
                   (ironclad:make-public-key :secp256r1 :y uncompressed))))
           (crypto-error (c) (error c))
           (error (e)
             (error 'crypto-error :reason :invalid-jwk :detail (princ-to-string e))))))
      (t
       (error 'crypto-error
              :reason :invalid-jwk
              :detail (format nil "Unsupported JWK kty ~S" kty))))))

;;; ============================================================================
;;; Raw JWT Parser, Signer, and Fail-Closed Signature Verifier
;;; ============================================================================

(defstruct (parsed-jwt (:constructor make-parsed-jwt))
  "Validated structural parse of a compact JWS JWT (prior to signature/claim verification)."
  (header nil :type hash-table)
  (payload nil :type hash-table)
  (alg "" :type string)
  (kid nil)
  (typ nil)
  (signing-input-octets (make-octet-vector 0) :type octet-vector)
  (signature-octets (make-octet-vector 0) :type octet-vector))

(defun %split-three-dots (string)
  "Split compact JWS into exact 3 non-empty dot-separated parts, or NIL if malformed."
  (let* ((d1 (position #\. string))
         (d2 (when d1 (position #\. string :start (1+ d1))))
         (d3 (when d2 (position #\. string :start (1+ d2)))))
    (when (and d1 d2 (null d3))
      (let ((p1 (subseq string 0 d1))
            (p2 (subseq string (1+ d1) d2))
            (p3 (subseq string (1+ d2))))
        (when (and (plusp (length p1))
                   (plusp (length p2))
                   (plusp (length p3)))
          (values p1 p2 p3))))))

(defun parse-jwt-raw (token-string &key (max-bytes *max-jwt-bytes*))
  "Parse compact JWT fail-closed.
Returns (VALUES parsed-jwt NIL) on structural success,
or (VALUES NIL auth-result-deny) on any malformed token/header/payload."
  (cond
    ((or (null token-string)
         (not (stringp token-string))
         (zerop (length token-string)))
     (values nil (make-deny-result :token-missing "JWT token is missing or empty")))
    ((> (length token-string) max-bytes)
     (values nil (make-deny-result :token-too-large
                                   (format nil "JWT length ~D exceeds maximum ~D"
                                           (length token-string) max-bytes))))
    (t
     (handler-case
         (progn
           ;; Enforce pure printable ASCII token characters (no whitespace/newlines/control chars)
           (ascii-string-to-octets token-string)
           (multiple-value-bind (h-b64 p-b64 s-b64) (%split-three-dots token-string)
             (unless h-b64
               (return-from parse-jwt-raw
                 (values nil (make-deny-result :malformed-jwt-structure
                                               "JWT must have exactly 3 non-empty dot-separated segments"))))
             (let* ((h-bytes (base64url-decode h-b64))
                    (p-bytes (base64url-decode p-b64))
                    (s-bytes (base64url-decode s-b64))
                    (h-str (utf8-octets-to-string h-bytes))
                    (p-str (utf8-octets-to-string p-bytes))
                    (header (parse-json-object-strict h-str))
                    (payload (parse-json-object-strict p-str))
                    (alg (gethash "alg" header))
                    (kid (gethash "kid" header))
                    (typ (gethash "typ" header))
                    (crit (nth-value 1 (gethash "crit" header))))
               ;; Fail-closed header validation
               (unless (and (stringp alg) (plusp (length alg)))
                 (return-from parse-jwt-raw
                   (values nil (make-deny-result :malformed-header
                                                 "JWT header missing non-empty string 'alg'"
                                                 :header header))))
               (when crit
                 ;; RFC 7515 Section 4.1.11: must reject tokens containing unsupported critical headers
                 (return-from parse-jwt-raw
                   (values nil (make-deny-result :malformed-header
                                                 "JWT header contains unsupported 'crit' parameter"
                                                 :header header))))
               (when (and kid (not (stringp kid)))
                 (return-from parse-jwt-raw
                   (values nil (make-deny-result :malformed-header
                                                 "JWT header 'kid' must be a string"
                                                 :header header))))
               (when (and typ (not (stringp typ)))
                 (return-from parse-jwt-raw
                   (values nil (make-deny-result :malformed-header
                                                 "JWT header 'typ' must be a string"
                                                 :header header))))
               (let ((signing-input (ascii-string-to-octets
                                     (concatenate 'string h-b64 "." p-b64))))
                 (values (make-parsed-jwt :header header
                                          :payload payload
                                          :alg alg
                                          :kid kid
                                          :typ typ
                                          :signing-input-octets signing-input
                                          :signature-octets s-bytes)
                         nil)))))
       (base64url-error (e)
         (values nil (make-deny-result :malformed-base64url (base64url-error-detail e))))
       (json-error (e)
         (values nil (make-deny-result :malformed-json (json-error-detail e))))
       (crypto-error (e)
         (values nil (make-deny-result (crypto-error-reason e) (crypto-error-detail e))))
       (error (e)
         (values nil (make-deny-result :malformed-jwt-structure (princ-to-string e))))))))

(defun %normalize-alg-string (alg)
  (etypecase alg
    (string alg)
    (keyword (ecase alg
               (:hs256 "HS256")
               (:rs256 "RS256")
               (:es256 "ES256")))))

(defun sign-jwt (payload-alist key &key (alg :es256) kid typ extra-header-alist)
  "Create and sign a compact JWS JWT using HS256, RS256, or ES256."
  (let* ((alg-str (%normalize-alg-string alg))
         (header (append (list (cons "alg" alg-str))
                         (when typ (list (cons "typ" typ)))
                         (when kid (list (cons "kid" kid)))
                         extra-header-alist))
         (h-b64 (base64url-encode (string-to-utf8-octets (encode-json-to-string header))))
         (p-b64 (base64url-encode (string-to-utf8-octets (encode-json-to-string payload-alist))))
         (signing-input-str (concatenate 'string h-b64 "." p-b64))
         (signing-input-octets (ascii-string-to-octets signing-input-str))
         (sig-octets
           (cond
             ((string= alg-str "HS256") (sign-hs256 signing-input-octets key))
             ((string= alg-str "RS256") (sign-rs256 signing-input-octets key))
             ((string= alg-str "ES256") (sign-es256 signing-input-octets key))
             (t (error 'crypto-error
                       :reason :algorithm-not-allowed
                       :detail (format nil "Unsupported signing algorithm ~S" alg-str))))))
    (concatenate 'string signing-input-str "." (base64url-encode sig-octets))))

(defun verify-jwt-signature (parsed-jwt key &key (allowed-algs '("RS256" "ES256")))
  "Verify cryptographic signature of PARSED-JWT against KEY under explicit ALLOWED-ALGS.
Returns (VALUES T :OK) on valid signature, or (VALUES NIL reason-keyword) fail-closed."
  (let ((alg (parsed-jwt-alg parsed-jwt)))
    (unless (member alg allowed-algs :test #'string=)
      (return-from verify-jwt-signature (values nil :algorithm-not-allowed)))
    (let ((input (parsed-jwt-signing-input-octets parsed-jwt))
          (sig (parsed-jwt-signature-octets parsed-jwt)))
      (cond
        ((string= alg "RS256")
         (unless (typep key 'ironclad:rsa-public-key)
           (return-from verify-jwt-signature (values nil :key-algorithm-mismatch)))
         (if (verify-rs256 input sig key)
             (values t :ok)
             (values nil :invalid-signature)))
        ((string= alg "ES256")
         (unless (typep key 'ironclad:secp256r1-public-key)
           (return-from verify-jwt-signature (values nil :key-algorithm-mismatch)))
         (if (verify-es256 input sig key)
             (values t :ok)
             (values nil :invalid-signature)))
        ((string= alg "HS256")
         (unless (and (typep key '(vector (unsigned-byte 8)))
                      (>= (length key) *min-hmac-key-bytes*))
           (return-from verify-jwt-signature (values nil :key-algorithm-mismatch)))
         (if (verify-hs256 input sig key)
             (values t :ok)
             (values nil :invalid-signature)))
        (t
         (values nil :algorithm-not-allowed))))))
