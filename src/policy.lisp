;;;; src/policy.lisp --- Deterministic PARC Policy Engine & SHA-256 Audit Hash Chain
;;;;
;;;; Implements:
;;;; - Pure function (EVALUATE-PARC principal action resource context policies)
;;;;   following Cedar/PARC semantics:
;;;;     * Explicit FORBID overrides any PERMIT
;;;;     * Default DENY when no PERMIT matches
;;;;     * Fail-closed condition evaluation (errors inside FORBID match; inside PERMIT do not)
;;;;     * Deterministic output record:
;;;;       (:decision :allow/:deny :determining-policies (...) :reason "..." :reason-code ... :timestamp ...)
;;;; - Default nhi-gate tiering & safety policies (including hard bulk-free PII/confidential guard)
;;;; - Tamper-evident SHA-256 hash-chained audit events & thread-safe audit ledger

(in-package #:nhi-gate)

;;; ============================================================================
;;; Normalization & Fail-Closed Attribute Helpers
;;; ============================================================================

(defun normalize-principal (principal)
  "Normalize an NHI-CLAIMS struct, OIDC-PRINCIPAL struct, or plist into a canonical principal plist.
Returns NIL if PRINCIPAL is missing or unrecognized (fail-closed)."
  (cond
    ((nhi-claims-p principal)
     (list :type :nhi
           :sub (nhi-claims-sub principal)
           :iss (nhi-claims-iss principal)
           :aud (nhi-claims-aud principal)
           :jti (nhi-claims-jti principal)
           :parent-human-sub (nhi-claims-parent-human-sub principal)
           :allowed-providers (nhi-claims-allowed-providers principal)
           :allowed-models (nhi-claims-allowed-models principal)
           :max-sensitivity (nhi-claims-max-sensitivity principal)
           :max-requests-per-min (nhi-claims-max-requests-per-min principal)
           :max-budget-usd (nhi-claims-max-budget-usd principal)))
    ((oidc-principal-p principal)
     (list :type :human
           :sub (oidc-principal-sub principal)
           :iss (oidc-principal-iss principal)
           :aud (oidc-principal-aud principal)
           :jti (oidc-principal-jti principal)
           :email (oidc-principal-email principal)
           :email-verified (oidc-principal-email-verified principal)))
    ((and (listp principal) (evenp (length principal)) (getf principal :type))
     principal)
    (t nil)))

(defun %non-empty-string-p (x)
  (and (stringp x) (plusp (length x))))

(defun %hazard-flag-true-p (plist key)
  "Fail-closed boolean check for hazard flags such as :CONTAINS-PII.
Explicit false values (NIL, YASON:FALSE, \"false\", 0) return NIL;
any truthy or unrecognized value fails closed and returns T."
  (let ((val (getf plist key nil)))
    (cond
      ((or (null val)
           (eq val 'yason:false)
           (and (stringp val) (string-equal val "false"))
           (and (integerp val) (zerop val)))
       nil)
      (t t))))

;;; ============================================================================
;;; PARC Policy Definition & Matching
;;; ============================================================================

(defstruct (parc-policy (:constructor %make-parc-policy))
  "A single Cedar/PARC authorization rule."
  (id "" :type string)
  (effect :forbid :type (member :permit :forbid))
  (description "" :type string)
  (reason-code nil)
  (principal-match :any)
  (action-match :any)
  (resource-match :any)
  (conditions nil :type list))

(defun make-parc-policy (&key id effect (description "") reason-code
                              (principal :any) (action :any) (resource :any)
                              conditions)
  "Construct a validated PARC-POLICY rule."
  (unless (%non-empty-string-p id)
    (error "PARC policy :id must be a non-empty string"))
  (unless (member effect '(:permit :forbid))
    (error "PARC policy :effect must be :PERMIT or :FORBID, got ~S" effect))
  (unless (and (listp conditions) (every #'functionp conditions))
    (error "PARC policy :conditions must be a list of functions"))
  (%make-parc-policy :id id
                     :effect effect
                     :description description
                     :reason-code reason-code
                     :principal-match principal
                     :action-match action
                     :resource-match resource
                     :conditions conditions))

(defun %match-value (spec value)
  "Match VALUE against matcher SPEC (:any, predicate fn, list of allowed values, or equal value)."
  (cond
    ((eq spec :any) t)
    ((functionp spec) (and (funcall spec value) t))
    ((and (consp spec) (not (keywordp (car spec))))
     ;; List of candidate values
     (and (member value spec :test #'equal) t))
    (t (equal spec value))))

(defun %match-plist-spec (spec plist)
  "Match PLIST against SPEC (:any, predicate fn, or plist of key -> value-matcher)."
  (cond
    ((eq spec :any) t)
    ((functionp spec) (and (funcall spec plist) t))
    ((and (listp spec) (evenp (length spec)))
     (and (listp plist)
          (loop for (k v-spec) on spec by #'cddr
                always (%match-value v-spec (getf plist k)))))
    (t nil)))

(defun %match-principal (spec principal)
  (cond
    ((eq spec :any) t)
    ((keywordp spec)
     ;; Shorthand: :nhi or :human matches principal :type
     (and (listp principal) (eq (getf principal :type) spec)))
    (t (%match-plist-spec spec principal))))

(defun %match-action (spec action)
  (cond
    ((eq spec :any) t)
    ((functionp spec) (and (funcall spec action) t))
    ((stringp spec) (and (stringp action) (string= spec action)))
    ((listp spec) (and (stringp action) (and (member action spec :test #'string=) t)))
    (t nil)))

(defun %policy-matches-p (policy principal action resource context)
  "Evaluate whether POLICY matches (PRINCIPAL, ACTION, RESOURCE, CONTEXT).
Fail-closed invariant:
- If any matcher/condition signals an error on a :FORBID rule, return T (forbid applies).
- If any matcher/condition signals an error on a :PERMIT rule, return NIL (permit does not apply)."
  (let ((is-forbid (eq (parc-policy-effect policy) :forbid)))
    (handler-case
        (and (%match-principal (parc-policy-principal-match policy) principal)
             (%match-action (parc-policy-action-match policy) action)
             (%match-plist-spec (parc-policy-resource-match policy) resource)
             (every (lambda (cond-fn)
                      (and (funcall cond-fn principal action resource context) t))
                    (parc-policy-conditions policy)))
      (error ()
        ;; Fail-closed on unexpected runtime/type error inside policy predicate
        is-forbid))))

;;; ============================================================================
;;; Pure Deterministic PARC Evaluator
;;; ============================================================================

(defun decision-allow-p (decision)
  (and (listp decision) (eq (getf decision :decision) :allow)))

(defun decision-deny-p (decision)
  (not (decision-allow-p decision)))

(defun decision-value (decision)
  (getf decision :decision))

(defun decision-determining-policies (decision)
  (getf decision :determining-policies))

(defun decision-reason (decision)
  (getf decision :reason))

(defun decision-reason-code (decision)
  (getf decision :reason-code))

(defun decision-timestamp (decision)
  (getf decision :timestamp))

(defun evaluate-parc (principal action resource context policies &key timestamp)
  "Pure deterministic Cedar/PARC policy evaluator.
Semantics:
  1. Explicit FORBID rules override any PERMIT rule.
  2. Default decision is DENY when no PERMIT rule matches.
  3. All policies are evaluated without short-circuiting so :DETERMINING-POLICIES is complete.
Returns a structured decision plist:
  (:decision :allow/:deny :determining-policies (...) :reason \"...\" :reason-code :... :timestamp ...)"
  (let* ((ts (or timestamp
                 (and (listp context) (integerp (getf context :timestamp)) (getf context :timestamp))
                 (current-unix-time)))
         (norm-principal (normalize-principal principal))
         (norm-resource (if (and (listp resource) (evenp (length resource))) resource nil))
         (norm-context (if (and (listp context) (evenp (length context))) context nil))
         (matched-forbids nil)
         (matched-permits nil))
    ;; Fail-closed if POLICIES is malformed
    (unless (and (listp policies) (every #'parc-policy-p policies))
      (return-from evaluate-parc
        (list :decision :deny
              :determining-policies nil
              :reason "Fail-closed deny: malformed policy set"
              :reason-code :malformed-policy-set
              :timestamp ts)))
    (dolist (policy policies)
      (let ((effect (parc-policy-effect policy)))
        (cond
          ((eq effect :forbid)
           (when (%policy-matches-p policy norm-principal action norm-resource norm-context)
             (push policy matched-forbids)))
          ((eq effect :permit)
           (when (%policy-matches-p policy norm-principal action norm-resource norm-context)
             (push policy matched-permits)))
          (t
           ;; Unrecognized effect -> fail-closed forbid
           (push policy matched-forbids)))))
    (setf matched-forbids (nreverse matched-forbids)
          matched-permits (nreverse matched-permits))
    (cond
      (matched-forbids
       (let* ((primary (first matched-forbids))
              (ids (mapcar #'parc-policy-id matched-forbids))
              (reason-code (or (parc-policy-reason-code primary) :explicit-forbid))
              (reason (if (plusp (length (parc-policy-description primary)))
                          (format nil "Forbidden by ~{~A~^, ~}: ~A"
                                  ids (parc-policy-description primary))
                          (format nil "Forbidden by ~{~A~^, ~}" ids))))
         (list :decision :deny
               :determining-policies ids
               :reason reason
               :reason-code reason-code
               :timestamp ts)))
      (matched-permits
       (let* ((primary (first matched-permits))
              (ids (mapcar #'parc-policy-id matched-permits))
              (reason-code (or (parc-policy-reason-code primary) :allowed))
              (reason (format nil "Allowed by ~{~A~^, ~}" ids)))
         (list :decision :allow
               :determining-policies ids
               :reason reason
               :reason-code reason-code
               :timestamp ts)))
      (t
       (list :decision :deny
             :determining-policies nil
             :reason "Default deny: no matching permit policy"
             :reason-code :default-deny
             :timestamp ts)))))

;;; ============================================================================
;;; Default nhi-gate PARC Policy Set (Tiering, PII Guard, Quotas, Delegation)
;;; ============================================================================

(defun %valid-nhi-principal-p (p)
  (and (listp p)
       (eq (getf p :type) :nhi)
       (%non-empty-string-p (getf p :sub))
       (%non-empty-string-p (getf p :jti))
       (%non-empty-string-p (getf p :parent-human-sub))
       (listp (getf p :allowed-providers))
       (plusp (length (getf p :allowed-providers)))
       (listp (getf p :allowed-models))
       (plusp (length (getf p :allowed-models)))
       (valid-sensitivity-p (getf p :max-sensitivity))
       (integerp (getf p :max-requests-per-min))
       (plusp (getf p :max-requests-per-min))
       (%finite-real-p (getf p :max-budget-usd))
       (>= (coerce (getf p :max-budget-usd) 'double-float) 0.0d0)))

(defun %valid-human-principal-p (p)
  (and (listp p)
       (eq (getf p :type) :human)
       (%non-empty-string-p (getf p :sub))
       (%non-empty-string-p (getf p :iss))))

(defun make-default-nhi-policies ()
  "Return the canonical fail-closed nhi-gate PARC policy set enforcing:
  - Hard untrusted-proxy guard on bulk-free (DENY sensitivity>=confidential OR contains_pii=true)
  - Strict provider, model, and sensitivity capability scoping from NHI claims
  - Rate limit (max_requests_per_min) and USD budget (max_budget_usd) enforcement
  - Positive-budget requirement for paid high-reasoning tier (Anthropic)
  - Separation of duties: NHIs cannot mint or revoke tokens; humans can mint & revoke own grants"
  (list
   ;; --------------------------------------------------------------------------
   ;; Hard Security FORBID Rules (override any PERMIT rule)
   ;; --------------------------------------------------------------------------

   ;; 1. Never allow NHIs to mint or revoke tokens (privilege escalation guard)
   (make-parc-policy
    :id "forbid-nhi-lifecycle-mutation"
    :effect :forbid
    :reason-code :nhi-lifecycle-forbidden
    :description "Non-human identities are forbidden from minting or revoking NHI tokens"
    :principal :nhi
    :action '("nhi:mint" "nhi:revoke"))

   ;; 2. Inference requires a structurally valid NHI principal
   (make-parc-policy
    :id "forbid-invalid-nhi-principal"
    :effect :forbid
    :reason-code :invalid-principal
    :description "Inference requires a verified NHI capability principal"
    :principal :any
    :action "llm:chat.completions"
    :conditions (list (lambda (p a r ctx)
                        (declare (ignore a r ctx))
                        (not (%valid-nhi-principal-p p)))))

   ;; 3. Explicit sensitivity classification is required on inference
   (make-parc-policy
    :id "forbid-invalid-sensitivity"
    :effect :forbid
    :reason-code :invalid-sensitivity
    :description "Request sensitivity must be a valid sensitivity level"
    :principal :any
    :action "llm:chat.completions"
    :conditions (list (lambda (p a r ctx)
                        (declare (ignore p a r))
                        (not (valid-sensitivity-p (getf ctx :sensitivity))))))

   ;; 4. HARD INVARIANT: Untrusted free proxy guard (bulk-free / 100milionseek.top)
   ;;    DENY if sensitivity >= confidential OR contains_pii = true.
   (make-parc-policy
    :id "forbid-bulk-free-sensitive-or-pii"
    :effect :forbid
    :reason-code :bulk-free-untrusted-guard
    :description "bulk-free untrusted third-party proxy forbids confidential/restricted data or PII"
    :principal :any
    :action "llm:chat.completions"
    :resource '(:provider "bulk-free")
    :conditions (list (lambda (p a r ctx)
                        (declare (ignore p a r))
                        (let* ((sens (getf ctx :sensitivity))
                               (rank (sensitivity-rank sens))
                               (conf-rank (sensitivity-rank "confidential")))
                          (or (null rank)
                              (>= rank conf-rank)
                              (%hazard-flag-true-p ctx :contains-pii))))))

   ;; 5. Requested provider must be known and in NHI token's allowed_providers
   (make-parc-policy
    :id "forbid-provider-outside-scope"
    :effect :forbid
    :reason-code :provider-not-allowed
    :description "Requested upstream provider is not in NHI allowed_providers"
    :principal :nhi
    :action "llm:chat.completions"
    :conditions (list (lambda (p a r ctx)
                        (declare (ignore a ctx))
                        (let ((provider (getf r :provider))
                              (allowed (getf p :allowed-providers)))
                          (not (and (valid-provider-p provider)
                                    (member provider allowed :test #'string=)))))))

   ;; 6. Requested model must be explicitly in NHI token's allowed_models
   (make-parc-policy
    :id "forbid-model-outside-scope"
    :effect :forbid
    :reason-code :model-not-allowed
    :description "Requested model is not in NHI allowed_models"
    :principal :nhi
    :action "llm:chat.completions"
    :conditions (list (lambda (p a r ctx)
                        (declare (ignore a ctx))
                        (let ((model (getf r :model))
                              (allowed (getf p :allowed-models)))
                          (not (and (%non-empty-string-p model)
                                    (member model allowed :test #'string=)))))))

   ;; 7. Request sensitivity must not exceed NHI max_sensitivity
   (make-parc-policy
    :id "forbid-sensitivity-exceeds-cap"
    :effect :forbid
    :reason-code :sensitivity-exceeds-cap
    :description "Request sensitivity exceeds NHI token max_sensitivity"
    :principal :nhi
    :action "llm:chat.completions"
    :conditions (list (lambda (p a r ctx)
                        (declare (ignore a r))
                        (not (sensitivity<= (getf ctx :sensitivity)
                                            (getf p :max-sensitivity))))))

   ;; 8. Rate-limit guard: requests-in-window (prior accepted requests in current 60s window)
   (make-parc-policy
    :id "forbid-rate-limit-exceeded"
    :effect :forbid
    :reason-code :rate-limit-exceeded
    :description "NHI token max_requests_per_min quota exceeded"
    :principal :nhi
    :action "llm:chat.completions"
    :conditions (list (lambda (p a r ctx)
                        (declare (ignore a r))
                        (let ((used (getf ctx :requests-in-window 0))
                              (limit (getf p :max-requests-per-min)))
                          (not (and (integerp used)
                                    (>= used 0)
                                    (integerp limit)
                                    (< used limit)))))))

   ;; 9. Budget guard: spent_budget_usd + estimated_cost_usd <= max_budget_usd
   (make-parc-policy
    :id "forbid-budget-exceeded"
    :effect :forbid
    :reason-code :budget-exceeded
    :description "NHI token max_budget_usd cap exceeded"
    :principal :nhi
    :action "llm:chat.completions"
    :conditions (list (lambda (p a r ctx)
                        (declare (ignore a r))
                        (let ((spent (getf ctx :spent-budget-usd 0.0d0))
                              (est (getf ctx :estimated-cost-usd 0.0d0))
                              (cap (getf p :max-budget-usd)))
                          (not (and (%finite-real-p spent)
                                    (%finite-real-p est)
                                    (%finite-real-p cap)
                                    (>= spent 0)
                                    (>= est 0)
                                    (<= (+ (coerce spent 'double-float)
                                           (coerce est 'double-float))
                                        (coerce cap 'double-float))))))))

   ;; 10. Paid high-reasoning tier (Anthropic) requires a strictly positive budget cap
   (make-parc-policy
    :id "forbid-high-reasoning-without-budget"
    :effect :forbid
    :reason-code :high-reasoning-requires-budget
    :description "high-reasoning paid tier requires an explicit positive max_budget_usd"
    :principal :nhi
    :action "llm:chat.completions"
    :resource '(:provider "high-reasoning")
    :conditions (list (lambda (p a r ctx)
                        (declare (ignore a r ctx))
                        (let ((cap (getf p :max-budget-usd)))
                          (not (and (%finite-real-p cap)
                                    (> (coerce cap 'double-float) 0.0d0)))))))

   ;; --------------------------------------------------------------------------
   ;; Explicit PERMIT Rules
   ;; --------------------------------------------------------------------------

   ;; 11. Permit scoped NHI inference when all capability checks pass
   (make-parc-policy
    :id "permit-nhi-chat-completions"
    :effect :permit
    :reason-code :allowed
    :description "Permit verified NHI inference within scoped provider, model, sensitivity, rate, and budget limits"
    :principal :nhi
    :action "llm:chat.completions"
    :conditions (list (lambda (p a r ctx)
                        (declare (ignore a))
                        (and (%valid-nhi-principal-p p)
                             (valid-provider-p (getf r :provider))
                             (member (getf r :provider) (getf p :allowed-providers) :test #'string=)
                             (%non-empty-string-p (getf r :model))
                             (member (getf r :model) (getf p :allowed-models) :test #'string=)
                             (valid-sensitivity-p (getf ctx :sensitivity))
                             (sensitivity<= (getf ctx :sensitivity) (getf p :max-sensitivity))))))

   ;; 12. Permit authenticated human principals to mint NHI tokens
   (make-parc-policy
    :id "permit-human-mint-nhi"
    :effect :permit
    :reason-code :allowed
    :description "Permit federated human principal to mint scoped NHI tokens"
    :principal :human
    :action "nhi:mint"
    :conditions (list (lambda (p a r ctx)
                        (declare (ignore a r ctx))
                        (%valid-human-principal-p p))))

   ;; 13. Permit authenticated human principals to revoke NHI tokens they parented (or if admin)
   (make-parc-policy
    :id "permit-human-revoke-own-nhi"
    :effect :permit
    :reason-code :allowed
    :description "Permit human principal to revoke NHI tokens they issued"
    :principal :human
    :action "nhi:revoke"
    :conditions (list (lambda (p a r ctx)
                        (declare (ignore a ctx))
                        (and (%valid-human-principal-p p)
                             (or (eq (getf p :role) :admin)
                                 (and (%non-empty-string-p (getf r :owner-human-sub))
                                      (string= (getf p :sub) (getf r :owner-human-sub))))))))))

;;; ============================================================================
;;; Tamper-Evident SHA-256 Hash-Chained Audit Ledger
;;; ============================================================================

(defparameter +audit-genesis-hash+
  "0000000000000000000000000000000000000000000000000000000000000000"
  "64-hex-character SHA-256 genesis anchor for sequence 1 of the audit hash chain.")

(defstruct (audit-event (:constructor %make-audit-event))
  "Immutable-by-convention tamper-evident audit decision record linked via SHA-256 chain."
  (seq 1 :type (integer 1 *))
  (timestamp 0 :type integer)
  (decision :deny :type (member :allow :deny))
  (reason-code :unknown :type keyword)
  (reason "" :type string)
  (determining-policies nil :type list)
  (principal-type :anonymous :type keyword)
  (principal-sub "anonymous" :type string)
  (jti nil)
  (parent-human-sub nil)
  (action "" :type string)
  (provider nil)
  (model nil)
  (sensitivity nil)
  (contains-pii nil :type boolean)
  (estimated-cost-usd 0.0d0 :type double-float)
  (estimated-savings-usd 0.0d0 :type double-float)
  (prev-hash +audit-genesis-hash+ :type string)
  (event-hash "" :type string))

(defun %format-usd-fixed (val)
  "Deterministic 6-decimal fixed string for USD amounts so float formatting never drifts across platforms."
  (format nil "~,6F" (coerce (or val 0.0d0) 'double-float)))

(defun audit-event-canonical-payload (event)
  "Return canonical JSON preimage hashed by SHA-256 to produce EVENT-HASH.
Covers every security-relevant field including seq and prev_hash."
  (encode-json-to-string
   (list (cons "v" 1)
         (cons "seq" (audit-event-seq event))
         (cons "timestamp" (audit-event-timestamp event))
         (cons "prev_hash" (audit-event-prev-hash event))
         (cons "decision" (string-downcase (symbol-name (audit-event-decision event))))
         (cons "reason_code" (string-downcase (symbol-name (audit-event-reason-code event))))
         (cons "reason" (audit-event-reason event))
         (cons "determining_policies" (coerce (audit-event-determining-policies event) 'vector))
         (cons "principal_type" (string-downcase (symbol-name (audit-event-principal-type event))))
         (cons "principal_sub" (audit-event-principal-sub event))
         (cons "jti" (or (audit-event-jti event) :null))
         (cons "parent_human_sub" (or (audit-event-parent-human-sub event) :null))
         (cons "action" (audit-event-action event))
         (cons "provider" (or (audit-event-provider event) :null))
         (cons "model" (or (audit-event-model event) :null))
         (cons "sensitivity" (or (audit-event-sensitivity event) :null))
         (cons "contains_pii" (if (audit-event-contains-pii event) 'yason:true 'yason:false))
         (cons "estimated_cost_usd" (%format-usd-fixed (audit-event-estimated-cost-usd event)))
         (cons "estimated_savings_usd" (%format-usd-fixed (audit-event-estimated-savings-usd event))))))

(defun compute-audit-event-hash (event)
  "Pure function computing lowercase SHA-256 hex digest of EVENT's canonical JSON preimage."
  (sha256-hex (audit-event-canonical-payload event)))

(defun make-chained-audit-event (decision-record &key (seq 1)
                                                      (prev-hash +audit-genesis-hash+)
                                                      principal
                                                      (action "")
                                                      resource
                                                      context
                                                      (estimated-cost-usd 0.0d0)
                                                      (estimated-savings-usd 0.0d0))
  "Pure constructor creating a SHA-256 hash-chained AUDIT-EVENT from a PARC decision record."
  (let* ((np (normalize-principal principal))
         (decision (or (getf decision-record :decision) :deny))
         (reason-code (or (getf decision-record :reason-code)
                          (if (eq decision :allow) :allowed :deny)))
         (reason (or (getf decision-record :reason) ""))
         (det-pols (copy-list (getf decision-record :determining-policies)))
         (ts (or (getf decision-record :timestamp) (current-unix-time)))
         (cost (coerce (or estimated-cost-usd (and (listp context) (getf context :estimated-cost-usd)) 0.0d0)
                       'double-float))
         (savings (coerce (or estimated-savings-usd 0.0d0) 'double-float))
         (ev (%make-audit-event
              :seq seq
              :timestamp ts
              :decision decision
              :reason-code reason-code
              :reason reason
              :determining-policies det-pols
              :principal-type (or (and np (getf np :type)) :anonymous)
              :principal-sub (or (and np (stringp (getf np :sub)) (getf np :sub)) "anonymous")
              :jti (and np (stringp (getf np :jti)) (getf np :jti))
              :parent-human-sub (and np (stringp (getf np :parent-human-sub)) (getf np :parent-human-sub))
              :action (if (stringp action) action (princ-to-string action))
              :provider (and (listp resource) (stringp (getf resource :provider)) (getf resource :provider))
              :model (and (listp resource) (stringp (getf resource :model)) (getf resource :model))
              :sensitivity (and (listp context) (stringp (getf context :sensitivity)) (getf context :sensitivity))
              :contains-pii (and (listp context) (%hazard-flag-true-p context :contains-pii))
              :estimated-cost-usd cost
              :estimated-savings-usd savings
              :prev-hash prev-hash
              :event-hash "")))
    (setf (audit-event-event-hash ev) (compute-audit-event-hash ev))
    ev))

(defun audit-event-to-plist (event)
  "Convert AUDIT-EVENT into a plain serializable plist."
  (list :seq (audit-event-seq event)
        :timestamp (audit-event-timestamp event)
        :decision (audit-event-decision event)
        :reason-code (audit-event-reason-code event)
        :reason (audit-event-reason event)
        :determining-policies (audit-event-determining-policies event)
        :principal-type (audit-event-principal-type event)
        :principal-sub (audit-event-principal-sub event)
        :jti (audit-event-jti event)
        :parent-human-sub (audit-event-parent-human-sub event)
        :action (audit-event-action event)
        :provider (audit-event-provider event)
        :model (audit-event-model event)
        :sensitivity (audit-event-sensitivity event)
        :contains-pii (audit-event-contains-pii event)
        :estimated-cost-usd (audit-event-estimated-cost-usd event)
        :estimated-savings-usd (audit-event-estimated-savings-usd event)
        :prev-hash (audit-event-prev-hash event)
        :event-hash (audit-event-event-hash event)))

(defun verify-audit-chain (events &key (genesis-hash +audit-genesis-hash+) (start-seq 1))
  "Pure tamper-evidence verifier over chronological sequence EVENTS.
Verifies strict sequence monotonicity, prev_hash chaining, and SHA-256 content hashes.
Returns (VALUES T :OK NIL) when intact, or (VALUES NIL reason-keyword failing-seq)."
  (let ((expected-prev genesis-hash)
        (expected-seq start-seq))
    (map nil
         (lambda (ev)
           (unless (audit-event-p ev)
             (return-from verify-audit-chain (values nil :invalid-event expected-seq)))
           (unless (= (audit-event-seq ev) expected-seq)
             (return-from verify-audit-chain (values nil :seq-mismatch (audit-event-seq ev))))
           (unless (and (stringp (audit-event-prev-hash ev))
                        (string= (audit-event-prev-hash ev) expected-prev))
             (return-from verify-audit-chain (values nil :prev-hash-mismatch (audit-event-seq ev))))
           (let ((recomputed (compute-audit-event-hash ev)))
             (unless (and (stringp (audit-event-event-hash ev))
                          (string= (audit-event-event-hash ev) recomputed))
               (return-from verify-audit-chain (values nil :event-hash-mismatch (audit-event-seq ev))))
             (setf expected-prev recomputed)
             (incf expected-seq)))
         events)
    (values t :ok nil)))

;;; ============================================================================
;;; Thread-Safe Audit Ledger
;;; ============================================================================

(defstruct (audit-ledger (:constructor %make-audit-ledger))
  "Thread-safe append-only SHA-256 hash-chained decision ledger."
  (genesis-hash +audit-genesis-hash+ :type string)
  (head-hash +audit-genesis-hash+ :type string)
  (next-seq 1 :type (integer 1 *))
  (events-rev nil :type list) ; stored newest-first for O(1) prepend
  (allow-count 0 :type (integer 0 *))
  (deny-count 0 :type (integer 0 *))
  (total-cost-usd 0.0d0 :type double-float)
  (total-savings-usd 0.0d0 :type double-float)
  (lock (bt:make-lock "nhi-gate-audit-ledger")))

(defun make-audit-ledger (&key (genesis-hash +audit-genesis-hash+))
  (%make-audit-ledger :genesis-hash genesis-hash
                      :head-hash genesis-hash))

(defun audit-ledger-append (ledger decision-record
                            &key principal
                                 (action "")
                                 resource
                                 context
                                 (estimated-cost-usd 0.0d0)
                                 (estimated-savings-usd 0.0d0))
  "Atomically append DECISION-RECORD to LEDGER, linking SHA-256 event-hash to current head."
  (bt:with-lock-held ((audit-ledger-lock ledger))
    (let ((ev (make-chained-audit-event decision-record
                                        :seq (audit-ledger-next-seq ledger)
                                        :prev-hash (audit-ledger-head-hash ledger)
                                        :principal principal
                                        :action action
                                        :resource resource
                                        :context context
                                        :estimated-cost-usd estimated-cost-usd
                                        :estimated-savings-usd estimated-savings-usd)))
      (push ev (audit-ledger-events-rev ledger))
      (setf (audit-ledger-head-hash ledger) (audit-event-event-hash ev))
      (incf (audit-ledger-next-seq ledger))
      (if (eq (audit-event-decision ev) :allow)
          (progn
            (incf (audit-ledger-allow-count ledger))
            (incf (audit-ledger-total-cost-usd ledger) (audit-event-estimated-cost-usd ev))
            (incf (audit-ledger-total-savings-usd ledger) (audit-event-estimated-savings-usd ev)))
          (incf (audit-ledger-deny-count ledger)))
      ev)))

(defun audit-ledger-events (ledger &key limit (order :chronological))
  "Return a snapshot list of audit events in :CHRONOLOGICAL or :NEWEST-FIRST order."
  (bt:with-lock-held ((audit-ledger-lock ledger))
    (let* ((rev (audit-ledger-events-rev ledger))
           (slice (if (and limit (integerp limit) (>= limit 0))
                      (subseq rev 0 (min limit (length rev)))
                      (copy-list rev))))
      (ecase order
        (:newest-first slice)
        (:chronological (nreverse slice))))))

(defun audit-ledger-verify (ledger)
  "Verify cryptographic integrity of the entire audit ledger hash chain."
  (let ((snapshot nil)
        (genesis nil))
    (bt:with-lock-held ((audit-ledger-lock ledger))
      (setf snapshot (reverse (audit-ledger-events-rev ledger))
            genesis (audit-ledger-genesis-hash ledger)))
    (verify-audit-chain snapshot :genesis-hash genesis)))

(defun audit-ledger-stats (ledger)
  "Return summary counters and current head hash for status dashboards and APIs."
  (bt:with-lock-held ((audit-ledger-lock ledger))
    (list :total (+ (audit-ledger-allow-count ledger) (audit-ledger-deny-count ledger))
          :allow-count (audit-ledger-allow-count ledger)
          :deny-count (audit-ledger-deny-count ledger)
          :total-cost-usd (audit-ledger-total-cost-usd ledger)
          :total-savings-usd (audit-ledger-total-savings-usd ledger)
          :head-hash (audit-ledger-head-hash ledger)
          :next-seq (audit-ledger-next-seq ledger))))

(defun evaluate-and-audit (ledger principal action resource context policies
                           &key timestamp
                                (estimated-cost-usd 0.0d0)
                                (estimated-savings-usd 0.0d0))
  "Evaluate PARC policies purely and append the resulting decision to LEDGER.
Returns (VALUES decision-record audit-event)."
  (let* ((decision (evaluate-parc principal action resource context policies :timestamp timestamp))
         (event (audit-ledger-append ledger decision
                                     :principal principal
                                     :action action
                                     :resource resource
                                     :context context
                                     :estimated-cost-usd estimated-cost-usd
                                     :estimated-savings-usd estimated-savings-usd)))
    (values decision event)))
