;;;; src/monitor/risk.lisp --- the deterministic blast-radius model
;;;;
;;;; The model is deliberately small and total: the same inputs always produce
;;;; the same score and level, and every point is attributable to a named
;;;; condition.  No timestamps, PIDs or wall-clock values participate.

(in-package #:nhi-gate.monitor)

(defstruct risk-inputs
  (agent-count 0)
  (isolated-agent-count 0)
  (host-agent-count 0)
  (permissive-agent-count 0)     ; permissive AND on the host
  (permissive-config-flags 0)    ; permissive switches in scanned config files
  (ssh-identities 0)
  (live-cli-sessions 0)
  (plaintext-keys 0))

(defun risk-band (count low-threshold low-points high-points)
  (cond ((<= count 0) 0)
        ((<= count low-threshold) low-points)
        (t high-points)))

(defun risk-score (inputs)
  (+ (risk-band (risk-inputs-ssh-identities inputs) 2 2 3)
     (risk-band (risk-inputs-live-cli-sessions inputs) 2 1 2)
     (risk-band (risk-inputs-plaintext-keys inputs) 2 1 2)
     (if (> (risk-inputs-host-agent-count inputs) 0) 1 0)
     (risk-band (risk-inputs-permissive-agent-count inputs) 1 2 3)
     (risk-band (risk-inputs-permissive-config-flags inputs) 2 1 2)))

(defun plural (count singular &optional plural)
  (format nil "~d ~a" count
          (if (= count 1) singular (or plural (concatenate 'string singular "s")))))

(defun compute-risk (inputs)
  "Return (values LEVEL SCORE REASONS).  LEVEL is :low, :medium, :high or
:isolated.  ISOLATED means every detected agent runs behind a kernel boundary
and no plaintext secret key was found; ambient host credentials still count as
live tokens in the status line."
  (let* ((score (risk-score inputs))
         (all-isolated (and (> (risk-inputs-agent-count inputs) 0)
                            (= (risk-inputs-isolated-agent-count inputs)
                               (risk-inputs-agent-count inputs))
                            (= (risk-inputs-plaintext-keys inputs) 0)))
         (level (cond (all-isolated :isolated)
                      ((>= score 7) :high)
                      ((>= score 4) :medium)
                      (t :low)))
         (reasons '()))
    (if (> (risk-inputs-agent-count inputs) 0)
        (push (format nil "~a active (~a isolated, ~a on the host)"
                      (plural (risk-inputs-agent-count inputs) "agent")
                      (risk-inputs-isolated-agent-count inputs)
                      (risk-inputs-host-agent-count inputs))
              reasons)
        (push "no active coding agents or MCP servers" reasons))
    (when (> (risk-inputs-permissive-agent-count inputs) 0)
      (push (format nil "~a with unrestricted execution flags"
                    (plural (risk-inputs-permissive-agent-count inputs) "agent"))
            reasons))
    (when (> (risk-inputs-permissive-config-flags inputs) 0)
      (push (format nil "~a with permissive config flags"
                    (plural (risk-inputs-permissive-config-flags inputs) "config flag"))
            reasons))
    (when (> (risk-inputs-ssh-identities inputs) 0)
      (push (format nil "~a loaded in the SSH agent"
                    (plural (risk-inputs-ssh-identities inputs) "identity" "identities"))
            reasons))
    (when (> (risk-inputs-live-cli-sessions inputs) 0)
      (push (format nil "~a authenticated"
                    (plural (risk-inputs-live-cli-sessions inputs) "CLI session"))
            reasons))
    (when (> (risk-inputs-plaintext-keys inputs) 0)
      (push (format nil "~a visible in files or process environments"
                    (plural (risk-inputs-plaintext-keys inputs) "secret key"))
            reasons))
    (when (eq level :isolated)
      (push "every detected agent runs behind a kernel-enforced boundary" reasons))
    (when (and (= score 0) (= (risk-inputs-agent-count inputs) 0))
      (push "no ambient credential exposure detected" reasons))
    (values level score (nreverse reasons))))

(defun level-label (level)
  (case level
    (:low "LOW")
    (:medium "MEDIUM")
    (:high "HIGH")
    (:isolated "ISOLATED")
    (t "UNKNOWN")))

(defun level-rank (level)
  (case level
    (:low 0) (:medium 1) (:high 2) (:isolated 3) (t 0)))

(defun level-css (level)
  (case level
    (:low "low") (:medium "medium") (:high "high") (:isolated "isolated")
    (t "unknown")))

(defun risk-status-phrase (level)
  "The phrase used on the one-line status bar."
  (if (eq level :isolated)
      "ISOLATED"
      (format nil "~a RISK" (level-label level))))

(defun item-tier (kind status &key host-p permissive-p)
  "Risk tier for one matrix row.  Kept here so the UI never invents a tier."
  (case kind
    (:ssh-agent (if (eq status :live) (if host-p :high :medium) :low))
    (:cli (if (eq status :live) (if permissive-p :high :medium) :low))
    (:process-env (if (eq status :live) :high :low))
    (:env-file (if (eq status :live) :high :low))
    (:mcp-json (if (eq status :live) :high :low))
    (:config-flag (if (eq status :live) :high :low))
    (t :low)))
