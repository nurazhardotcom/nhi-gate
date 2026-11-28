;;;; src/monitor/packages.lisp --- packages for the local NHI blast-radius monitor
;;;;
;;;; The monitor is deliberately separate from the legacy gateway package
;;;; (NHI-GATE, nickname NHI) that lives in src/package.lisp, so both ASDF
;;;; systems can be loaded in one image without a package collision.

(defpackage #:nhi-gate.monitor
  (:use #:cl)
  (:nicknames #:nhig)
  (:export
   ;; entry point and version
   #:main
   #:*version*
   #:program-args
   ;; snapshot construction
   #:build-snapshot
   #:current-snapshot
   #:invalidate-snapshot
   #:snapshot
   #:snapshot-p
   #:snapshot-risk
   #:snapshot-score
   #:snapshot-reasons
   #:snapshot-agents
   #:snapshot-credentials
   #:snapshot-exposures
   #:snapshot-generated-iso
   #:snapshot-live-token-count
   #:snapshot-json
   #:snapshot-report
   #:status-line
   ;; risk model
   #:risk-inputs
   #:make-risk-inputs
   #:compute-risk
   #:risk-level
   #:level-label
   #:level-rank
   ;; isolation and process inspection
   #:scan-agents
   #:agent
   #:agent-pid
   #:agent-kind
   #:agent-permissive-p
   #:agent-isolated-p
   #:agent-isolation
   #:isolation-label
   #:host-info
   ;; isolation / containment
   #:clear-ssh-identities
   #:kill-agent
   #:run-sandbox
   #:sandbox-presets
   #:project-root
   ;; HTTP / HTMX
   #:serve
   #:start-server
   #:stop-server
   ;; parsing surface used by tests and extensions
   #:secret-key-p
   #:parse-env-text
   #:scan-mcp-text
   #:scan-process-environment
   #:parse-ssh-add-list
   #:parse-gh-auth-status
   #:parse-gcloud-accounts
   #:parse-aws-account
   #:parse-wrangler-whoami
   #:classify-argv
   #:permissive-flags
   #:protocol-isolation
   #:run-bounded
   #:run-result
   #:proc-result-exit
   #:proc-result-stdout
   #:proc-result-timed-out-p
   #:proc-result-error
   #:json-encode
   #:jobj
   #:jarr
   #:split-string
   #:trim
   #:contains-p
   #:escape-html
   #:iso-utc
   #:read-file-string
   #:directory-entry-names
   #:walk-files))

(defpackage #:nhi-gate.monitor.tests
  (:use #:cl)
  (:export #:run-suite))
