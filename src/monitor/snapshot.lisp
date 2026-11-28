;;;; src/monitor/snapshot.lisp --- one immutable, cacheable view of the host
;;;;
;;;; build-snapshot is the only place that combines /proc, credential probes,
;;;; file scans and the risk model.  Every list is sorted before it is stored, so
;;;; two snapshots of an unchanged host serialise identically except for the
;;;; timestamp.

(in-package #:nhi-gate.monitor)

(defparameter *snapshot-schema* "nhi-gate.snapshot/v1")
(defparameter *cache-ttl* 3
  "Seconds a snapshot is reused by the HTTP UI and status command.")
(defparameter *offline-p* nil
  "When true, network identity probes (aws, wrangler) are skipped.")
(defparameter *extra-scan-roots* nil
  "Additional directories or files scanned for .env / mcp.json material.")

(defstruct snapshot
  (schema *snapshot-schema*)
  (version *version*)
  (generated-unix 0)
  (generated-iso "")
  (host '())
  (agents '())
  (credentials '())
  (exposures '())
  (risk :low)
  (score 0)
  (reasons '())
  (counts '())
  (live-token-count 0)
  (env-tag "Host")
  (scanned-files 0)
  (scan-truncated-p nil)
  (roots '())
  (offline-p nil)
  (warnings '()))

(defvar *snapshot-cache* nil)
(defvar *snapshot-cache-unix* 0)
(defvar *snapshot-lock* (sb-thread:make-mutex :name "nhi-gate snapshot cache"))

(defun distinct-secret-keys (exposures)
  (sort (remove-duplicates
         (loop for exposure in exposures
               unless (eq (exposure-kind exposure) :config-flag)
                 collect (exposure-key exposure))
         :test #'string=)
        #'string<))

(defun environment-tag (agents host)
  (let ((isolated (remove-if-not #'agent-isolated-p agents)))
    (cond
      ((null agents) (or (getf host :isolation) "Host"))
      ((= (length isolated) (length agents))
       (let ((labels (remove-duplicates
                      (mapcar (lambda (agent) (isolation-label (agent-isolation agent)))
                              isolated)
                      :test #'string=)))
         (if (= (length labels) 1) (first labels) "Mixed")))
      ((null isolated) "Host")
      (t "Mixed"))))

(defun compute-snapshot-counts (agents credentials exposures)
  (let* ((keys (distinct-secret-keys exposures))
         (ssh (ssh-identity-count credentials))
         (cli (live-cli-session-count credentials))
         (isolated (count-if #'agent-isolated-p agents))
         (permissive (count-if (lambda (agent)
                                 (and (agent-permissive-p agent)
                                      (not (agent-isolated-p agent))))
                               agents)))
    (list :agents (length agents)
          :isolated-agents isolated
          :host-agents (- (length agents) isolated)
          :permissive-agents permissive
          :ssh-identities ssh
          :live-cli-sessions cli
          :distinct-secret-keys (length keys)
          :exposure-records (length exposures)
          :config-flags (count-if (lambda (exposure)
                                    (eq (exposure-kind exposure) :config-flag))
                                  exposures)
          :live-token-count (+ ssh cli (length keys))
          :scanned-files 0)))

(defun credential-warnings (credentials)
  (loop for credential in credentials
        when (member (credential-status credential) '(:missing :error) :test #'eq)
          collect (format nil "~a: ~a" (credential-name credential)
                           (credential-detail credential))))

(defun build-snapshot (&key (offline *offline-p*) (roots *extra-scan-roots*))
  "Collect one snapshot.  A failing stage becomes a warning, never a signal."
  (let* ((warnings '())
         (host (handler-case (host-info)
                 (error (condition)
                   (push (format nil "host probe failed: ~a" condition) warnings)
                   '(:hostname "unknown" :os "Linux" :isolation "Host"))))
         (agents (handler-case (scan-agents)
                   (error (condition)
                     (push (format nil "agent scan failed: ~a" condition) warnings)
                     '())))
         (credentials (handler-case (run-credential-checks :offline offline)
                        (error (condition)
                          (push (format nil "credential probes failed: ~a" condition) warnings)
                          '())))
         (file-exposures '())
         (scanned 0)
         (truncated nil)
         (used-roots '()))
    (handler-case
        (multiple-value-bind (found files was-truncated scan-roots)
            (scan-exposures :roots roots)
          (setf file-exposures found scanned files truncated was-truncated used-roots scan-roots))
      (error (condition)
        (push (format nil "file scan failed: ~a" condition) warnings)))
    (let* ((exposures (sort (remove-duplicates
                              (append (scan-process-environment)
                                      (agent-environment-exposures agents)
                                      file-exposures)
                              :test #'equal :key #'exposure-id)
                             (lambda (a b)
                               (string< (format nil "~a~a~a~5,'0d"
                                                (exposure-kind a)
                                                (or (exposure-path a) "")
                                                (exposure-key a)
                                                (exposure-line a))
                                        (format nil "~a~a~a~5,'0d"
                                                (exposure-kind b)
                                                (or (exposure-path b) "")
                                                (exposure-key b)
                                                (exposure-line b))))))
           (counts (compute-snapshot-counts agents credentials exposures))
           (inputs (make-risk-inputs
                    :agent-count (getf counts :agents)
                    :isolated-agent-count (getf counts :isolated-agents)
                    :host-agent-count (getf counts :host-agents)
                    :permissive-agent-count (getf counts :permissive-agents)
                    :permissive-config-flags (getf counts :config-flags)
                    :ssh-identities (getf counts :ssh-identities)
                    :live-cli-sessions (getf counts :live-cli-sessions)
                    :plaintext-keys (getf counts :distinct-secret-keys))))
      (multiple-value-bind (risk score reasons) (compute-risk inputs)
        (when truncated
          (push (format nil "file scan stopped at ~d files" scanned) warnings))
        (when offline
          (push "network identity probes are disabled (--offline)" warnings))
        (dolist (warning (credential-warnings credentials))
          (push warning warnings))
        (setf (getf counts :scanned-files) scanned)
        (make-snapshot
         :generated-unix (now-unix)
         :generated-iso (iso-utc (now-unix))
         :host host
         :agents (sort agents #'< :key #'agent-pid)
         :credentials credentials
         :exposures exposures
         :risk risk
         :score score
         :reasons reasons
         :counts counts
         :live-token-count (getf counts :live-token-count)
         :env-tag (environment-tag agents host)
         :scanned-files scanned
         :scan-truncated-p truncated
         :roots used-roots
         :offline-p offline
         :warnings (sort (remove-duplicates warnings :test #'string=) #'string<))))))

(defun current-snapshot (&key force)
  "Return a cached snapshot no older than *CACHE-TTL* seconds."
  (sb-thread:with-mutex (*snapshot-lock*)
    (if (and (not force)
             *snapshot-cache*
             (< (- (now-unix) *snapshot-cache-unix*) *cache-ttl*)
             (eq (snapshot-offline-p *snapshot-cache*) *offline-p*))
        *snapshot-cache*
        (let ((snapshot (build-snapshot)))
          (setf *snapshot-cache* snapshot
                *snapshot-cache-unix* (now-unix))
          snapshot))))

(defun invalidate-snapshot ()
  (sb-thread:with-mutex (*snapshot-lock*)
    (setf *snapshot-cache* nil
          *snapshot-cache-unix* 0))
  nil)

;;; ---------------------------------------------------------------------------
;;; JSON
;;; ---------------------------------------------------------------------------

(defun agent-json (agent)
  (jobj "pid" (agent-pid agent)
        "ppid" (agent-ppid agent)
        "uid" (agent-uid agent)
        "kind" (agent-kind agent)
        "server" (or (agent-server agent) :null)
        "label" (agent-label agent)
        "command" (agent-command-line agent :limit 500)
        "cwd" (or (agent-cwd agent) :null)
        "isolation" (string-downcase (symbol-name (agent-isolation agent)))
        "isolation_detail" (agent-isolation-detail agent)
        "isolated" (if (agent-isolated-p agent) :true :false)
        "permissive" (if (agent-permissive-p agent) :true :false)
        "flags" (jarr (mapcar #'identity (agent-flags agent)))
        "env_secret_keys" (jarr (mapcar #'identity (agent-env-secret-keys agent)))))

(defun identity-json (identity)
  (jobj "bits" (getf identity :bits)
        "type" (getf identity :type)
        "fingerprint" (getf identity :fingerprint)
        "comment" (getf identity :comment)))

(defun host-json (host)
  (jobj "hostname" (or (getf host :hostname) "")
        "os" (or (getf host :os) "")
        "kernel" (or (getf host :kernel) "")
        "pid1" (or (getf host :pid1) "")
        "container" (if (getf host :container-p) :true :false)
        "isolation" (or (getf host :isolation) "Host")))

(defun credential-json (credential)
  (jobj "id" (credential-id credential)
        "name" (credential-name credential)
        "kind" (string-downcase (symbol-name (credential-kind credential)))
        "status" (string-downcase (symbol-name (credential-status credential)))
        "detail" (credential-detail credential)
        "count" (credential-count credential)
        "command" (credential-command credential)
        "duration_ms" (credential-duration-ms credential)
        "hosts" (jarr (loop for host in (credential-hosts credential)
                            collect (jobj "account" (or (getf host :account) "")
                                          "host" (or (getf host :host) "")
                                          "scopes" (or (getf host :scopes) ""))))
        "identities" (jarr (mapcar #'identity-json (credential-identities credential)))))

(defun exposure-json (exposure)
  (jobj "kind" (string-downcase (symbol-name (exposure-kind exposure)))
        "key" (exposure-key exposure)
        "path" (or (exposure-path exposure) :null)
        "line" (exposure-line exposure)
        "origin" (exposure-origin exposure)
        "example" (if (exposure-example-p exposure) :true :false)))

(defun counts-json (counts)
  (jobj "agents" (getf counts :agents)
        "isolated_agents" (getf counts :isolated-agents)
        "host_agents" (getf counts :host-agents)
        "permissive_agents" (getf counts :permissive-agents)
        "ssh_identities" (getf counts :ssh-identities)
        "live_cli_sessions" (getf counts :live-cli-sessions)
        "distinct_secret_keys" (getf counts :distinct-secret-keys)
        "exposure_records" (getf counts :exposure-records)
        "config_flags" (getf counts :config-flags)
        "live_token_count" (getf counts :live-token-count)
        "scanned_files" (getf counts :scanned-files)))

(defun snapshot-json (snapshot)
  (json-encode
   (jobj "schema" (snapshot-schema snapshot)
         "version" (snapshot-version snapshot)
         "generated" (snapshot-generated-iso snapshot)
         "offline" (if (snapshot-offline-p snapshot) :true :false)
         "host" (host-json (snapshot-host snapshot))
         "risk" (jobj "level" (string-downcase (symbol-name (snapshot-risk snapshot)))
                      "label" (level-label (snapshot-risk snapshot))
                      "score" (snapshot-score snapshot)
                      "reasons" (jarr (mapcar #'identity (snapshot-reasons snapshot))))
         "counts" (counts-json (snapshot-counts snapshot))
         "status_bar" (status-line snapshot)
         "environment" (snapshot-env-tag snapshot)
         "agents" (jarr (mapcar #'agent-json (snapshot-agents snapshot)))
         "credentials" (jarr (mapcar #'credential-json (snapshot-credentials snapshot)))
         "exposures" (jarr (mapcar #'exposure-json (snapshot-exposures snapshot)))
         "scan" (jobj "files" (snapshot-scanned-files snapshot)
                      "truncated" (if (snapshot-scan-truncated-p snapshot) :true :false)
                      "roots" (jarr (mapcar #'identity (snapshot-roots snapshot))))
         "warnings" (jarr (mapcar #'identity (snapshot-warnings snapshot))))))

;;; ---------------------------------------------------------------------------
;;; Text report
;;; ---------------------------------------------------------------------------

(defun snapshot-report (snapshot)
  (with-output-to-string (out)
    (format out "NHI GATE ~a  ~a~%" (snapshot-version snapshot) (snapshot-generated-iso snapshot))
    (format out "Risk: ~a (score ~d)  |  ~a  |  ~a~%"
            (level-label (snapshot-risk snapshot))
            (snapshot-score snapshot)
            (snapshot-env-tag snapshot)
            (status-line snapshot))
    (format out "~%Reasons~%")
    (dolist (reason (snapshot-reasons snapshot))
      (format out "  - ~a~%" reason))
    (format out "~%Host~%  ~a  (~a, kernel ~a, pid1 ~a)~%"
            (getf (snapshot-host snapshot) :hostname)
            (getf (snapshot-host snapshot) :os)
            (getf (snapshot-host snapshot) :kernel)
            (getf (snapshot-host snapshot) :pid1))
    (format out "~%Agents (~d)~%" (length (snapshot-agents snapshot)))
    (if (null (snapshot-agents snapshot))
        (format out "  none detected~%")
        (dolist (agent (snapshot-agents snapshot))
          (format out "  ~7d  ~14a  ~12a  ~@[flags: ~{~a~^,~}~]~%"
                  (agent-pid agent)
                  (truncate-string (agent-label agent) 14)
                  (isolation-label (agent-isolation agent))
                  (agent-flags agent))
          (format out "           ~a~%" (agent-command-line agent :limit 180))))
    (format out "~%Credentials~%")
    (dolist (credential (snapshot-credentials snapshot))
      (format out "  ~20a  ~14a  ~a~%"
              (credential-name credential)
              (string-downcase (symbol-name (credential-status credential)))
              (credential-detail credential)))
    (format out "~%Exposure (~d distinct keys, ~d records)~%"
            (getf (snapshot-counts snapshot) :distinct-secret-keys)
            (length (snapshot-exposures snapshot)))
    (if (null (snapshot-exposures snapshot))
        (format out "  none detected~%")
        (dolist (exposure (snapshot-exposures snapshot))
          (format out "  ~12a  ~34a  ~a~%"
                  (string-downcase (symbol-name (exposure-kind exposure)))
                  (exposure-key exposure)
                  (exposure-line-label exposure))))
    (format out "~%Scan~%  ~d files from ~d roots~@[ (truncated)~]~%"
            (snapshot-scanned-files snapshot)
            (length (snapshot-roots snapshot))
            (snapshot-scan-truncated-p snapshot))
    (dolist (root (snapshot-roots snapshot))
      (format out "    ~a~%" root))
    (when (snapshot-warnings snapshot)
      (format out "~%Warnings~%")
      (dolist (warning (snapshot-warnings snapshot))
        (format out "  - ~a~%" warning)))))
