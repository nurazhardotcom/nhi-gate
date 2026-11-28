;;;; test/monitor-suite.lisp --- deterministic tests for nhi-gate
;;;;
;;;; A tiny built-in harness keeps the project dependency-free.  Pure fixtures
;;;; cover the parsers, the risk table and the routing; one live test starts the
;;;; loopback listener on an ephemeral port.

(eval-when (:compile-toplevel :load-toplevel :execute)
  (require :sb-posix)
  (require :sb-bsd-sockets))

(in-package #:nhi-gate.monitor.tests)

(defvar *pass* 0)
(defvar *fail* 0)
(defvar *failures* '())

(defun record-check (value label)
  (if value
      (incf *pass*)
      (progn (incf *fail*) (push label *failures*)))
  value)

(defmacro is (form &optional label)
  `(record-check ,form (or ,label ',form)))

(defmacro is-equal (expected actual &optional label)
  `(let ((expected-value ,expected)
         (actual-value ,actual))
     (record-check (equal expected-value actual-value)
                   (list (or ,label ',expected) expected-value actual-value))))

(defvar *tests* '())

(defmacro deftest (name &body body)
  `(progn
     (defun ,name () ,@body)
     (pushnew ',name *tests*)))

(defun run-suite (&key verbose)
  (declare (ignore verbose))
  (let ((*pass* 0) (*fail* 0) (*failures* '()))
    (dolist (test (reverse *tests*))
      (handler-case (funcall test)
        (error (condition)
          (incf *fail*)
          (push (list (string test) (princ-to-string condition)) *failures*))))
    (format t "~&nhi-gate tests: ~d checks, ~d failure~:p~%" *pass* *fail*)
    (dolist (failure (reverse *failures*))
      (format t "FAIL ~a~@[: ~a~]~%" (first failure) (second failure)))
    (zerop *fail*)))

;;; ---------------------------------------------------------------------------
;;; Fixtures
;;; ---------------------------------------------------------------------------

(defun fixture-snapshot ()
  (nhig::make-snapshot
   :generated-unix 0
   :generated-iso "2026-01-01T00:00:00Z"
   :host '(:hostname "fixture" :os "Test" :kernel "0" :pid1 "systemd"
           :container-p nil :isolation "Host")
   :agents (list (nhig::make-agent
                  :pid 4242 :ppid 1 :comm "claude" :kind "claude"
                  :argv '("claude" "--yolo") :cwd "/tmp"
                  :isolation :host :isolated-p nil
                  :flags '("--yolo") :permissive-p t))
   :credentials (list (nhig::make-credential
                       :id "ssh-agent" :name "SSH agent" :kind :ssh-agent
                       :status :live :detail "2 identities" :count 2
                       :command "ssh-add -l")
                      (nhig::make-credential
                       :id "gh" :name "GitHub CLI" :kind :cli
                       :status :live :detail "github.com as fixture" :count 1
                       :command "gh auth status"))
   :exposures (list (nhig::make-exposure
                      :path "/tmp/.env" :key "GITHUB_TOKEN" :kind :env-file
                      :line 1 :origin "/tmp/.env"))
   :risk :high :score 9 :reasons '("fixture reason")
   :counts (list :agents 1 :isolated-agents 0 :host-agents 1
                 :permissive-agents 1 :ssh-identities 2 :live-cli-sessions 1
                 :distinct-secret-keys 1 :exposure-records 1 :config-flags 0
                 :live-token-count 4 :scanned-files 1)
   :live-token-count 4 :env-tag "Host" :scanned-files 1 :roots '("/tmp")))

(defmacro with-fixture-cache (&body body)
  `(let ((nhig::*snapshot-cache* (fixture-snapshot))
         (nhig::*snapshot-cache-unix* (nhig::now-unix))
         (nhig::*cache-ttl* 3600)
         (nhig::*offline-p* nil))
     ,@body))

(defun temp-directory (tag)
  (let ((dir (format nil "/tmp/nhi-gate-test-~d-~a" (sb-posix:getpid) tag)))
    (ensure-directories-exist (concatenate 'string dir "/"))
    dir))

(defun remove-directory (dir)
  (ignore-errors
    (uiop:delete-directory-tree (pathname dir) :validate t :if-does-not-exist :ignore)))

;;; ---------------------------------------------------------------------------
;;; Utilities
;;; ---------------------------------------------------------------------------

(deftest util-checks
  (is-equal '("a" "b" "c") (nhig:split-string "a|b|c" #\|))
  (is-equal "a-b-c" (nhig::replace-all "|" "-" "a|b|c"))
  (is-equal "x y" (nhig:trim "  x y  "))
  (is-equal "&lt;a&gt;&amp;&quot;&#39;" (nhig:escape-html "<a>&\"'"))
  (let ((json (nhig:json-encode (nhig:jobj "a" "x\"y\\z" "b" (nhig:jarr 1 :true)))))
    (is (nhig:contains-p "\\\"y" json))
    (is (nhig:contains-p "\\" json)))
  (is (member ".gitignore" (nhig:directory-entry-names ".") :test #'string=))
  (is (nhig::regular-file-p "/usr/bin/sh"))
  (is (not (nhig::regular-file-p "/no/such/file")))
  (is (nhig:contains-p "ok" (nhig::first-line "ok\nsecond"))))

(deftest secret-predicates
  (dolist (key '("GITHUB_TOKEN" "ANTHROPIC_API_KEY" "AWS_SECRET_ACCESS_KEY"
                 "DATABASE_URL" "PGPASSWORD" "CLIENT_SECRET" "AUTH"))
    (is (nhig:secret-key-p key) key))
  (dolist (key '("SSH_AUTH_SOCK" "PUBLIC_KEY" "AWS_PROFILE" "PATH" "MONKEY" "KEY_ID"))
    (is (not (nhig:secret-key-p key)) key))
  (dolist (value '("${GITHUB_TOKEN}" "Bearer ${TOKEN}" "changeme" "****" "<token>" ""))
    (is (nhig::placeholder-value-p value) value))
  (is (not (nhig::placeholder-value-p "ghp_realsecret123"))))

(deftest env-scan
  (let* ((text (format nil "# comment~%GITHUB_TOKEN=ghp_marker_123~%EMPTY_TOKEN=~%PLACEHOLDER=${KEY}~%DATABASE_URL=postgres://u:p@h/db~%AWS_PROFILE=default~%"))
         (findings (nhig:parse-env-text text "/tmp/.env")))
    (is-equal 2 (length findings))
    (is (find "GITHUB_TOKEN" findings :key #'nhig::exposure-key :test #'string=))
    (is (find "DATABASE_URL" findings :key #'nhig::exposure-key :test #'string=))
    (is (not (nhig:contains-p "ghp_marker_123" (format nil "~s" findings))))
    (is (not (find "AWS_PROFILE" findings :key #'nhig::exposure-key :test #'string=)))))

(deftest mcp-scan
  (let* ((text (format nil "{\"mcpServers\":{\"gh\":{\"args\":[\"-y\",\"--dangerously-skip-permissions\"],\"env\":{\"GITHUB_PERSONAL_ACCESS_TOKEN\":\"ghp_marker_456\",\"EMPTY\":\"\"},\"headers\":{\"Authorization\":\"Bearer ghp_marker_456\"}}},\"autoApprove\":true,\"permissionMode\":\"bypassPermissions\"}"))
         (findings (nhig:scan-mcp-text text "/tmp/mcp.json")))
    (is (find "GITHUB_PERSONAL_ACCESS_TOKEN" findings :key #'nhig::exposure-key :test #'string=))
    (is (find "AUTHORIZATION" findings :key #'nhig::exposure-key :test #'string=))
    (is (find "--dangerously-skip-permissions" findings :key #'nhig::exposure-key :test #'string=))
    (is (find "autoApprove=true" findings :key #'nhig::exposure-key :test #'string=))
    (is (find "permissionMode=bypassPermissions" findings :key #'nhig::exposure-key :test #'string=))
    (is (not (nhig:contains-p "ghp_marker_456" (format nil "~s" findings))))))

;;; ---------------------------------------------------------------------------
;;; Credential parsers
;;; ---------------------------------------------------------------------------

(deftest ssh-probe-parser
  (multiple-value-bind (status count identities detail)
      (nhig:parse-ssh-add-list
       (format nil "2048 SHA256:abc user@host (RSA)~%256 SHA256:def work (ED25519)~%")
       :exit 0)
    (is (eq status :live))
    (is-equal 2 count)
    (is-equal 2 (length identities))
    (is (nhig:contains-p "2 identities" detail)))
  (multiple-value-bind (status count) (nhig:parse-ssh-add-list "The agent has no identities." :exit 1)
    (is (eq status :no-identities))
    (is-equal 0 count))
  (is (eq (nhig:parse-ssh-add-list "Could not open a connection to your authentication agent." :exit 2)
          :no-agent))
  (is (eq (nhig:parse-ssh-add-list "slow" :exit nil :timed-out-p t) :error)))

(deftest cli-probe-parsers
  (multiple-value-bind (status hosts scopes detail)
      (nhig:parse-gh-auth-status
       (format nil "github.com~%  ✓ Logged in to github.com account octocat (keyring)~%  - Active account: true~%  - Token scopes: 'repo', 'workflow'~%")
       :exit 0)
    (is (eq status :live))
    (is-equal "octocat" (getf (first hosts) :account))
    (is (nhig:contains-p "repo" scopes))
    (is (nhig:contains-p "octocat" detail)))
  (is (eq (nhig:parse-gh-auth-status "You are not logged into any GitHub hosts." :exit 1) :absent))
  (multiple-value-bind (status accounts) (nhig:parse-gcloud-accounts (format nil "WARNING: x~%me@example.com~%") :exit 0)
    (is (eq status :live))
    (is-equal 1 (length accounts)))
  (is (eq (nhig:parse-gcloud-accounts "No credentialed accounts." :exit 1) :absent))
  (multiple-value-bind (status account) (nhig:parse-aws-account "123456789012" :exit 0)
    (is (eq status :live)) (is-equal "123456789012" account))
  (is (eq (nhig:parse-aws-account "Unable to locate credentials." :exit 255) :absent))
  (multiple-value-bind (status email detail)
      (nhig:parse-wrangler-whoami "You are logged in with an OAuth Token, associated with the email alice@example.com!" :exit 0)
    (is (eq status :live))
    (is-equal "alice@example.com" email)
    (is (nhig:contains-p "a***@example.com" detail)))
  (is (eq (nhig:parse-wrangler-whoami "You are not authenticated." :exit 1) :absent)))

;;; ---------------------------------------------------------------------------
;;; Process classification
;;; ---------------------------------------------------------------------------

(deftest agent-classification
  (multiple-value-bind (kind server helper) (nhig:classify-argv '("claude" "--dangerously-skip-permissions"))
    (is-equal "claude" kind) (is (null server)) (is (not helper)))
  (multiple-value-bind (kind server) (nhig:classify-argv '("kanzo" "mcp" "--home" "/x"))
    (is-equal "mcp" kind) (is-equal "kanzo" server))
  (multiple-value-bind (kind server) (nhig:classify-argv '("node" "/home/x/rea" "mcp"))
    (is-equal "mcp" kind) (is-equal "rea" server))
  (multiple-value-bind (kind server)
      (nhig:classify-argv '("npx" "-y" "@modelcontextprotocol/server-github"))
    (is-equal "mcp" kind) (is-equal "server-github" server))
  (multiple-value-bind (kind) (nhig:classify-argv '("node" "/home/x/.opencode/bin/opencode"))
    (is-equal "opencode" kind))
  (multiple-value-bind (kind server helper) (nhig:classify-argv '("antigravity" "--type=renderer" "--no-sandbox"))
    (is-equal "antigravity" kind) (is (null server)) (is helper))
  (is (member "--dangerously-skip-permissions"
              (nhig:permissive-flags '("claude" "--dangerously-skip-permissions"))
              :test #'string=))
  (is (member "--permission-mode=bypassPermissions"
              (nhig:permissive-flags '("claude" "--permission-mode" "bypassPermissions"))
              :test #'string=))
  (is (member "--allowedtools=all"
              (nhig:permissive-flags '("x" "--allowedTools" "*"))
              :test #'string=)))

(deftest isolation-checks
  (is (member (nth-value 0 (nhig:protocol-isolation (sb-posix:getpid)))
              '(:host :namespace :container)
              :test #'eq))
  (let ((dir (temp-directory "worktree")))
    (unwind-protect
         (progn
           (nhig::write-text-file (nhig::path-join dir ".git") "gitdir: /tmp/example")
           (is (nhig::worktree-p dir)))
      (remove-directory dir))))

;;; ---------------------------------------------------------------------------
;;; Risk and status
;;; ---------------------------------------------------------------------------

(deftest risk-model
  (multiple-value-bind (level score) (nhig:compute-risk (nhig:make-risk-inputs))
    (is (eq level :low)) (is-equal 0 score))
  (multiple-value-bind (level) (nhig:compute-risk
                                 (nhig:make-risk-inputs
                                  :agent-count 1 :isolated-agent-count 1))
    (is (eq level :isolated)))
  (multiple-value-bind (level) (nhig:compute-risk
                                 (nhig:make-risk-inputs
                                  :agent-count 1 :host-agent-count 1
                                  :permissive-agent-count 1 :ssh-identities 2))
    (is (eq level :medium)))
  (multiple-value-bind (level) (nhig:compute-risk
                                 (nhig:make-risk-inputs
                                  :permissive-config-flags 3 :ssh-identities 2))
    (is (eq level :medium)))
  (multiple-value-bind (level) (nhig:compute-risk
                                 (nhig:make-risk-inputs
                                  :agent-count 1 :host-agent-count 1
                                  :permissive-agent-count 1 :ssh-identities 3
                                  :live-cli-sessions 2 :plaintext-keys 3))
    (is (eq level :high))))

(deftest status-line-contract
  (is-equal "[NHI: HIGH RISK | 3 Tokens Live | Host | 2 agents, 1 permissive]"
            (nhig::render-status-line :high 3 "Host" :agent-count 2 :permissive-count 1))
  (is-equal "[NHI: LOW RISK | 0 Tokens Live | Host]"
            (nhig::render-status-line :low 0 "Host" :minimal t))
  (is-equal "[NHI: ISOLATED | 1 Token Live | bwrap | 1 agent, 0 permissive]"
            (nhig::render-status-line :isolated 1 "bwrap" :agent-count 1 :permissive-count 0)))

(deftest snapshot-fixture
  (let* ((snapshot (fixture-snapshot))
         (json (nhig:snapshot-json snapshot))
         (report (nhig:snapshot-report snapshot)))
    (is (nhig:contains-p "\"schema\":\"nhi-gate.snapshot/v1\"" json))
    (is (nhig:contains-p "\"level\":\"high\"" json))
    (is (nhig:contains-p "GITHUB_TOKEN" json))
    (is (nhig:contains-p "Risk: HIGH" report))
    (is-equal "[NHI: HIGH RISK | 4 Tokens Live | Host | 1 agent, 1 permissive]"
              (nhig:status-line snapshot))))

;;; ---------------------------------------------------------------------------
;;; HTTP
;;; ---------------------------------------------------------------------------

(defun http-get-body (port path)
  (let ((socket (make-instance 'sb-bsd-sockets:inet-socket :type :stream :protocol :tcp)))
    (unwind-protect
         (progn
           (sb-bsd-sockets:socket-connect socket
                                           (sb-bsd-sockets:make-inet-address "127.0.0.1")
                                           port)
           (let ((stream (sb-bsd-sockets:socket-make-stream
                          socket :input t :output t :element-type 'character
                                 :external-format :utf-8 :buffering :full :timeout 5)))
             (format stream "GET ~a HTTP/1.1~C~CHost: 127.0.0.1~C~CConnection: close~C~C~C~C"
                     path #\Return #\Linefeed #\Return #\Linefeed
                     #\Return #\Linefeed #\Return #\Linefeed)
             (force-output stream)
             (loop for line = (read-line stream nil nil)
                   while (and line
                              (not (string= (string-right-trim '(#\Return) line) ""))))
             (with-output-to-string (out)
               (loop for line = (read-line stream nil nil)
                     while line
                     do (write-line line out)))))
      (ignore-errors (sb-bsd-sockets:socket-close socket)))))

(deftest http-routing
  (with-fixture-cache
    (flet ((route (method path &key body query)
             (nhig::route-request
              (nhig::make-http-request :method method :path path :target path
                                        :body (or body "") :query query))))
      (let ((response (route "GET" "/")))
        (is-equal 200 (nhig::http-response-status response))
        (is (nhig:contains-p "id=\"summary\"" (nhig::http-response-body response)))
        (is (nhig:contains-p "hx-post=\"/actions/clear-ssh\"" (nhig::http-response-body response))))
      (let ((response (route "GET" "/api/status")))
        (is (nhig:contains-p "[NHI: HIGH RISK | 4 Tokens Live | Host" (nhig::http-response-body response))))
      (let ((response (route "GET" "/api/snapshot")))
        (is (nhig:contains-p "\"level\":\"high\"" (nhig::http-response-body response)))
        (is (nhig:contains-p "GITHUB_TOKEN" (nhig::http-response-body response))))
      (is-equal 404 (nhig::http-response-status (route "GET" "/nope")))
      (is-equal 405 (nhig::http-response-status (route "GET" "/actions/kill")))
      (let ((response (route "POST" "/actions/kill" :body "pid=999999")))
        (is-equal 400 (nhig::http-response-status response))
        (is (nhig:contains-p "Confirmation required" (nhig::http-response-body response))))
      (let ((response (route "POST" "/actions/kill" :body "pid=999999&confirm=yes")))
        (is-equal 200 (nhig::http-response-status response))
        (is (nhig:contains-p "not in the current agent list" (nhig::http-response-body response)))
        (is-equal "nhiRefresh"
                  (cdr (assoc "HX-Trigger" (nhig::http-response-headers response)
                               :test #'string=)))))))

(deftest http-server
  (let ((server (nhig:start-server :port 0 :background t)))
    (unwind-protect
         (multiple-value-bind (address port) (sb-bsd-sockets:socket-name (nhig::server-socket server))
           (is (equalp address #(127 0 0 1)))
           (is (nhig:contains-p "\"ok\":true" (http-get-body port "/api/health")))
           (is (> (length (http-get-body port "/static/htmx.min.js")) 10000)))
      (nhig:stop-server server))))

;;; ---------------------------------------------------------------------------
;;; Containment
;;; ---------------------------------------------------------------------------

(deftest sandbox-runner
  (is (nhig::regular-file-p (nhig::sandbox-script)))
  (let ((dry (nhig::run-bounded
              (list "sh" (nhig::sandbox-script) "--dry-run" "--" "/bin/echo" "hi")
              :timeout 5 :directory (nhig::project-root))))
    (is-equal 0 (nhig::proc-result-exit dry))
    (is (nhig:contains-p "--unshare-pid" (nhig::proc-result-stdout dry)))
    (is (nhig:contains-p "--clearenv" (nhig::proc-result-stdout dry)))
    (is (not (nhig:contains-p "0.0.0.0" (nhig::proc-result-stdout dry)))))
  (let ((result (nhig:run-sandbox "identity")))
    (if (nhig::executable-path "bwrap")
        (progn
          (is (getf result :ok))
          (is (nhig:contains-p "HOME=" (getf result :stdout)))
          (is (not (nhig:contains-p "SSH_AUTH_SOCK=" (getf result :stdout)))))
        (is (not (getf result :ok))))))

(deftest containment-guards
  (is (not (getf (nhig:kill-agent 1) :ok)))
  (is (not (getf (nhig:run-sandbox "nope") :ok)))
  (with-fixture-cache
    (let ((result (nhig:kill-agent 999999)))
      (is (not (getf result :ok)))
      (is (nhig:contains-p "not in the current agent list" (getf result :message))))))

(deftest ssh-clear-without-agent
  (let ((saved (sb-posix:getenv "SSH_AUTH_SOCK")))
    (unwind-protect
         (progn
           (sb-posix:unsetenv "SSH_AUTH_SOCK")
           (let ((result (nhig:clear-ssh-identities)))
             (is (not (getf result :ok)))
             (is (nhig:contains-p "unavailable" (getf result :message)))))
      (when saved (sb-posix:setenv "SSH_AUTH_SOCK" saved 1)))))

;;; ---------------------------------------------------------------------------
;;; No secret value leaves the snapshot
;;; ---------------------------------------------------------------------------

(deftest secret-values-never-leak
  (let ((dir (temp-directory "leak")))
    (unwind-protect
         (progn
           (nhig::write-text-file
            (nhig::path-join dir ".env")
            (format nil "GITHUB_TOKEN=ghp_marker_123456~%EMPTY_TOKEN=~%"))
           (nhig::write-text-file
            (nhig::path-join dir "mcp.json")
            "{\"env\":{\"OPENAI_API_KEY\":\"sk-marker-123456\"}}")
           (let* ((snapshot (nhig:build-snapshot :offline t :roots (list dir)))
                  (json (nhig:snapshot-json snapshot))
                  (report (nhig:snapshot-report snapshot)))
             (is (nhig:contains-p "GITHUB_TOKEN" json))
             (is (nhig:contains-p "OPENAI_API_KEY" json))
             (is (not (nhig:contains-p "ghp_marker_123456" json)))
             (is (not (nhig:contains-p "sk-marker-123456" report)))))
      (remove-directory dir))))
