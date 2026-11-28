;;;; src/monitor/creds.lisp --- live credential state without secret values
;;;;
;;;; Each probe runs with a hard timeout and a non-interactive environment.
;;;; Parsers only keep account names, scopes, counts and masked e-mail addresses:
;;;; no token, cookie or key material enters a CREDENTIAL struct.

(in-package #:nhi-gate.monitor)

(defstruct credential
  (id "")
  (name "")
  (kind :cli)                    ; :ssh-agent or :cli
  (status :unchecked)            ; :live :absent :no-identities :no-agent :missing :skipped :error
  (detail "")
  (count 0)
  (identities '())               ; SSH: (:bits :type :fingerprint :comment)
  (hosts '())                    ; gh: (:host :account :active-p :scopes)
  (command "")
  (duration-ms 0)
  (offline-p nil))

(defparameter *non-interactive-env*
  '(("NO_COLOR" . "1") ("CLICOLOR" . "0") ("TERM" . "dumb")
    ("GIT_TERMINAL_PROMPT" . "0") ("PAGER" . "cat"))
  "Environment overrides applied to every probe.")

(defun probe-environment (&rest extra)
  (environment-with (append extra *non-interactive-env*)))

(defun credential-live-p (credential)
  (eq (credential-status credential) :live))

(defun credential-error-p (credential)
  (member (credential-status credential) '(:error :missing) :test #'eq))

(defun masked-email (email)
  (let ((at (position #\@ email)))
    (if (and at (> at 1))
        (format nil "~a***~a" (subseq email 0 1) (subseq email at))
        email)))

(defun extract-email (text)
  (let ((at (position #\@ text)))
    (when at
      (let ((start at)
            (end (1+ at)))
        (loop while (and (> start 0)
                         (member (char text (1- start))
                                 '(#\a #\b #\c #\d #\e #\f #\g #\h #\i #\j #\k #\l #\m
                                   #\n #\o #\p #\q #\r #\s #\t #\u #\v #\w #\x #\y #\z
                                   #\. #\- #\_ #\+ #\0 #\1 #\2 #\3 #\4 #\5 #\6 #\7 #\8 #\9)
                                 :test #'char-equal))
              do (decf start))
        (loop while (and (< end (length text))
                         (member (char text end)
                                 '(#\. #\- #\a #\b #\c #\d #\e #\f #\g #\h #\i #\j #\k
                                   #\l #\m #\n #\o #\p #\q #\r #\s #\t #\u #\v #\w #\x
                                   #\y #\z #\0 #\1 #\2 #\3 #\4 #\5 #\6 #\7 #\8 #\9)
                                 :test #'char-equal))
              do (incf end))
        (subseq text start end)))))

(defun result-status (result)
  (cond ((proc-result-timed-out-p result) :timeout)
        ((proc-result-error result) :error)
        (t :ran)))

;;; ---------------------------------------------------------------------------
;;; SSH agent
;;; ---------------------------------------------------------------------------

(defun parse-ssh-add-list (text &key (exit 0) (timed-out-p nil) (error nil))
  "Parse ssh-add -l.  Returns (values STATUS COUNT IDENTITIES DETAIL)."
  (let ((lines (remove-if #'blankp (split-lines (or text "")))))
    (cond
      (timed-out-p (values :error 0 nil "ssh-add -l timed out"))
      (error (values :error 0 nil "ssh-add could not run"))
      ((eql exit 0)
       (let ((identities
               (loop for line in lines
                     for tokens = (split-whitespace line)
                     when (>= (length tokens) 2)
                       collect (let* ((bits (parse-number (first tokens) 0))
                                      (fingerprint (second tokens))
                                      (paren (position #\( line :from-end t))
                                      (type (if paren
                                                (string-right-trim ")" (subseq line (1+ paren)))
                                                "unknown"))
                                      (comment (if paren
                                                   (trim (subseq line 0 paren))
                                                   line)))
                                 (list :bits bits :fingerprint fingerprint
                                       :type type :comment comment)))))
         (values (if identities :live :no-identities)
                 (length identities) identities
                 (if identities
                     (format nil "~a loaded" (plural (length identities) "identity" "identities"))
                     "no identities"))))
      ((and (eql exit 1) (or (find-ci "no identities" (or text ""))
                              (find-ci "has no identities" (or text ""))))
       (values :no-identities 0 nil "no identities"))
      ((eql exit 2)
       (values :no-agent 0 nil "no authentication agent"))
      ((find-ci "could not open a connection" (or text ""))
       (values :no-agent 0 nil "no authentication agent"))
      (t (values :absent 0 nil (first-line (or text "ssh-add exited with an error")))))))

(defun check-ssh-agent ()
  (let ((socket (getenv "SSH_AUTH_SOCK")))
    (if (null socket)
        (make-credential :id "ssh-agent" :name "SSH agent" :kind :ssh-agent
                         :status :no-agent :detail "SSH_AUTH_SOCK is unset"
                         :command "ssh-add -l")
        (let ((result (run-bounded '("ssh-add" "-l") :timeout 2
                                   :environment (probe-environment))))
          (multiple-value-bind (status count identities detail)
              (parse-ssh-add-list (proc-result-stdout result)
                                  :exit (or (proc-result-exit result) -1)
                                  :timed-out-p (proc-result-timed-out-p result)
                                  :error (proc-result-error result))
            (make-credential :id "ssh-agent" :name "SSH agent" :kind :ssh-agent
                             :status status :detail detail :count count
                             :identities identities :command "ssh-add -l"
                             :duration-ms (proc-result-duration-ms result)))))))

;;; ---------------------------------------------------------------------------
;;; GitHub CLI
;;; ---------------------------------------------------------------------------

(defun after-marker (line marker)
  (let ((position (search marker line)))
    (when position
      (let ((rest (trim (subseq line (+ position (length marker))))))
        (first (split-whitespace rest))))))

(defun parse-gh-auth-status (text &key (exit 0) (timed-out-p nil) (error nil))
  "Parse gh auth status.  Returns (values STATUS HOSTS SCOPES DETAIL)."
  (let ((hosts '())
        (current nil)
        (scopes nil)
        (clean-text (or text "")))
    (dolist (raw (split-lines clean-text))
      (let ((line (trim raw)))
        (cond
          ((find-ci "Logged in to" line)
           (let* ((host (after-marker line "Logged in to"))
                  (account (or (after-marker line " account ")
                               (after-marker line " as "))))
             (setf current (list :host host :account account :active-p nil :scopes nil))
             (push current hosts)))
          ((find-ci "Token scopes:" line)
           (setf scopes (trim (subseq line (+ (search "Token scopes:" line) 13))))
           (when current (setf (getf current :scopes) scopes)))
          ((find-ci "Active account: true" line)
           (when current (setf (getf current :active-p) t))))))
    (let* ((hosts (nreverse hosts))
           (active (or (find-if (lambda (host) (getf host :active-p)) hosts)
                       (first hosts)))
           (account (getf active :account))
           (detail (if account
                       (format nil "~a as ~a~@[ (scopes: ~a)~]"
                               (or (getf active :host) "github.com") account scopes)
                       "logged in")))
      (cond
        (timed-out-p (values :error nil nil "gh auth status timed out"))
        (error (values :error nil nil "gh could not run"))
        ((and (eql exit 0) hosts) (values :live hosts scopes detail))
        ((or (find-ci "not logged" clean-text) (find-ci "no accounts" clean-text))
         (values :absent nil nil "not logged in"))
        ((eql exit 0) (values :live hosts scopes "logged in"))
        (t (values :absent nil nil (first-line clean-text)))))))

(defun check-gh ()
  (if (null (executable-path "gh"))
      (make-credential :id "gh" :name "GitHub CLI" :kind :cli
                       :status :missing :detail "gh not on PATH" :command "gh auth status")
      (let ((result (run-bounded '("gh" "auth" "status") :timeout 3
                                 :environment (probe-environment
                                               '("GH_PROMPT_DISABLED" . "1")
                                               '("GH_NO_UPDATE_NOTIFIER" . "1")))))
        (multiple-value-bind (status hosts scopes detail)
            (parse-gh-auth-status (proc-result-stdout result)
                                  :exit (or (proc-result-exit result) -1)
                                  :timed-out-p (proc-result-timed-out-p result)
                                  :error (proc-result-error result))
          (declare (ignore scopes))
          (make-credential :id "gh" :name "GitHub CLI" :kind :cli
                           :status status :detail detail
                           :count (length hosts) :hosts hosts
                           :command "gh auth status"
                           :duration-ms (proc-result-duration-ms result))))))

;;; ---------------------------------------------------------------------------
;;; Google Cloud CLI
;;; ---------------------------------------------------------------------------

(defun account-line-p (line)
  (and (not (blankp line))
       (or (contains-p "@" line)
           (find-ci "gserviceaccount.com" line))))

(defun parse-gcloud-accounts (text &key (exit 0) (timed-out-p nil) (error nil))
  "Parse `gcloud auth list --format=value(account)`.  Returns (values STATUS ACCOUNTS DETAIL)."
  (let ((accounts (remove-if-not #'account-line-p
                                 (mapcar #'trim (split-lines (or text ""))))))
    (cond
      (timed-out-p (values :error nil "gcloud auth list timed out"))
      (error (values :error nil "gcloud could not run"))
      ((and (eql exit 0) accounts)
       (values :live accounts (format nil "~a active" (plural (length accounts) "account"))))
      ((or (eql exit 0) (find-ci "no credentialed accounts" (or text "")))
       (values :absent nil "no active account"))
      (t (values :absent nil (first-line (or text "gcloud exited with an error")))))))

(defun check-gcloud ()
  (if (null (executable-path "gcloud"))
      (make-credential :id "gcloud" :name "Google Cloud" :kind :cli
                       :status :missing :detail "gcloud not on PATH"
                       :command "gcloud auth list")
      (let ((result (run-bounded
                     '("gcloud" "auth" "list" "--filter=status:ACTIVE"
                       "--format=value(account)")
                     :timeout 4
                     :environment (probe-environment
                                   '("CLOUDSDK_CORE_DISABLE_PROMPTS" . "1")))))
        (multiple-value-bind (status accounts detail)
            (parse-gcloud-accounts (proc-result-stdout result)
                                   :exit (or (proc-result-exit result) -1)
                                   :timed-out-p (proc-result-timed-out-p result)
                                   :error (proc-result-error result))
          (make-credential :id "gcloud" :name "Google Cloud" :kind :cli
                           :status status :detail detail
                           :count (length accounts)
                           :hosts (mapcar (lambda (account) (list :account account))
                                          accounts)
                           :command "gcloud auth list"
                           :duration-ms (proc-result-duration-ms result))))))

;;; ---------------------------------------------------------------------------
;;; AWS Security Token Service
;;; ---------------------------------------------------------------------------

(defun parse-aws-account (text &key (exit 0) (timed-out-p nil) (error nil))
  "Parse `aws sts get-caller-identity --query Account --output text`."
  (let ((value (trim (or text ""))))
    (cond
      (timed-out-p (values :error nil "aws sts timed out"))
      (error (values :error nil "aws could not run"))
      ((and (eql exit 0) (= (length value) 12) (every #'digit-char-p value))
       (values :live value (format nil "account ~a" value)))
      ((or (find-ci "unable to locate credentials" (or text ""))
           (find-ci "nocredentials" (or text ""))
           (find-ci "could not be found" (or text "")))
       (values :absent nil "no credentials"))
      (t (values :absent nil (first-line (or text "aws exited with an error")))))))

(defun check-aws (&key offline)
  (cond
    (offline (make-credential :id "aws" :name "AWS STS" :kind :cli :status :skipped
                               :detail "network probe disabled (--offline)"
                               :command "aws sts get-caller-identity" :offline-p t))
    ((null (executable-path "aws"))
     (make-credential :id "aws" :name "AWS STS" :kind :cli :status :missing
                      :detail "aws not on PATH" :command "aws sts get-caller-identity"))
    (t
     (let ((result (run-bounded
                    '("aws" "sts" "get-caller-identity" "--query" "Account" "--output" "text")
                    :timeout 4
                    :environment (probe-environment '("AWS_PAGER" . "")))))
       (multiple-value-bind (status account detail)
           (parse-aws-account (proc-result-stdout result)
                              :exit (or (proc-result-exit result) -1)
                              :timed-out-p (proc-result-timed-out-p result)
                              :error (proc-result-error result))
         (make-credential :id "aws" :name "AWS STS" :kind :cli
                          :status status :detail detail
                          :count (if (eq status :live) 1 0)
                          :hosts (if account (list (list :account account)) nil)
                          :command "aws sts get-caller-identity"
                          :duration-ms (proc-result-duration-ms result)))))))

;;; ---------------------------------------------------------------------------
;;; Cloudflare Wrangler
;;; ---------------------------------------------------------------------------

(defun parse-wrangler-whoami (text &key (exit 0) (timed-out-p nil) (error nil))
  "Parse wrangler whoami.  Returns (values STATUS EMAIL DETAIL)."
  (let ((clean (or text ""))
        (email (extract-email (or text ""))))
    (cond
      (timed-out-p (values :error nil "wrangler whoami timed out"))
      (error (values :error nil "wrangler could not run"))
      ((find-ci "not authenticated" clean)
       (values :absent nil "not authenticated"))
      ((find-ci "not logged in" clean)
       (values :absent nil "not logged in"))
      ((and (eql exit 0)
            (or (find-ci "logged in" clean)
                (find-ci "associated with the email" clean)))
       (values :live email
               (if email
                   (format nil "OAuth session for ~a" (masked-email email))
                   "OAuth session active")))
      (t (values :absent nil (first-line clean))))))

(defun check-wrangler (&key offline)
  (cond
    (offline (make-credential :id "wrangler" :name "Cloudflare Wrangler" :kind :cli
                               :status :skipped :detail "network probe disabled (--offline)"
                               :command "wrangler whoami" :offline-p t))
    ((null (executable-path "wrangler"))
     (make-credential :id "wrangler" :name "Cloudflare Wrangler" :kind :cli
                      :status :missing :detail "wrangler not on PATH"
                      :command "wrangler whoami"))
    (t
     (let ((result (run-bounded '("wrangler" "whoami") :timeout 4
                                :environment (probe-environment
                                              '("WRANGLER_SEND_METRICS" . "false")))))
       (multiple-value-bind (status email detail)
           (parse-wrangler-whoami (proc-result-stdout result)
                                  :exit (or (proc-result-exit result) -1)
                                  :timed-out-p (proc-result-timed-out-p result)
                                  :error (proc-result-error result))
         (make-credential :id "wrangler" :name "Cloudflare Wrangler" :kind :cli
                          :status status :detail detail
                          :count (if (eq status :live) 1 0)
                          :hosts (if email (list (list :account (masked-email email))) nil)
                          :command "wrangler whoami"
                          :duration-ms (proc-result-duration-ms result)))))))

;;; ---------------------------------------------------------------------------
;;; All probes, concurrently, fixed result order
;;; ---------------------------------------------------------------------------

(defun run-credential-checks (&key offline)
  "Run every probe in its own thread; return CREDENTIALs in a stable order."
  (let* ((specs (list (cons "ssh-agent" (lambda () (check-ssh-agent)))
                       (cons "gh" (lambda () (check-gh)))
                       (cons "gcloud" (lambda () (check-gcloud)))
                       (cons "aws" (lambda () (check-aws :offline offline)))
                       (cons "wrangler" (lambda () (check-wrangler :offline offline)))))
         (results (make-array (length specs) :initial-element nil))
         (threads '()))
    (loop for (name . function) in specs
          for index from 0
          do (let ((name name)
                   (function function)
                   (index index))
               (push (sb-thread:make-thread
                      (lambda ()
                        (setf (aref results index)
                              (handler-case
                                  (funcall function)
                                (error (condition)
                                  (make-credential
                                   :id name :name name :kind :cli :status :error
                                   :detail (truncate-string (princ-to-string condition) 160))))))
                      :name (format nil "nhi-probe-~a" name))
                     threads)))
    (dolist (thread threads)
      (ignore-errors (sb-thread:join-thread thread :timeout 8 :default nil)))
    (coerce results 'list)))

(defun ssh-identity-count (credentials)
  (let ((ssh (find "ssh-agent" credentials :key #'credential-id :test #'string=)))
    (or (and ssh (credential-live-p ssh) (credential-count ssh)) 0)))

(defun live-cli-session-count (credentials)
  (count-if (lambda (credential)
              (and (eq (credential-kind credential) :cli)
                   (credential-live-p credential)))
            credentials))

(defun live-token-count (credentials)
  (+ (ssh-identity-count credentials)
     (live-cli-session-count credentials)))
