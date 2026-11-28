;;;; src/monitor/control.lisp --- confirmation-gated containment actions
;;;;
;;;; Nothing here runs on page load.  Each function is called only from a POST
;;;; that already carried an explicit confirmation, and each returns a plist so
;;;; the HTTP layer can render feedback without inventing a status.

(in-package #:nhi-gate.monitor)

(defvar *action-lock* (sb-thread:make-mutex :name "nhi-gate actions"))

(defun project-root ()
  "Repository root, stable enough for the binary and for source runs."
  (or (getenv "NHI_GATE_ROOT")
      (let ((asdf (find-package :asdf)))
        (and asdf
             (ignore-errors
               (let ((directory
                       (funcall (intern "SYSTEM-SOURCE-DIRECTORY" asdf) "nhi-gate")))
                 (and directory (namestring directory))))))
      (namestring (uiop:ensure-directory-pathname *default-pathname-defaults*))))

(defun sandbox-script ()
  (path-join (project-root) "scripts/sandbox-run.sh"))

(defparameter *sandbox-presets*
  '(("identity" "uid, HOME and environment inside the sandbox"
     "/bin/sh" "-c" "id; printf 'HOME=%s\\n' \"$HOME\"; env | sort")
    ("processes" "process table inside the sandbox"
     "/bin/sh" "-c" "ps -eo pid,comm,args | head -20")
    ("mounts" "mount table inside the sandbox"
     "/bin/sh" "-c" "mount | head -20")
    ("network" "localhost resolution inside the sandbox"
     "/bin/sh" "-c" "getent hosts localhost"))
  "Fixed commands only.  The HTTP layer can never inject a shell command.")

(defun sandbox-preset (name)
  (find name *sandbox-presets* :key #'first :test #'string=))

(defun clear-ssh-identities ()
  "Remove every identity from the running SSH agent.  Returns a result plist."
  (sb-thread:with-mutex (*action-lock*)
    (let ((before (check-ssh-agent)))
      (cond
        ((eq (credential-status before) :no-agent)
         (list :ok nil :action "clear-ssh"
               :message (format nil "SSH agent unavailable: ~a" (credential-detail before))
               :before 0 :after 0))
        (t
         (let* ((program (or (executable-path "ssh-add") "ssh-add"))
                (result (run-bounded (list program "-D") :timeout 5
                                     :environment (probe-environment)))
                (after (check-ssh-agent))
                (before-count (credential-count before))
                (after-count (credential-count after))
                (ok (and (run-ok-p result) (zerop after-count))))
           (invalidate-snapshot)
           (list :ok ok :action "clear-ssh"
                 :message (cond
                            ((not (run-ok-p result))
                             (format nil "ssh-add -D failed: ~a"
                                     (first-line (proc-result-stdout result))))
                            ((zerop before-count)
                             "SSH agent already had no identities.")
                            (t (format nil "Cleared ~d identities; ~d remain."
                                       before-count after-count)))
                 :before before-count :after after-count
                 :argv (list program "-D")
                 :stdout (truncate-string (proc-result-stdout result) 4096))))))))

(defun process-alive-p (pid)
  (not (null (probe-file (format nil "/proc/~d" pid)))))

(defun kill-agent (pid)
  "Send SIGTERM to PID after checking it is a detected agent.  No escalation."
  (sb-thread:with-mutex (*action-lock*)
    (let ((snapshot (current-snapshot))
          (pid (if (stringp pid) (parse-number pid) pid)))
      (cond
        ((or (null pid) (not (integerp pid)))
         (list :ok nil :action "kill" :message "PID is not a number."))
        ((<= pid 1)
         (list :ok nil :action "kill" :pid pid
               :message "Refusing to signal PID 1 or an invalid PID."))
        ((= pid (sb-posix:getpid))
         (list :ok nil :action "kill" :pid pid
               :message "Refusing to signal the monitor itself."))
        (t
         (let ((agent (find pid (snapshot-agents snapshot)
                            :key #'agent-pid :test #'eql)))
           (if (null agent)
               (list :ok nil :action "kill" :pid pid
                     :message (format nil "PID ~d is not in the current agent list; refresh first." pid))
               (handler-case
                   (progn
                     (sb-posix:kill pid 15)
                     (sleep 0.35)
                     (let ((alive (process-alive-p pid)))
                       (invalidate-snapshot)
                       (list :ok t :action "kill" :pid pid :alive-p alive
                             :message (format nil "SIGTERM sent to PID ~d (~a); ~a."
                                              pid (agent-label agent)
                                              (if alive "still running" "exited")))))
                 (error (condition)
                   (list :ok nil :action "kill" :pid pid
                         :message (format nil "kill(~d, SIGTERM) failed: ~a" pid condition)))))))))))

(defun run-sandbox (preset-name)
  "Run one fixed preset under scripts/sandbox-run.sh and return a result plist."
  (sb-thread:with-mutex (*action-lock*)
    (let ((preset (sandbox-preset preset-name)))
      (cond
        ((null preset)
         (list :ok nil :action "sandbox"
               :message (format nil "Unknown preset '~a'." preset-name)))
        ((null (executable-path "bwrap"))
         (list :ok nil :action "sandbox"
               :message "bwrap is not installed; the helper cannot run."))
        ((not (regular-file-p (sandbox-script)))
         (list :ok nil :action "sandbox"
               :message (format nil "Helper not found: ~a" (sandbox-script))))
        (t
         (let* ((script (sandbox-script))
                (command (rest (rest preset)))
                (dry (run-bounded (append (list "sh" script "--dry-run" "--") command)
                                  :timeout 3
                                  :directory (project-root)))
                (live (run-bounded (append (list "sh" script "--") command)
                                   :timeout 12
                                   :directory (project-root)))
                (ok (run-ok-p live)))
           (invalidate-snapshot)
           (list :ok ok :action "sandbox" :preset preset-name
                 :message (if ok
                              (format nil "Preset '~a' completed inside bwrap." preset-name)
                              (format nil "Preset '~a' failed (exit ~a~@[; timed out~])."
                                      preset-name
                                      (proc-result-exit live)
                                      (proc-result-timed-out-p live)))
                 :argv (truncate-string (proc-result-stdout dry) 4096)
                 :stdout (truncate-string (proc-result-stdout live) 16384)
                 :duration-ms (proc-result-duration-ms live))))))))
