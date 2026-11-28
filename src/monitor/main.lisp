;;;; src/monitor/main.lisp --- command-line entry point
;;;;
;;;; Default output is the one-line status bar.  Nothing here prints a secret
;;;; value: every surface is built from the snapshot's names and counts.

(in-package #:nhi-gate.monitor)

(defparameter *usage*
  "nhi-gate - local NHI and coding-agent blast-radius monitor

Usage:
  nhi-gate [status] [--json] [--minimal] [--exit-code] [--offline]
  nhi-gate report [--offline] [--path DIR]...
  nhi-gate snapshot [--offline] [--path DIR]...
  nhi-gate serve [--port N] [--host 127.0.0.1] [--offline]
  nhi-gate sandbox [--dry-run] [--offline] [--] COMMAND [ARG...]
  nhi-gate version | help

status      one line for KDE Plasma, Waybar or tmux (default)
report      human-readable audit of agents, credentials and exposures
snapshot    JSON snapshot on stdout
serve       HTMX UI bound to 127.0.0.1 (default port 8080)
sandbox     run a command under scripts/sandbox-run.sh (bwrap)

Options:
  --offline       skip network identity probes (aws, wrangler)
  --path DIR      add a directory or file to the exposure scan (repeatable)
  --json          JSON instead of the status line
  --minimal       status line without the agent clause
  --exit-code     0 LOW/ISOLATED, 1 MEDIUM, 2 HIGH
  --force         bypass the snapshot cache
  --port N        serve port (env NHI_GATE_PORT, default 8080)
  --host NAME     127.0.0.1 or localhost only

Exit codes: 0 success, 2 usage or runtime error.  --exit-code changes the
status/report exit code to reflect risk.")

(defun program-args ()
  "Arguments after SBCL's --end-toplevel-options, or after argv[0]."
  (let* ((argv sb-ext:*posix-argv*)
         (separator (position "--end-toplevel-options" argv :test #'string=)))
    (if separator
        (rest (nthcdr separator argv))
        (rest argv))))

(defun print-usage (stream)
  (format stream "~a~%" *usage*))

(defun run-sandbox-cli (args)
  (let ((script (sandbox-script)))
    (cond
      ((not (regular-file-p script))
       (format *error-output* "nhi-gate: sandbox helper not found: ~a~%" script)
       2)
      ((null (executable-path "bwrap"))
       (format *error-output* "nhi-gate: bwrap is not installed~%")
       2)
      (t
       (let ((process (sb-ext:run-program
                       "/bin/sh"
                       (append (list script) args)
                       :wait t
                       :search nil
                       :directory (project-root)
                       :output *standard-output*
                       :error *error-output*)))
         (or (sb-ext:process-exit-code process) 0))))))

(defun parse-command-line (args)
  "Return a plist of options, the command, and sandbox passthrough arguments."
  (let ((command nil)
        (sandbox-args nil)
        (offline *offline-p*)
        (json nil)
        (minimal nil)
        (exit-code nil)
        (force nil)
        (paths (copy-list *extra-scan-roots*))
        (port (parse-number (getenv "NHI_GATE_PORT" "8080") 8080))
        (host (getenv "NHI_GATE_HOST" "127.0.0.1")))
    (loop while args
          for argument = (pop args)
          do (cond
               ((string= argument "--help")
                (setf command "help"))
               ((string= argument "-h")
                (setf command "help"))
               ((string= argument "--version")
                (setf command "version"))
               ((string= argument "-V")
                (setf command "version"))
               ((string= argument "--offline") (setf offline t))
               ((string= argument "--json") (setf json t))
               ((string= argument "--minimal") (setf minimal t))
               ((string= argument "--exit-code") (setf exit-code t))
               ((string= argument "--force") (setf force t))
               ((string= argument "--port")
                (setf port (parse-number (pop args) port)))
               ((starts-with-p "--port=" argument)
                (setf port (parse-number (subseq argument 7) port)))
               ((string= argument "--host")
                (setf host (or (pop args) host)))
               ((starts-with-p "--host=" argument)
                (setf host (subseq argument 7)))
               ((string= argument "--path")
                (let ((path (pop args)))
                  (when path (push path paths))))
               ((starts-with-p "--path=" argument)
                (push (subseq argument 7) paths))
               ((string= argument "--")
                (when (null command)
                  (setf command (pop args)))
                (when (string= command "sandbox")
                  (setf sandbox-args args)
                  (setf args nil)))
               ((and (null command) (not (starts-with-p "-" argument)))
                (setf command argument)
                (when (string= command "sandbox")
                  (setf sandbox-args args)
                  (setf args nil)))
               ((starts-with-p "-" argument)
                (error "unknown option ~a" argument))
               (t
                (when (string= command "sandbox")
                  (push argument sandbox-args)))))
    (unless (member host '("127.0.0.1" "localhost") :test #'string=)
      (error "nhi-gate binds 127.0.0.1 only; refusing host ~a" host))
    (when (and (integerp port) (or (< port 0) (> port 65535)))
      (error "invalid port ~a" port))
    (list :command (or command "status")
          :sandbox-args sandbox-args
          :offline offline :json json :minimal minimal :exit-code exit-code
          :force force :paths (nreverse paths) :port port :host host)))

(defun dispatch (args)
  "Run one command and return an exit code.  Used by MAIN and by the tests."
  (let* ((options (parse-command-line args))
         (command (string-downcase (getf options :command)))
         (offline (getf options :offline)))
    (setf *offline-p* offline
          *extra-scan-roots* (getf options :paths))
    (cond
      ((string= command "help")
       (print-usage *standard-output*)
       0)
      ((string= command "version")
       (format t "nhi-gate ~a~%" *version*)
       0)
      ((string= command "serve")
       (serve :port (getf options :port) :offline offline)
       0)
      ((string= command "sandbox")
       (run-sandbox-cli (getf options :sandbox-args)))
      ((member command '("status" "report" "snapshot") :test #'string=)
       (let ((snapshot (current-snapshot :force (getf options :force))))
         (cond
           ((string= command "status")
            (if (getf options :json)
                (format t "~a~%" (snapshot-json snapshot))
                (format t "~a~%" (status-line snapshot :minimal (getf options :minimal)))))
           ((string= command "report")
            (format t "~a" (snapshot-report snapshot)))
           (t
            (format t "~a~%" (snapshot-json snapshot))))
         (if (and (getf options :exit-code)
                  (not (string= command "snapshot")))
             (status-exit-code snapshot)
             0)))
      (t
       (format *error-output* "nhi-gate: unknown command ~a~%" command)
       (print-usage *error-output*)
       2))))

(defun main ()
  (let ((code (handler-case (dispatch (program-args))
                (error (condition)
                  (format *error-output* "nhi-gate: ~a~%" condition)
                  2))))
    (finish-output)
    (finish-output *error-output*)
    (sb-ext:exit :code code)))
