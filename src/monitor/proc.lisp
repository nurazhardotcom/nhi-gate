;;;; src/monitor/proc.lisp --- active coding agents and their isolation state
;;;;
;;;; Everything is read from /proc.  No process is signalled here, no command is
;;;; run, and environment *values* are discarded after a presence check so a
;;;; snapshot can be printed without leaking a token.

(in-package #:nhi-gate.monitor)

(defparameter *agent-names*
  '("agy" "antigravity" "opencode" "claude" "nodecode" "aider" "codex"
    "gemini" "goose" "cursor-agent" "continue" "cline")
  "Program-name stems treated as coding agents.  A stem also matches a
NAME-* variant, so claude-code and codex-cli are recognised.")

(defparameter *common-program-stems*
  '("node" "npx" "npm" "pnpm" "bun" "deno" "python" "python3" "uv" "uvx"
    "sh" "bash" "zsh" "env" "usr" "bin" "local" "home" "var" "opt" "run"
    "tmp" "lib" "share" "sbin" "exec" "current" "versions" "node_modules")
  "Path components that are never an MCP server name.")

(defparameter *permissive-flag-names*
  '("--dangerously-skip-permissions" "--dangerously-bypass-approvals-and-sandbox"
    "--yolo" "--yes" "-y" "--auto-approve" "--auto-approve-all" "--full-auto"
    "--no-sandbox" "--allow-all" "--allow-all-tools" "--skip-permissions"
    "--trust-all" "--unrestricted" "--bypass-permissions" "--disable-sandbox"
    "--dangerously-disable-sandbox")
  "Command-line switches that remove an approval or OS sandbox gate.")

(defparameter *permissive-env-keys*
  '("CLAUDE_CODE_DANGEROUSLY_SKIP_PERMISSIONS"
    "CLAUDE_CODE_BYPASS_PERMISSIONS"
    "CODEX_DANGEROUSLY_BYPASS_APPROVALS")
  "Environment variables whose mere presence selects a permissive mode.")

(defstruct agent
  "One active coding agent or MCP server process, as seen at scan time."
  (pid 0)
  (ppid 0)
  (uid 0)
  (comm "")
  (kind "")
  (server nil)
  (argv '())
  (cwd nil)
  (exe nil)
  (isolation :host)
  (isolation-detail "")
  (isolated-p nil)
  (flags '())
  (permissive-p nil)
  (helper-p nil)
  (env-secret-keys '()))

;;; ---------------------------------------------------------------------------
;;; Small /proc readers
;;; ---------------------------------------------------------------------------

(defun proc-path (pid &rest names)
  (reduce #'path-join names :initial-value (format nil "/proc/~d" pid)))

(defun read-link (path)
  (handler-case (sb-posix:readlink path) (error () nil)))

(defun namespace-id (pid kind)
  (read-link (format nil "/proc/~d/ns/~a" pid kind)))

(defun read-proc-cmdline (pid)
  "Return ARGV as a list of strings, or NIL for a kernel thread/zombie.
Linux normally separates argv with NUL.  Chromium-based apps rewrite their
cmdline as one space-separated string, so both forms are accepted."
  (let ((text (read-file-string (proc-path pid "cmdline") :limit 65536)))
    (when text
      (let ((parts (remove-if #'string-empty-p
                              (split-string text (string (code-char 0))))))
        (cond ((> (length parts) 1)
               (mapcar (lambda (part) (subseq part 0 (min (length part) 2048)))
                       parts))
              ((= (length parts) 1)
               (mapcar (lambda (part) (subseq part 0 (min (length part) 2048)))
                       (split-whitespace (first parts))))
              (t nil))))))

(defun read-proc-comm (pid)
  (let ((text (read-file-string (proc-path pid "comm") :limit 512)))
    (and text (first-line text))))

(defun read-proc-status (pid)
  (let ((text (read-file-string (proc-path pid "status") :limit 65536)))
    (when text
      (let ((ppid nil) (uid nil) (name nil))
        (dolist (line (split-lines text))
          (cond ((starts-with-p "PPid:" line)
                 (setf ppid (parse-number (trim (subseq line 5)))))
                ((starts-with-p "Uid:" line)
                 (setf uid (parse-number (first (split-whitespace (subseq line 4))))))
                ((starts-with-p "Name:" line)
                 (setf name (trim (subseq line 5))))))
        (list :ppid ppid :uid uid :name name)))))

(defun read-proc-environ-keys (pid)
  "Return an alist (KEY . HAS-NON-EMPTY-VALUE-P).  Values are discarded."
  (let ((text (read-file-string (proc-path pid "environ") :limit (* 1024 1024))))
    (when text
      (loop for entry in (split-string text (string (code-char 0)))
            for eq = (position #\= entry)
            when (and eq (> eq 0))
              collect (cons (subseq entry 0 eq) (> (length entry) (1+ eq)))))))

(defun ancestry-comm-names (pid &key (limit 16))
  "Comm names from PID upward, nearest first.  Used for bwrap/systemd-run."
  (let ((names '())
        (current pid)
        (seen '()))
    (loop repeat limit
          while (and (integerp current) (> current 0)
                     (not (member current seen :test #'eql)))
          do (push current seen)
             (let ((comm (read-proc-comm current)))
               (when comm (push (string-downcase comm) names)))
             (setf current (getf (read-proc-status current) :ppid)))
    (nreverse names)))

(defvar *self-pid-namespace* (namespace-id (sb-posix:getpid) "pid"))
(defvar *self-mnt-namespace* (namespace-id (sb-posix:getpid) "mnt"))

(defun other-namespace-p (pid kind self)
  (let ((id (namespace-id pid kind)))
    (and id self (not (string= id self)))))

(defun worktree-p (cwd)
  (and cwd (eq (path-kind (path-join cwd ".git")) :file)))

;;; ---------------------------------------------------------------------------
;;; Classification
;;; ---------------------------------------------------------------------------

(defun token-stem (token)
  (let* ((base (string-downcase (path-basename token)))
         (base (if (starts-with-p "@" base) (subseq base 1) base))
         (dot (position #\. base)))
    (if dot (subseq base 0 dot) base)))

(defun token-path-stems (token)
  (mapcar #'token-stem (split-string (string-downcase token) #\/)))

(defun argv-stems (argv)
  "All path-component stems from non-switch arguments, in argv order."
  (loop for token in argv
        unless (starts-with-p "-" token)
          append (token-path-stems token)))

(defun agent-name (stem)
  (loop for name in *agent-names*
        when (or (string= stem name)
                 (starts-with-p (concatenate 'string name "-") stem))
          return name))

(defun mcp-stem-p (stem)
  (or (string= stem "mcp")
      (string= stem "mcp-server")
      (starts-with-p "mcp-server-" stem)
      (starts-with-p "modelcontextprotocol" stem)))

(defun mcp-server-name (stems)
  (let ((position (position-if #'mcp-stem-p stems)))
    (or (loop for stem in stems
              when (member stem '("kanzo" "rea" "github" "filesystem" "playwright"
                                  "puppeteer" "memory" "postgres" "sqlite")
                           :test #'string=)
                return stem)
        (when position
          (let ((previous (and (> position 0) (nth (1- position) stems)))
                (next (nth (1+ position) stems)))
            (or (and next
                     (not (member next *common-program-stems* :test #'string=))
                     next)
                (and previous
                     (not (member previous *common-program-stems* :test #'string=))
                     previous))))
        "mcp")))

(defun helper-p (argv)
  (some (lambda (token)
          (let ((low (string-downcase token)))
            (or (starts-with-p "--type=" low)
                (starts-with-p "--utility-sub-type=" low)
                (starts-with-p "--service-sandbox-type=" low))))
        argv))

(defun classify-argv (argv)
  "Return (values KIND SERVER HELPER-P).  KIND is a string or NIL.
MCP wins over an agent name because 'claude mcp serve' is an MCP server."
  (let* ((stems (argv-stems argv))
         (mcp (some #'mcp-stem-p stems))
         (agent (loop for stem in stems
                      for name = (agent-name stem)
                      when name return name))
         (helper (helper-p argv)))
    (cond
      (mcp (values "mcp" (mcp-server-name stems) helper))
      (agent (values agent nil helper))
      (t (values nil nil helper)))))

(defun normalize-token (token)
  (string-downcase (strip-quotes token)))

(defun permissive-flags (argv &key environ-keys)
  "Return a sorted, duplicate-free list of unrestricted-execution indicators."
  (let ((flags '()))
    (loop for rest on argv
          for token = (first rest)
          for next = (second rest)
          for low = (normalize-token token)
          do (cond
               ((member low *permissive-flag-names* :test #'string=)
                (push low flags))
               ((and (string= low "--permission-mode")
                     next
                     (string= (normalize-token next) "bypasspermissions"))
                (push "--permission-mode=bypassPermissions" flags))
               ((string= low "--permission-mode=bypasspermissions")
                (push low flags))
               ((and (member low '("--allowedtools" "--allowed-tools" "--allow-tools")
                             :test #'string=)
                     next
                     (or (contains-p "*" next)
                         (string= (normalize-token next) "all")))
                (push (format nil "~a=all" low) flags))
               ((and (starts-with-p "--allowedtools=" low)
                     (or (contains-p "*" low) (contains-p "all" low)))
                (push low flags))))
    (dolist (key environ-keys)
      (when (member (string-upcase key) *permissive-env-keys* :test #'string=)
        (push (format nil "env:~a" (string-upcase key)) flags)))
    (sort (remove-duplicates flags :test #'string=) #'string<)))

;;; ---------------------------------------------------------------------------
;;; Isolation
;;; ---------------------------------------------------------------------------

(defun protocol-isolation (pid)
  "Classify PID's execution isolation.
Returns (values ISOLATION-KEY DETAIL ISOLATED-P).  ISOLATED-P is true for
kernel-enforced boundaries (container, Flatpak, bwrap, systemd transient unit,
private namespace).  A linked git worktree is reported but is not a boundary."
  (let* ((pid (if (stringp pid) (parse-number pid) pid))
         (ancestry (and (integerp pid) (ancestry-comm-names pid)))
         (cgroup (and (integerp pid)
                      (read-file-string (proc-path pid "cgroup") :limit 65536)))
         (env (and (integerp pid) (read-proc-environ-keys pid)))
         (env-key (lambda (name) (assoc name env :test #'string=)))
         (root (and (integerp pid) (format nil "/proc/~d/root" pid)))
         (cwd (and (integerp pid) (read-link (proc-path pid "cwd"))))
         (container
           (and (or (and cgroup (or (contains-p "libpod" cgroup)
                                    (contains-p "docker" cgroup)
                                    (contains-p "containerd" cgroup)
                                    (contains-p "kubepods" cgroup)
                                    (contains-p "crio" cgroup)))
                    (funcall env-key "container")
                    (and root (or (file-exists-p (path-join root ".dockerenv"))
                                  (file-exists-p (path-join root ".containerenv")))))
                t))
         (flatpak
           (and (or (funcall env-key "FLATPAK_ID")
                    (and root (file-exists-p (path-join root ".flatpak-info"))))
                t))
         (bwrap (and ancestry
                     (some (lambda (name) (member name '("bwrap" "bubblewrap")
                                                   :test #'string=))
                           ancestry)))
         (unit (and (or (and ancestry (member "systemd-run" ancestry :test #'string=))
                        (and cgroup (contains-p "/run-r" cgroup)
                             (contains-p ".scope" cgroup)))
                    t))
         (namespace (or (other-namespace-p pid "pid" *self-pid-namespace*)
                        (other-namespace-p pid "mnt" *self-mnt-namespace*))))
    (cond
      (container (values :container "container cgroup or marker" t))
      (flatpak (values :flatpak "Flatpak sandbox" t))
      (bwrap (values :bwrap "bubblewrap process ancestry" t))
      (unit (values :unit "systemd transient unit" t))
      ((and namespace (not (worktree-p cwd)))
       (values :namespace "private PID or mount namespace" t))
      ((worktree-p cwd) (values :worktree "linked git worktree (weak)" nil))
      (t (values :host "" nil)))))

(defun isolation-label (isolation)
  (case isolation
    (:container "Container")
    (:flatpak "Flatpak")
    (:bwrap "bwrap")
    (:unit "systemd unit")
    (:namespace "Namespaces")
    (:worktree "Worktree")
    (:host "Host")
    (t "Unknown")))

(defun isolation-is-boundary-p (isolation)
  (member isolation '(:container :flatpak :bwrap :unit :namespace) :test #'eq))

;;; ---------------------------------------------------------------------------
;;; Agent scan
;;; ---------------------------------------------------------------------------

(defun agent-command-line (agent &key (limit 240))
  (truncate-string (join-strings (agent-argv agent) " ") limit))

(defun agent-label (agent)
  (if (agent-server agent)
      (format nil "~a:~a" (agent-kind agent) (agent-server agent))
      (agent-kind agent)))

(defun agent-from-pid (pid)
  "Build an AGENT for PID, or NIL when it is not an agent process."
  (let ((argv (read-proc-cmdline pid)))
    (when argv
      (multiple-value-bind (kind server helper) (classify-argv argv)
        (when kind
          (let* ((status (read-proc-status pid))
                 (env-keys (read-proc-environ-keys pid))
                 (flags (permissive-flags argv :environ-keys (mapcar #'car env-keys))))
            (multiple-value-bind (isolation detail isolated)
                (protocol-isolation pid)
              (make-agent
               :pid pid
               :ppid (or (getf status :ppid) 0)
               :uid (or (getf status :uid) 0)
               :comm (or (getf status :name) (read-proc-comm pid) "")
               :kind kind
               :server server
               :argv argv
               :cwd (read-link (proc-path pid "cwd"))
               :exe (read-link (proc-path pid "exe"))
               :isolation isolation
               :isolation-detail detail
               :isolated-p isolated
               :flags flags
               :permissive-p (not (null flags))
               :helper-p helper
               :env-secret-keys
               (sort (remove-duplicates
                      (loop for (key . present) in env-keys
                            when (and present (secret-key-p key))
                              collect (string-upcase key))
                      :test #'string=)
                     #'string<)))))))))

(defun scan-agents (&key include-helpers)
  "Return AGENT structs for active coding agents and MCP servers, sorted by PID.
Electron helper processes are skipped unless INCLUDE-HELPERS is true."
  (let ((agents '())
        (self (sb-posix:getpid)))
    (dolist (name (directory-entry-names "/proc"))
      (when (and (> (length name) 0) (every #'digit-char-p name))
        (let ((pid (parse-number name)))
          (when (and pid (/= pid self))
            (let ((agent (agent-from-pid pid)))
              (when (and agent
                         (or include-helpers (not (agent-helper-p agent))))
                (push agent agents)))))))
    (sort agents #'< :key #'agent-pid)))
;;; Host identity
;;; ---------------------------------------------------------------------------

(defun release-value (text key)
  (loop for line in (split-lines (or text ""))
        for prefix = (concatenate 'string key "=")
        when (starts-with-p prefix line)
          return (strip-quotes (subseq line (length prefix)))))

(defun host-info ()
  "A plist describing the machine the monitor itself runs on."
  (let* ((release (read-file-string "/etc/os-release" :limit 16384))
         (cgroup (read-file-string "/proc/self/cgroup" :limit 65536))
         (container (or (file-exists-p "/.dockerenv")
                        (file-exists-p "/run/.containerenv")
                        (and cgroup (or (contains-p "libpod" cgroup)
                                        (contains-p "docker" cgroup)
                                        (contains-p "containerd" cgroup)
                                        (contains-p "kubepods" cgroup)))))
         (hostname (trim (or (read-file-string "/proc/sys/kernel/hostname" :limit 512) "")))
         (kernel (trim (or (read-file-string "/proc/sys/kernel/osrelease" :limit 512) "")))
         (pid1 (trim (or (read-file-string "/proc/1/comm" :limit 512) ""))))
    (list :hostname hostname
          :os (or (release-value release "PRETTY_NAME") "Linux")
          :kernel kernel
          :pid1 pid1
          :container-p (not (null container))
          :isolation (if container "Container" "Host")
          :self-pid (sb-posix:getpid)
          :self-namespace (isolation-label
                           (if container :container :host)))))


