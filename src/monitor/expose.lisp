;;;; src/monitor/expose.lisp --- where ambient credentials are visible
;;;;
;;;; An EXPOSURE records a *name* and a location, never a value.  The same
;;;; struct covers a plaintext .env line, a key inside mcp.json, a permissive
;;;; flag in an MCP config, and a secret-bearing variable in a live process
;;;; environment (/proc/PID/environ is read by key only).

(in-package #:nhi-gate.monitor)

(defstruct exposure
  (path nil)
  (key "")
  (kind :env-file)              ; :env-file :mcp-json :config-flag :process-env
  (line 0)
  (origin "")
  (example-p nil))

(defparameter *auto-approve-json-keys*
  '("autoapprove" "autoapproveall" "dangerouslyskipermissions"
    "bypasspermissions" "trustall" "yolo")
  "Boolean mcp.json keys that disable an approval gate when true.")

(defparameter *config-file-names*
  '("mcp.json" ".mcp.json" "claude_desktop_config.json" "opencode.json"
    ".claude.json" "settings.json")
  "Config basenames scanned for plaintext keys and permissive flags.")

(defparameter *env-file-names* '(".env" ".envrc")
  "Basenames scanned line-by-line as environment files.")

(defun exposure-id (exposure)
  (list (exposure-kind exposure) (exposure-key exposure) (exposure-path exposure)
        (exposure-line exposure) (exposure-origin exposure)))

(defun exposure-line-label (exposure)
  (cond ((eq (exposure-kind exposure) :process-env) (exposure-origin exposure))
        ((exposure-path exposure)
         (format nil "~a:~d" (exposure-path exposure) (exposure-line exposure)))
        (t (exposure-origin exposure))))

(defun line-at (text position)
  (1+ (count #\Newline text :end (max 0 (min position (length text))))))

;;; ---------------------------------------------------------------------------
;;; .env files
;;; ---------------------------------------------------------------------------

(defun env-value-part (line)
  "Split an env assignment at the first = or :.  Returns (values KEY VALUE)."
  (let* ((eq (position #\= line))
         (colon (position #\: line))
         (split (cond ((and eq colon) (min eq colon))
                      (eq eq)
                      (colon colon)
                      (t nil))))
    (if split
        (values (trim (subseq line 0 split)) (trim (subseq line (1+ split))))
        (values nil nil))))

(defun strip-inline-comment (value)
  (let ((pos (search " #" value)))
    (trim (if pos (subseq value 0 pos) value))))

(defun example-file-p (path)
  (let ((base (string-downcase (path-basename (or path "")))))
    (or (contains-p "example" base)
        (contains-p "sample" base)
        (contains-p "template" base))))

(defun parse-env-text (text path)
  "Return EXPOSUREs for non-placeholder secret assignments in TEXT."
  (let ((exposures '()))
    (loop for raw in (split-lines text)
          for line-number from 1
          for line = (trim raw)
          unless (or (string= line "") (starts-with-p "#" line))
            do (let ((body (if (starts-with-p "export " line) (trim (subseq line 7)) line)))
                 (multiple-value-bind (key value) (env-value-part body)
                   (when (and key (valid-env-key-p key) (secret-key-p key))
                     (let ((clean (strip-inline-comment value)))
                       (unless (placeholder-value-p clean)
                         (push (make-exposure :path path
                                              :key (string-upcase key)
                                              :kind :env-file
                                              :line line-number
                                              :origin path
                                              :example-p (example-file-p path))
                               exposures)))))))
    (nreverse exposures)))

;;; ---------------------------------------------------------------------------
;;; mcp.json and other JSON config files
;;; ---------------------------------------------------------------------------

(defun skip-json-space (text index)
  (loop while (and (< index (length text))
                   (member (char text index) '(#\Space #\Tab #\Newline #\Return)
                           :test #'char=))
        do (incf index))
  index)

(defun json-string-at (text start)
  "Parse a JSON string beginning at START.  Returns (values string next-index)."
  (if (or (>= start (length text)) (not (char= (char text start) #\")))
      (values nil start)
      (let ((out (make-string-output-stream))
            (index (1+ start))
            (escaped nil))
        (block scan
          (loop
            (when (>= index (length text))
              (return-from scan (values (get-output-stream-string out) index)))
            (let ((ch (char text index)))
              (cond
                (escaped
                 (case ch
                   (#\n (write-char #\Newline out))
                   (#\t (write-char #\Tab out))
                   (#\r (write-char #\Return out))
                   (#\" (write-char #\" out))
                   (#\\ (write-char #\\ out))
                   (#\/ (write-char #\/ out))
                   (t (write-char ch out)))
                 (setf escaped nil))
                ((char= ch #\\) (setf escaped t))
                ((char= ch #\")
                 (return-from scan (values (get-output-stream-string out) (1+ index))))
                (t (write-char ch out))))
            (incf index))))))

(defun json-value-at (text start)
  "Read a string, number, boolean or null token.  Returns (values value next)."
  (let ((index (skip-json-space text start)))
    (cond
      ((>= index (length text)) (values nil index))
      ((char= (char text index) #\") (json-string-at text index))
      (t (case (char text index)
           ((#\{ #\[)
            ;; Do not consume the body: the outer scanner must see nested keys.
            (values (string (char text index)) (1+ index)))
           (t (let ((end index))
                (loop while (and (< end (length text))
                                 (not (member (char text end)
                                              '(#\, #\} #\] #\Space #\Tab #\Newline #\Return)
                                              :test #'char=)))
                      do (incf end))
                (values (subseq text index end) end))))))))

(defun json-true-p (value)
  (and (stringp value) (string-equal value "true")))

(defun json-pair-exposures (text path position key value)
  "One JSON key/value pair, if it carries a secret or a permissive setting."
  (when (and key value (not (placeholder-value-p value)))
    (let ((low (string-downcase key))
          (line (line-at text position)))
      (cond
        ((secret-key-p key)
         (list (make-exposure :path path :key (string-upcase key)
                              :kind :mcp-json :line line :origin path)))
        ((and (json-true-p value)
              (member low *auto-approve-json-keys* :test #'string=))
         (list (make-exposure :path path :key (format nil "~a=true" key)
                              :kind :config-flag :line line :origin path)))
        ((and (string= low "permissionmode")
              (string-equal (string-downcase value) "bypasspermissions"))
         (list (make-exposure :path path :key "permissionMode=bypassPermissions"
                              :kind :config-flag :line line :origin path)))
        (t nil)))))

(defun config-flag-exposures (text path)
  "Permissive switches written as literal strings inside a config file."
  (loop for flag in (remove-if-not (lambda (flag) (starts-with-p "--" flag))
                                   *permissive-flag-names*)
        for position = (find-ci flag text)
        when position
          collect (make-exposure :path path :key flag :kind :config-flag
                                 :line (line-at text position) :origin path)))

(defun scan-mcp-text (text path)
  "Return EXPOSUREs for secret JSON values and permissive config flags."
  (let ((exposures '())
        (length (length text))
        (index 0))
    (loop while (< index length)
          do (if (char= (char text index) #\")
                 (multiple-value-bind (key after-key) (json-string-at text index)
                   (if (null key)
                       (incf index)
                       (let ((colon (skip-json-space text after-key)))
                         (if (and (< colon length) (char= (char text colon) #\:))
                             (let ((value-start (skip-json-space text (1+ colon))))
                               (multiple-value-bind (value next)
                                   (json-value-at text value-start)
                                 (setf exposures
                                       (append exposures
                                               (json-pair-exposures
                                                text path index key value)))
                                 (setf index (max (1+ index) next))))
                             (setf index (max (1+ index) after-key))))))
                 (incf index)))
    (append exposures (config-flag-exposures text path))))

;;; File classification and directory walk
;;; ---------------------------------------------------------------------------

(defun env-file-p (path)
  (let ((base (string-downcase (path-basename (or path "")))))
    (or (member base *env-file-names* :test #'string=)
        (starts-with-p ".env." base))))

(defun mcp-file-p (path)
  (let* ((base (string-downcase (path-basename (or path ""))))
         (lower-path (string-downcase (or path ""))))
    (or (member base *config-file-names* :test #'string=)
        (ends-with-p "mcp.json" base)
        (and (string= base ".claude.json") t)
        (and (string= base "settings.json")
             (or (contains-p "claude" lower-path)
                 (contains-p "mcp" lower-path))))))

(defun scan-config-file (path &key explicit)
  "Scan one file.  Returns (values exposures example-p) or NIL."
  (let ((text (read-file-string path :limit (* 2 1024 1024))))
    (when text
      (let ((base (string-downcase (path-basename path))))
        (cond
          ((or (ends-with-p ".json" base) (and explicit (not (env-file-p path))))
           (scan-mcp-text text path))
          ((env-file-p path)
           (parse-env-text text path))
          (explicit
           (parse-env-text text path))
          (t nil))))))

(defun default-scan-roots ()
  "Project directory plus the agent-config directories that commonly hold keys."
  (let ((home (namestring (user-homedir-pathname))))
    (remove-duplicates
     (remove-if-not #'file-exists-p
                    (list (namestring (uiop:ensure-directory-pathname
                                        *default-pathname-defaults*))
                          (path-join home ".claude")
                          (path-join home ".codex")
                          (path-join home ".gemini")
                          (path-join home ".cursor")
                          (path-join home ".continue")
                          (path-join home ".config/opencode")
                          (path-join home ".config/Claude")
                          (path-join home ".config/claude")
                          (path-join home ".config/antigravity")
                          (path-join home ".nodecode")))
     :test #'string=)))

(defun scan-exposures (&key roots (max-depth 4) (max-files 3000))
  "Scan ROOTS (default: project + agent configs).  Returns
(values EXPOSURES FILES-SCANNED TRUNCATED-P ROOTS)."
  (let* ((roots (remove-duplicates
                 (mapcar #'normalize-dir
                         (remove-if-not #'file-exists-p
                                        (or roots (default-scan-roots))))
                 :test #'string=))
         (exposures '())
         (files-scanned 0)
         (truncated nil)
         (seen-files (make-hash-table :test #'equal)))
    (dolist (root roots)
      (case (path-kind root)
        (:file
         (unless (gethash root seen-files)
           (setf (gethash root seen-files) t)
           (incf files-scanned)
           (dolist (exposure (scan-config-file root :explicit t))
             (push exposure exposures))))
        (:dir
         (multiple-value-bind (files walk-truncated)
             (walk-files root
                         :max-depth max-depth
                         :max-files max-files
                         :accept (lambda (path name)
                                   (declare (ignore name))
                                   (or (env-file-p path) (mcp-file-p path))))
           (when walk-truncated (setf truncated t))
           (dolist (file files)
             (unless (gethash file seen-files)
               (setf (gethash file seen-files) t)
               (incf files-scanned)
               (dolist (exposure (scan-config-file file))
                 (push exposure exposures))))))))
    (values (sort (remove-duplicates exposures :test #'equal :key #'exposure-id)
                  (lambda (a b)
                    (string< (format nil "~a~a~5,'0d~a"
                                      (or (exposure-path a) "")
                                      (exposure-key a) (exposure-line a)
                                      (exposure-kind a))
                             (format nil "~a~a~5,'0d~a"
                                      (or (exposure-path b) "")
                                      (exposure-key b) (exposure-line b)
                                      (exposure-kind b)))))
            files-scanned truncated roots)))

;;; ---------------------------------------------------------------------------
;;; Live process environments
;;; ---------------------------------------------------------------------------

(defun scan-process-environment (&key (environ (sb-ext:posix-environ))
                                      (origin "environment"))
  "Return EXPOSUREs for secret-bearing variables in ENVIRON.  Values are
tested for presence only and then discarded."
  (let ((exposures '()))
    (dolist (entry environ)
      (let ((eq (position #\= entry)))
        (when (and eq (> eq 0))
          (let ((key (subseq entry 0 eq))
                (value (subseq entry (1+ eq))))
            (when (and (not (string= value ""))
                       (secret-key-p key)
                       (not (placeholder-value-p value)))
              (push (make-exposure :path nil
                                   :key (string-upcase key)
                                   :kind :process-env
                                   :line 0
                                   :origin origin)
                    exposures))))))
    (sort (remove-duplicates exposures :test #'equal :key #'exposure-id)
          #'string< :key #'exposure-key)))

(defun agent-environment-exposures (agents)
  "EXPOSUREs for secret keys visible in each agent's own /proc environment."
  (loop for agent in agents
        append (loop for key in (agent-env-secret-keys agent)
                     collect (make-exposure
                              :path nil :key key :kind :process-env :line 0
                              :origin (format nil "pid ~d (~a)"
                                              (agent-pid agent)
                                              (agent-label agent))))))
