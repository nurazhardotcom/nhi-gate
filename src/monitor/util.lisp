;;;; src/monitor/util.lisp --- deterministic primitives with no external dependencies
;;;;
;;;; Everything here is SBCL + POSIX only.  The point of the project is that a
;;;; snapshot can be rebuilt byte-for-byte from the same host state; the helpers
;;;; below avoid locale-dependent formatting, external JSON libraries and any
;;;; shell interpolation of user data.

(eval-when (:compile-toplevel :load-toplevel :execute)
  (require :sb-posix))

(in-package #:nhi-gate.monitor)

(defparameter *version* "0.2.0")

(defconstant +unix-epoch-offset+ 2208988800
  "Seconds between 1900-01-01 (CL universal time) and 1970-01-01 (Unix).")

(defparameter *whitespace*
  '(#\Space #\Tab #\Newline #\Return #\Page #\Linefeed))

(defparameter *skip-directory-names*
  '(".git" "node_modules" ".venv" "venv" "env" "dist" "build" "target"
    ".cache" "__pycache__" ".next" ".terraform" ".serverless" "site-packages"
    ".mypy_cache" ".pytest_cache" ".gradle" ".idea")
  "Directory names never descended into while looking for secret-bearing files.")

(defparameter *temp-counter* 0)
(defparameter *temp-lock* (sb-thread:make-mutex :name "nhi-gate temp counter"))

;;; ---------------------------------------------------------------------------
;;; Environment and time
;;; ---------------------------------------------------------------------------

(defun getenv (name &optional default)
  "Return environment variable NAME, or DEFAULT when unset or empty."
  (let ((value (sb-posix:getenv name)))
    (if (and value (not (string= value ""))) value default)))

(defun environment-with (overrides)
  "Return the current environment as a list of K=V strings, with OVERRIDES.
OVERRIDES is an alist; a nil cdr removes the variable.  Keys are sorted so the
same call produces the same environment order."
  (let ((table (make-hash-table :test #'equal)))
    (dolist (entry (sb-ext:posix-environ))
      (let ((eq (position #\= entry)))
        (when eq
          (setf (gethash (subseq entry 0 eq) table) (subseq entry (1+ eq))))))
    (dolist (pair overrides)
      (if (cdr pair)
          (setf (gethash (car pair) table) (cdr pair))
          (remhash (car pair) table)))
    (loop for key being the hash-keys of table using (hash-value value)
          collect (format nil "~a=~a" key value) into entries
          finally (return (sort entries #'string<)))))

(defun now-unix ()
  "Seconds since the Unix epoch, from CL universal time."
  (- (get-universal-time) +unix-epoch-offset+))

(defun iso-utc (unix)
  "Format UNIX seconds as YYYY-MM-DDTHH:MM:SSZ, always in UTC."
  (multiple-value-bind (second minute hour day month year)
      (decode-universal-time (+ unix +unix-epoch-offset+) 0)
    (format nil "~4,'0d-~2,'0d-~2,'0dT~2,'0d:~2,'0d:~2,'0dZ"
            year month day hour minute second)))

(defun clock-utc ()
  "Short UTC clock for action feedback."
  (let ((s (iso-utc (now-unix))))
    (subseq s 11 19)))

(defun monotonic-millis ()
  (round (* 1000 (/ (get-internal-real-time) internal-time-units-per-second))))

;;; ---------------------------------------------------------------------------
;;; Strings
;;; ---------------------------------------------------------------------------

(defun trim (string)
  (if (stringp string)
      (string-trim *whitespace* string)
      ""))

(defun blankp (string)
  (or (null string) (string= "" (trim string))))

(defun string-empty-p (string)
  (or (null string) (string= "" string)))

(defun starts-with-p (prefix string)
  (and (stringp prefix) (stringp string)
       (<= (length prefix) (length string))
       (string= prefix string :end2 (length prefix))))

(defun ends-with-p (suffix string)
  (and (stringp suffix) (stringp string)
       (<= (length suffix) (length string))
       (string= suffix string :start2 (- (length string) (length suffix)))))

(defun contains-p (needle haystack)
  (and (stringp needle) (stringp haystack)
       (not (null (search needle haystack)))))

(defun find-ci (needle haystack)
  "Case-insensitive SEARCH; returns an index or nil."
  (and (stringp needle) (stringp haystack)
       (search (string-downcase needle) (string-downcase haystack))))

(defun split-string (string separator)
  "Split STRING on SEPARATOR (a character or a string).  Always returns a list."
  (let ((sep (if (characterp separator) (string separator) separator))
        (start 0)
        (parts '()))
    (if (string= sep "")
        (list string)
        (progn
          (loop for pos = (search sep string :start2 start)
                while pos
                do (push (subseq string start pos) parts)
                   (setf start (+ pos (length sep)))
                finally (push (subseq string start) parts))
          (nreverse parts)))))

(defun split-lines (string)
  (mapcar (lambda (line)
            (if (and (> (length line) 0)
                     (char= (char line (1- (length line))) #\Return))
                (subseq line 0 (1- (length line)))
                line))
          (split-string string #\Newline)))

(defun join-strings (strings separator)
  (with-output-to-string (out)
    (loop for (item . rest) on strings
          do (write-string item out)
             (when rest (write-string separator out)))))

(defun replace-all (old new string)
  (if (or (string= old "") (not (contains-p old string)))
      string
      (with-output-to-string (out)
        (loop with start = 0
              for pos = (search old string :start2 start)
              while pos
              do (write-string (subseq string start pos) out)
                 (write-string new out)
                 (setf start (+ pos (length old)))
              finally (write-string (subseq string start) out)))))

(defun collapse-space (string)
  (trim (with-output-to-string (out)
          (let ((space nil))
            (loop for ch across string
                  do (if (member ch *whitespace*)
                         (setf space t)
                         (progn (when space (write-char #\Space out))
                                (setf space nil)
                                (write-char ch out))))))))

(defun truncate-string (string limit &optional (ellipsis "..."))
  (if (<= (length string) limit)
      string
      (concatenate 'string (subseq string 0 (max 0 (- limit (length ellipsis)))) ellipsis)))

(defun shell-quote (string)
  (concatenate 'string "'" (replace-all "'" "'\\''" string) "'"))

(defun parse-number (string &optional default)
  (handler-case
      (let ((*read-eval* nil))
        (multiple-value-bind (value position) (read-from-string (trim string))
          (if (and (realp value) (= position (length (trim string))))
              value
              default)))
    (error () default)))

(defun valid-env-key-p (key)
  (and (stringp key)
       (> (length key) 0)
       (or (alpha-char-p (char key 0)) (char= (char key 0) #\_))
       (loop for ch across key
             always (or (alphanumericp ch)
                        (member ch '(#\_ #\. #\-) :test #'char=)))))

;;; ---------------------------------------------------------------------------
;;; Files and paths
;;; ---------------------------------------------------------------------------

(defun trim-trailing-slashes (path)
  (let ((p (if (stringp path) path "")))
    (loop while (and (> (length p) 1) (char= (char p (1- (length p))) #\/))
          do (setf p (subseq p 0 (1- (length p)))))
    p))

(defun expand-path (path)
  "Expand a leading ~ and make a relative path absolute.  This is string
arithmetic, not CL pathname parsing: argv tokens may contain [ ] or * and must
not be read as wildcard namestrings."
  (cond ((not (stringp path)) path)
        ((string= path "") path)
        ((char= (char path 0) #\~)
         (path-join (namestring (user-homedir-pathname)) (subseq path 1)))
        ((char= (char path 0) #\/) path)
        (t (path-join (namestring (uiop:ensure-directory-pathname
                                    *default-pathname-defaults*))
                       path))))

(defun normalize-dir (path)
  (trim-trailing-slashes (expand-path path)))

(defun path-join (directory name)
  "Join two path strings without expanding either side.  Composition must not
reinterpret a relative first argument against the process default."
  (let ((dir (trim-trailing-slashes (or directory ""))))
    (cond ((string= dir "") name)
          ((string= dir "/") (concatenate 'string "/" name))
          (t (concatenate 'string dir "/" name)))))

(defun path-basename (path)
  (let* ((p (normalize-dir path))
         (slash (position #\/ p :from-end t)))
    (if slash (subseq p (1+ slash)) p)))

(defun path-directory (path)
  (let* ((p (normalize-dir path))
         (slash (position #\/ p :from-end t)))
    (if (and slash (> slash 0)) (subseq p 0 slash) "/")))

(defun file-exists-p (path)
  (not (null (probe-file (expand-path path)))))

(defun directory-entry-names (directory)
  "All names in DIRECTORY except . and .., sorted.  Unlike DIRECTORY, this
includes dotfiles and does not interpret wildcards."
  (handler-case
      (let ((dir (sb-posix:opendir (expand-path directory))))
        (unwind-protect
             (loop for entry = (sb-posix:readdir dir)
                   while (not (zerop (sb-sys:sap-int (sb-alien:alien-sap entry))))
                   for name = (sb-posix:dirent-name entry)
                   unless (member name '("." "..") :test #'string=)
                     collect name into names
                   finally (return (sort names #'string<)))
          (sb-posix:closedir dir)))
    (error () '())))

(defun regular-file-p (path)
  "True for a regular file after following symlinks."
  (let ((kind (path-kind path)))
    (or (eq kind :file)
        (and (eq kind :link)
             (let ((target (ignore-errors (probe-file (expand-path path)))))
               (and target
                    (eq (path-kind (namestring target)) :file)))))))

(defun path-kind (path)
  "Return :file, :dir, :link, :other or nil, without following symlinks."
  (handler-case
      (let ((mode (sb-posix:stat-mode (sb-posix:lstat (expand-path path)))))
        (cond ((sb-posix:s-isdir mode) :dir)
              ((sb-posix:s-isreg mode) :file)
              ((sb-posix:s-islnk mode) :link)
              (t :other)))
    (error () nil)))

(defun read-file-octets (path &key (limit (* 4 1024 1024)))
  (handler-case
      (with-open-file (in (expand-path path) :direction :input
                                             :element-type '(unsigned-byte 8)
                                             :if-does-not-exist nil)
        (when in
          (let ((size (ignore-errors (file-length in))))
            (if (and size (> size 0) (> size limit))
                (let ((buffer (make-array limit :element-type '(unsigned-byte 8))))
                  (read-sequence buffer in)
                  buffer)
                (let ((content (make-array 0 :element-type '(unsigned-byte 8)
                                                    :adjustable t :fill-pointer 0))
                      (buffer (make-array 8192 :element-type '(unsigned-byte 8))))
                  (loop
                    (let ((count (read-sequence buffer in)))
                      (when (zerop count) (return))
                      (let ((take (min count (- limit (fill-pointer content)))))
                        (loop for i below take
                              do (vector-push-extend (aref buffer i) content))
                        (when (>= (fill-pointer content) limit) (return)))))
                  content)))))
    (error () nil)))

(defun read-file-string (path &key (limit (* 4 1024 1024)))
  "Read PATH as UTF-8, replacing undecodable bytes with ?.  NIL if unreadable."
  (let ((octets (read-file-octets path :limit limit)))
    (and octets
         (sb-ext:octets-to-string octets
                                   :external-format '(:utf-8 :replacement #\?)))))

(defun write-text-file (path text)
  (ensure-directories-exist (expand-path path))
  (with-open-file (out (expand-path path) :direction :output
                                          :if-exists :supersede
                                          :if-does-not-exist :create
                                          :external-format :utf-8)
    (write-string text out))
  path)

(defun file-relative-p (path root)
  (let ((p (normalize-dir (expand-path path)))
        (r (normalize-dir (expand-path root))))
    (or (string= p r)
        (starts-with-p (concatenate 'string r "/") p))))

(defun walk-files (root &key (max-depth 4) (max-files 2000)
                            (accept (constantly t))
                            (skip-directories *skip-directory-names*))
  "Collect accepted files under ROOT, sorted.  Returns (values files truncated-p).
Symlinks are not followed.  Limits make a scan bounded on a large home."
  (let ((root (normalize-dir (expand-path root)))
        (files '())
        (accepted 0)
        (truncated nil))
    (labels ((walk (directory depth)
               (when (and (not truncated) (<= depth max-depth))
                 (dolist (name (directory-entry-names directory))
                   (when truncated (return))
                   (let ((path (path-join directory name)))
                     (case (path-kind path)
                       (:dir
                        (unless (member (string-downcase name) skip-directories
                                        :test #'string=)
                          (walk path (1+ depth))))
                       (:file
                        (when (funcall accept path name)
                          (incf accepted)
                          (if (> accepted max-files)
                              (setf truncated t)
                              (push path files))))))))))
      (case (path-kind root)
        (:file (setf files (list root)))
        (:dir (walk root 0))
        (t nil))
      (values (sort files #'string<) truncated))))

;;; ---------------------------------------------------------------------------
;;; Secret-bearing names (values are never stored)
;;; ---------------------------------------------------------------------------

(defparameter *secret-exact-keys*
  '("TOKEN" "SECRET" "PASSWORD" "PASSWD" "PASSPHRASE" "PASS" "CREDENTIAL"
    "CREDENTIALS" "AUTH" "AUTHORIZATION" "COOKIE" "COOKIES" "DSN" "KEY"
    "APIKEY" "PRIVATEKEY" "BEARER" "PGPASSWORD" "MYSQL_PWD"
    "DATABASE_URL" "DB_URL" "REDIS_URL" "POSTGRES_URL" "MONGODB_URI"
    "MONGO_URI" "CONNECTION_STRING") "Names that are secret on their own.")

(defparameter *secret-suffixes*
  '("_TOKEN" "_SECRET" "_PASSWORD" "_PASSWD" "_PASSPHRASE" "_PASS"
    "_API_KEY" "_APIKEY" "_ACCESS_KEY" "_PRIVATE_KEY" "_SECRET_KEY"
    "_SIGNING_KEY" "_ENCRYPTION_KEY" "_CLIENT_SECRET" "_CLIENT_KEY"
    "_CREDENTIAL" "_CREDENTIALS" "_AUTH" "_AUTHORIZATION" "_AUTH_TOKEN"
    "_SESSION_TOKEN" "_COOKIE" "_DSN" "_CONNECTION_STRING" "_KEY")
  "Suffixes that make a variable name secret-bearing.")

(defparameter *secret-prefixes*
  '("AWS_SECRET" "AWS_SESSION" "GITHUB_TOKEN" "GH_TOKEN")
  "Prefixes that make a variable name secret-bearing.")

(defparameter *non-secret-keys*
  '("SSH_AUTH_SOCK" "GPG_AGENT_INFO" "KEYBOARD" "KEY_ID" "PUBLIC_KEY"
    "SSH_PUBLIC_KEY" "GPG_KEY" "KEYRING")
  "Names that look secret but are not credentials.")

(defparameter *placeholder-values*
  '("changeme" "change-me" "change_me" "replaceme" "replace-me" "replace_me"
    "todo" "tbd" "xxx" "xxxx" "dummy" "example" "redacted" "null" "none"
    "your-key" "your_key" "your-token" "your_token" "your-api-key"
    "your_api_key") "Values that mean the field was never filled in.")

(defun strip-quotes (string)
  (let ((s (trim string)))
    (if (and (>= (length s) 2)
             (member (char s 0) '(#\" #\') :test #'char=)
             (char= (char s 0) (char s (1- (length s)))))
        (subseq s 1 (1- (length s)))
        s)))

(defun secret-key-p (key)
  "T when KEY names something that normally carries a credential.  Public keys,
agent sockets and key identifiers are explicitly excluded."
  (let ((name (string-upcase (trim key))))
    (and (> (length name) 0)
         (not (member name *non-secret-keys* :test #'string=))
         (not (contains-p "PUBLIC" name))
         (not (null (or (member name *secret-exact-keys* :test #'string=)
                        (some (lambda (suffix) (ends-with-p suffix name)) *secret-suffixes*)
                        (some (lambda (prefix) (starts-with-p prefix name)) *secret-prefixes*)))))))

(defun placeholder-value-p (value)
  "T when VALUE looks like an unfilled template rather than a live credential."
  (let* ((s (string-downcase (strip-quotes value)))
         (space (position #\Space s))
         (s (if (and space
                      (member (subseq s 0 space) '("bearer" "basic" "token")
                              :test #'string=))
                (trim (subseq s (1+ space)))
                s)))
    (not (null (or (string= s "")
                   (and (starts-with-p "<" s) (ends-with-p ">" s))
                   (starts-with-p "${" s)
                   (member s *placeholder-values* :test #'string=)
                   (some (lambda (prefix) (starts-with-p prefix s))
                         '("your_" "your-" "replace_" "replace-" "example_" "example-"
                           "xxxx" "****" "...."))
                   (and (> (length s) 0)
                        (every (lambda (ch) (member ch '(#\x #\X #\* #\. #\- #\_ #\? ) :test #'char=)) s))
                   (< (length s) 4))))))

(defun split-whitespace (string)
  (remove-if #'blankp
             (split-string (substitute #\Space #\Tab string) #\Space)))

;;; ---------------------------------------------------------------------------
;;; HTML and JSON encoding
;;; ---------------------------------------------------------------------------

(defun escape-html (string)
  (with-output-to-string (out)
    (loop for ch across (if (stringp string) string (princ-to-string string))
          do (case ch
               (#\& (write-string "&amp;" out))
               (#\< (write-string "&lt;" out))
               (#\> (write-string "&gt;" out))
               (#\" (write-string "&quot;" out))
               (#\' (write-string "&#39;" out))
               (t (write-char ch out))))))

(defun write-json-string (string out)
  (write-char #\" out)
  (loop for ch across string
        do (case ch
             (#\" (write-string "\\\"" out))
             (#\\ (write-string "\\\\" out))
             (#\Newline (write-string "\\n" out))
             (#\Return (write-string "\\r" out))
             (#\Tab (write-string "\\t" out))
             (t (if (< (char-code ch) 32)
                    (format out "\\u~4,'0x" (char-code ch))
                    (write-char ch out)))))
  (write-char #\" out))

(defun write-json (value out)
  (cond
    ((eq value :null) (write-string "null" out))
    ((eq value :true) (write-string "true" out))
    ((eq value :false) (write-string "false" out))
    ((null value) (write-string "null" out))
    ((stringp value) (write-json-string value out))
    ((integerp value) (format out "~d" value))
    ((floatp value) (format out "~,3f" value))
    ((and (consp value) (eq (car value) :object))
     (write-char #\{ out)
     (loop for (key val) on (cdr value) by #'cddr
           for first = t then nil
           do (unless first (write-char #\, out))
              (write-json-string (string key) out)
              (write-char #\: out)
              (write-json val out))
     (write-char #\} out))
    ((and (consp value) (eq (car value) :array))
     (write-char #\[ out)
     (loop for item in (cdr value)
           for first = t then nil
           do (unless first (write-char #\, out))
              (write-json item out))
     (write-char #\] out))
    ((symbolp value) (write-json-string (string-downcase (symbol-name value)) out))
    (t (write-json-string (princ-to-string value) out))))

(defun json-encode (value)
  (with-output-to-string (out) (write-json value out)))

(defun jobj (&rest key-values)
  "Build a JSON object from alternating key/value arguments."
  (cons :object key-values))

(defun jarr (&rest items)
  "Build a JSON array from ITEMS."
  (cons :array items))

;;; ---------------------------------------------------------------------------
;;; Executable resolution
;;; ---------------------------------------------------------------------------

(defun executable-path (name)
  "Absolute path for NAME, searching PATH plus common user/Homebrew bins.
GUI and systemd launches often have a short PATH, so the fallback matters."
  (let* ((home (namestring (user-homedir-pathname)))
         (directories (append (remove-if #'blankp
                                         (split-string (or (getenv "PATH") "") #\:))
                              (list (path-join home ".local/bin")
                                    "/usr/local/bin" "/usr/bin" "/bin"
                                    "/home/linuxbrew/.linuxbrew/bin"
                                    (path-join home ".linuxbrew/bin")))))
    (loop for directory in (remove-duplicates directories :test #'string=)
          for candidate = (path-join directory name)
          when (regular-file-p candidate)
            return candidate)))

;;; ---------------------------------------------------------------------------
;;; Bounded process execution
;;; ---------------------------------------------------------------------------

(defstruct (proc-result (:conc-name proc-result-))
  (argv '())
  (exit nil)
  (stdout "")
  (stderr "")
  (timed-out-p nil)
  (duration-ms 0)
  (error nil))

(deftype run-result () 'proc-result)

(defun temp-path (suffix)
  (let ((n (sb-thread:with-mutex (*temp-lock*) (incf *temp-counter*))))
    (format nil "/tmp/nhi-gate-~d-~d.~a" (sb-posix:getpid) n suffix)))

(defun run-bounded (argv &key (timeout 3.0) directory environment
                         (max-output 65536))
  "Run ARGV without a shell, capture combined stdout/stderr, and never wait
longer than TIMEOUT seconds.  A missing executable is reported in the result
instead of signalling.  The caller decides how to interpret the exit code."
  (if (or (null argv) (not (stringp (first argv))))
      (make-proc-result :error "empty command")
      (let ((path (temp-path "out"))
            (start (monotonic-millis))
            (timed-out nil)
            (error-message nil)
            (exit nil)
            (stdout ""))
        (unwind-protect
             (handler-case
                 (let* ((program (first argv))
                        (resolved (or (and (not (contains-p "/" program))
                                           (executable-path program))
                                      program))
                        (process (sb-ext:run-program
                                 resolved (rest argv)
                                 :search t
                                 :wait nil
                                 :output path
                                 :if-output-exists :supersede
                                 :error :output
                                 :external-format :utf-8
                                 :directory directory
                                 :environment environment)))
                   (let ((deadline (+ (get-internal-real-time)
                                      (round (* timeout internal-time-units-per-second)))))
                     (loop while (and (sb-ext:process-alive-p process)
                                      (< (get-internal-real-time) deadline))
                           do (sleep 0.01)))
                   (when (sb-ext:process-alive-p process)
                     (setf timed-out t)
                     (ignore-errors (sb-ext:process-kill process 9)))
                   (sb-ext:process-wait process)
                   (setf exit (sb-ext:process-exit-code process))
                   (sb-ext:process-close process))
               (error (condition)
                 (setf error-message (princ-to-string condition))))
          (setf stdout (or (read-file-string path :limit max-output) ""))
          (ignore-errors (delete-file path)))
        (make-proc-result :argv argv
                          :exit exit
                          :stdout stdout
                          :timed-out-p timed-out
                          :duration-ms (- (monotonic-millis) start)
                          :error error-message))))

(defun run-ok-p (result)
  (and result
       (null (proc-result-error result))
       (not (proc-result-timed-out-p result))
       (eql 0 (proc-result-exit result))))

(defun first-line (string)
  (let ((newline (position #\Newline string)))
    (trim (if newline (subseq string 0 newline) string))))

