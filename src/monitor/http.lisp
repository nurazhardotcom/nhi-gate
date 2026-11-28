;;;; src/monitor/http.lisp --- a small loopback-only HTTP/1.1 server
;;;;
;;;; No external HTTP library: SB-BSD-SOCKETS + one thread per connection.
;;;; Requests are bounded (line length, header count, body size, stream timeout)
;;;; and the listener is bound to 127.0.0.1 by construction, never 0.0.0.0.

(eval-when (:compile-toplevel :load-toplevel :execute)
  (require :sb-bsd-sockets))

(in-package #:nhi-gate.monitor)

(define-condition http-error (error)
  ((status :initarg :status :reader http-error-status)
   (message :initarg :message :reader http-error-message))
  (:report (lambda (condition stream)
             (format stream "~a" (http-error-message condition)))))

(defun http-fail (status message)
  (error 'http-error :status status :message message))

(defstruct http-request
  (method "GET")
  (target "/")
  (path "/")
  (query '())
  (headers '())
  (body ""))

(defstruct http-response
  (status 200)
  (content-type "text/html; charset=utf-8")
  (body "")
  (headers '()))

(defstruct server
  socket
  port
  thread
  (running-p nil))

(defvar *server* nil)
(defvar *static-lock* (sb-thread:make-mutex :name "nhi-gate static cache"))
(defvar *static-cache* (make-hash-table :test #'equal))

(defparameter *static-files*
  '(("htmx.min.js" . "text/javascript; charset=utf-8"))
  "Only these exact names are served; no path traversal is possible.")

(defparameter *max-request-line* 8192)
(defparameter *max-headers* 64)
(defparameter *max-body* 65536)
(defparameter *stream-timeout* 6)

;;; ---------------------------------------------------------------------------
;;; Request parsing
;;; ---------------------------------------------------------------------------

(defun url-decode (string)
  (with-output-to-string (out)
    (loop with index = 0
          while (< index (length string))
          for ch = (char string index)
          do (cond
               ((char= ch #\+) (write-char #\Space out) (incf index))
               ((and (char= ch #\%) (< (+ index 2) (length string)))
                (let ((code (parse-number (subseq string (1+ index) (+ index 3)) nil)))
                  (if (and code (< code 256))
                      (write-char (code-char code) out)
                      (write-char ch out))
                  (incf index 3)))
               (t (write-char ch out) (incf index))))))

(defun parse-params (string)
  (when (and string (not (string= string "")))
    (loop for pair in (split-string string "&")
          for eq = (position #\= pair)
          when (> (length pair) 0)
            collect (cons (url-decode (if eq (subseq pair 0 eq) pair))
                          (url-decode (if eq (subseq pair (1+ eq)) ""))))))

(defun split-target (target)
  "Return (values PATH QUERY-ALIST).  Accepts origin-form and absolute-form."
  (let ((target (or target "/")))
    (let ((scheme (search "://" target)))
      (when scheme
        (let ((slash (position #\/ target :start (+ scheme 3))))
          (setf target (if slash (subseq target slash) "/")))))
    (let* ((question (position #\? target))
           (path (if question (subseq target 0 question) target))
           (query (if question (subseq target (1+ question)) "")))
      (values (let ((decoded (url-decode (if (string= path "") "/" path))))
                (if (starts-with-p "/" decoded) decoded (concatenate 'string "/" decoded)))
              (parse-params query)))))

(defun read-request-line (stream)
  (dotimes (attempt 3 nil)
    (let ((line (read-line stream nil nil)))
      (when (null line) (return nil))
      (let ((clean (string-right-trim '(#\Return) line)))
        (unless (string= clean "") (return clean))))))

(defun read-headers (stream)
  (let ((headers '())
        (count 0))
    (loop
      (let ((line (read-line stream nil nil)))
        (when (null line) (return (nreverse headers)))
        (let ((clean (string-right-trim '(#\Return) line)))
          (when (string= clean "") (return (nreverse headers)))
          (incf count)
          (when (> count *max-headers*)
            (http-fail 431 "too many request headers"))
          (let ((colon (position #\: clean)))
            (when colon
              (push (cons (string-downcase (trim (subseq clean 0 colon)))
                          (trim (subseq clean (1+ colon))))
                    headers))))))))

(defun read-body (stream headers)
  (let ((encoding (cdr (assoc "transfer-encoding" headers :test #'string=)))
        (length-header (cdr (assoc "content-length" headers :test #'string=))))
    (cond
      ((and encoding (find-ci "chunked" encoding))
       (http-fail 411 "chunked request bodies are not supported"))
      ((null length-header) "")
      (t
       (let ((length (parse-number length-header -1)))
         (unless (and (integerp length) (>= length 0) (<= length *max-body*))
           (http-fail 413 "request body is too large"))
         (let ((body (make-string length)))
           (loop with offset = 0
                 while (< offset length)
                 for count = (read-sequence body stream :start offset)
                 do (if (zerop count)
                        (return)
                        (incf offset count)))
           body))))))

(defun read-http-request (stream)
  (let ((line (read-request-line stream)))
    (when line
      (when (> (length line) *max-request-line*)
        (http-fail 414 "request line is too long"))
      (let ((parts (split-whitespace line)))
        (unless (>= (length parts) 2)
          (http-fail 400 "malformed request line"))
        (let* ((method (string-upcase (first parts)))
               (target (second parts)))
          (multiple-value-bind (path query) (split-target target)
            (let* ((headers (read-headers stream))
                   (body (read-body stream headers)))
              (make-http-request :method method :target target :path path
                                 :query query :headers headers :body body))))))))

(defun header-value (request name)
  (cdr (assoc (string-downcase name) (http-request-headers request)
              :test #'string=)))

(defun request-params (request)
  (append (http-request-query request)
          (parse-params (http-request-body request))))

(defun param (params name)
  (cdr (assoc name params :test #'string=)))

;;; ---------------------------------------------------------------------------
;;; Responses
;;; ---------------------------------------------------------------------------

(defun respond (status content-type body &key headers)
  (make-http-response :status status :content-type content-type
                      :body (or body "") :headers headers))

(defun html-response (body &key (status 200) headers)
  (respond status "text/html; charset=utf-8" body :headers headers))

(defun text-response (body &key (status 200) headers)
  (respond status "text/plain; charset=utf-8" body :headers headers))

(defun json-response (body &key (status 200) headers)
  (respond status "application/json; charset=utf-8" body :headers headers))

(defun not-found ()
  (html-response "<!doctype html><h1>404</h1><p>No such route.</p>" :status 404))

(defun method-not-allowed ()
  (html-response "<!doctype html><h1>405</h1><p>Method not allowed.</p>" :status 405))

(defun reason-phrase (status)
  (case status
    (200 "OK") (204 "No Content") (400 "Bad Request") (404 "Not Found")
    (405 "Method Not Allowed") (411 "Length Required")
    (413 "Payload Too Large") (414 "URI Too Long") (431 "Request Header Fields Too Large")
    (500 "Internal Server Error") (503 "Service Unavailable") (t "OK")))

(defun write-http-response (stream response &key head-p)
  (let* ((body (or (http-response-body response) ""))
         (octets (sb-ext:string-to-octets body :external-format :utf-8))
         (length (length octets))
         (crlf (format nil "~C~C" #\Return #\Linefeed)))
    (format stream "HTTP/1.1 ~d ~a~a" (http-response-status response)
            (reason-phrase (http-response-status response)) crlf)
    (format stream "Content-Type: ~a~a" (http-response-content-type response) crlf)
    (format stream "Content-Length: ~d~a" length crlf)
    (format stream "Connection: close~a" crlf)
    (format stream "Server: nhi-gate/~a~a" *version* crlf)
    (format stream "Date: ~a~a" (iso-utc (now-unix)) crlf)
    (format stream "X-Content-Type-Options: nosniff~a" crlf)
    (format stream "Referrer-Policy: no-referrer~a" crlf)
    (format stream "Cache-Control: no-store~a" crlf)
    (format stream "Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'~a" crlf)
    (dolist (header (http-response-headers response))
      (format stream "~a: ~a~a" (car header) (cdr header) crlf))
    (format stream "~a" crlf)
    (unless head-p (write-string body stream))
    (force-output stream)))

;;; ---------------------------------------------------------------------------
;;; Static assets
;;; ---------------------------------------------------------------------------

(defun static-response (name)
  (let ((type (cdr (assoc name *static-files* :test #'string=))))
    (if (null type)
        (not-found)
        (let ((body (read-file-string
                     (path-join (project-root) (path-join "assets" name))
                     :limit (* 512 1024))))
          (if body
              (respond 200 type body)
              (not-found))))))

;;; Routing
;;; ---------------------------------------------------------------------------

(defun health-json (snapshot)
  (json-encode (jobj "ok" :true
                      "version" *version*
                      "generated" (snapshot-generated-iso snapshot)
                      "risk" (string-downcase (symbol-name (snapshot-risk snapshot)))
                      "agents" (length (snapshot-agents snapshot))
                      "bound" "127.0.0.1")))

(defun action-response (result)
  (html-response (feedback-fragment result)
                 :headers '(("HX-Trigger" . "nhiRefresh"))))

(defun handle-action (request)
  (let* ((path (http-request-path request))
         (params (request-params request))
         (confirmed (string= (or (param params "confirm") "") "yes")))
    (cond
      ((string= path "/actions/refresh")
       (invalidate-snapshot)
       (action-response (list :ok t :message "Snapshot invalidated; fragments will rebuild.")))
      ((not confirmed)
       (html-response (confirmation-fragment) :status 400
                      :headers '(("HX-Trigger" . "nhiRefresh"))))
      ((string= path "/actions/clear-ssh")
       (action-response (clear-ssh-identities)))
      ((string= path "/actions/kill")
       (action-response (kill-agent (param params "pid"))))
      ((string= path "/actions/sandbox")
       (action-response (run-sandbox (param params "preset"))))
      (t (not-found)))))

(defun route-request (request)
  (let ((path (http-request-path request))
        (method (http-request-method request)))
    (cond
      ((and (string= path "/") (member method '("GET" "HEAD") :test #'string=))
       (html-response (index-page (current-snapshot))))
      ((string= path "/fragments/status")
       (html-response (status-fragment (current-snapshot))))
      ((string= path "/fragments/summary")
       (html-response (summary-fragment (current-snapshot))))
      ((string= path "/fragments/matrix")
       (html-response (matrix-fragment (current-snapshot))))
      ((string= path "/fragments/agents")
       (html-response (agents-fragment (current-snapshot))))
      ((string= path "/fragments/actions")
       (html-response (actions-fragment (current-snapshot))))
      ((string= path "/api/status")
       (text-response (format nil "~a~%" (status-line (current-snapshot)))))
      ((string= path "/api/snapshot")
       (json-response (snapshot-json (current-snapshot))))
      ((string= path "/api/health")
       (json-response (health-json (current-snapshot))))
      ((string= path "/robots.txt")
       (text-response (format nil "User-agent: *~%Disallow: /~%")))
      ((string= path "/static/htmx.min.js")
       (static-response "htmx.min.js"))
      ((string= path "/favicon.ico")
       (respond 204 "image/x-icon" ""))
      ((starts-with-p "/actions/" path)
       (if (string= method "POST") (handle-action request) (method-not-allowed)))
      (t (not-found)))))

;;; ---------------------------------------------------------------------------
;;; Connection handling and listener
;;; ---------------------------------------------------------------------------

(defun handle-connection (client)
  (let ((stream nil))
    (unwind-protect
         (handler-case
             (progn
               (setf stream (sb-bsd-sockets:socket-make-stream
                             client :input t :output t
                                    :element-type 'character
                                    :external-format :utf-8
                                    :buffering :full
                                    :timeout *stream-timeout*))
               (let ((request (read-http-request stream)))
                 (if (null request)
                     (write-http-response stream
                                           (html-response "<h1>400</h1><p>Empty request.</p>"
                                                          :status 400))
                     (write-http-response stream (route-request request)
                                           :head-p (string= (http-request-method request) "HEAD")))))
           (http-error (condition)
             (when stream
               (ignore-errors
                 (write-http-response
                  stream
                  (html-response (format nil "<h1>~d</h1><p>~a</p>"
                                         (http-error-status condition)
                                         (escape-html (http-error-message condition)))
                                 :status (http-error-status condition))))))
           (error (condition)
             (format *error-output* "~&nhi-gate request error: ~a~%" condition)
             (when stream
               (ignore-errors
                 (write-http-response stream
                                       (html-response "<h1>500</h1><p>Internal error.</p>"
                                                      :status 500))))))
      (when stream (ignore-errors (close stream)))
      (ignore-errors (sb-bsd-sockets:socket-close client)))))

(defun accept-loop (server)
  (loop while (server-running-p server)
        do (handler-case
               (let ((client (sb-bsd-sockets:socket-accept (server-socket server))))
                 (sb-thread:make-thread (lambda () (handle-connection client))
                                         :name "nhi-gate client"))
             (error (condition)
               (unless (server-running-p server) (return))
               (format *error-output* "~&nhi-gate accept error: ~a~%" condition)
               (sleep 0.05)))))

(defun start-server (&key (port 8080) (background nil) (offline *offline-p*))
  "Listen on 127.0.0.1:PORT.  With BACKGROUND, return the SERVER immediately."
  (when (and *server* (server-running-p *server*))
    (error "nhi-gate is already listening on port ~d" (server-port *server*)))
  (unless (and (integerp port) (<= 0 port) (<= port 65535))
    (error "invalid port: ~a" port))
  (let ((socket (make-instance 'sb-bsd-sockets:inet-socket
                               :type :stream :protocol :tcp)))
    (setf (sb-bsd-sockets:sockopt-reuse-address socket) t)
    (sb-bsd-sockets:socket-bind socket
                                 (sb-bsd-sockets:make-inet-address "127.0.0.1")
                                 port)
    (sb-bsd-sockets:socket-listen socket 32)
    (multiple-value-bind (address actual-port)
        (sb-bsd-sockets:socket-name socket)
      (declare (ignore address))
      (let* ((server (make-server :socket socket :port actual-port :running-p t))
             (thread (sb-thread:make-thread
                      (lambda () (accept-loop server))
                      :name (format nil "nhi-gate server ~d" actual-port))))
        (setf (server-thread server) thread
              *server* server
              *offline-p* offline)
        (if background
            server
            (progn (sb-thread:join-thread thread) server))))))

(defun stop-server (&optional (server *server*))
  (when server
    (setf (server-running-p server) nil)
    (ignore-errors (sb-bsd-sockets:socket-close (server-socket server)))
    (let ((thread (server-thread server)))
      (when (and thread (not (eq thread sb-thread:*current-thread*)))
        (ignore-errors (sb-thread:join-thread thread :timeout 2))))
    (when (eq server *server*) (setf *server* nil)))
  t)

(defun serve (&key (port 8080) (offline nil))
  (let ((server (start-server :port port :background t :offline offline)))
    (format t "nhi-gate ~a listening on http://127.0.0.1:~d~@[ (offline)~]~%"
            *version* (server-port server) offline)
    (finish-output)
    (handler-case
        (sb-thread:join-thread (server-thread server))
      (sb-sys:interactive-interrupt () (stop-server server)))
    server))
