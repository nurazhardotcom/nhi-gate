;;;; nhi-gate.asd --- ASDF definitions
;;;;
;;;; "nhi-gate" is the local-first blast-radius monitor (zero external
;;;; dependencies, SBCL + POSIX only).  The system "nhi-gate/tests" is the
;;;; check suite.  The Slice 1-2 NHI gateway lives in its own repository:
;;;; https://github.com/nurazhardotcom/nhi-gateway

(asdf:defsystem "nhi-gate"
  :description "Deterministic, local-first NHI and coding-agent privilege/blast-radius monitor"
  :author "nhi-gate"
  :license "MIT"
  :version "0.2.0"
  :serial t
  :pathname "src/monitor/"
  :components ((:file "packages")
               (:file "util")
               (:file "proc")
               (:file "expose")
               (:file "risk")
               (:file "creds")
               (:file "snapshot")
               (:file "status")
               (:file "control")
               (:file "ui")
               (:file "http")
               (:file "main"))
  :in-order-to ((asdf:test-op (asdf:test-op "nhi-gate/tests"))))

(asdf:defsystem "nhi-gate/tests"
  :description "Unit and integration tests for the nhi-gate monitor"
  :depends-on ("nhi-gate")
  :pathname "test/"
  :components ((:file "monitor-suite"))
  :perform (asdf:test-op (operation component)
             (declare (ignore operation component))
             (unless (uiop:symbol-call :nhi-gate.monitor.tests :run-suite)
               (error "nhi-gate/tests failed"))))

;;; ---------------------------------------------------------------------------
