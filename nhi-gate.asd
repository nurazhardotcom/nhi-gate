;;;; nhi-gate.asd --- ASDF system definition for Non-Human Identity Gateway

(asdf:defsystem "nhi-gate"
  :description "Non-Human Identity (NHI) Policy Decision & Enforcement Point + Upstream Key-Isolation Proxy"
  :author "nhi-gate"
  :license "MIT"
  :version "0.1.0"
  :serial t
  :depends-on ("ironclad"
               "yason"
               "babel"
               "bordeaux-threads"
               "dexador")
  :pathname "src"
  :components ((:file "package")
               ;; Slice 1: Cryptographic & Protocol Core
               (:file "crypto")
               (:file "oidc")
               (:file "nhi-token")
               ;; Slice 2: Deterministic PARC Policy Engine & Audit Hash Chain
               (:file "policy")
               ;; Slice 3 (next): (:file "proxy") (:file "server")
               ;; Slice 4 (next): (:file "store") (:file "store-firestore") (:file "main")
               )
  :in-order-to ((asdf:test-op (asdf:test-op "nhi-gate/tests"))))

(asdf:defsystem "nhi-gate/tests"
  :description "Unit and cryptographic interoperability tests for nhi-gate"
  :depends-on ("nhi-gate" "fiveam")
  :pathname "test"
  :components ((:file "suite"))
  :perform (asdf:test-op (op c)
             (declare (ignore op c))
             (let ((results (uiop:symbol-call :nhi-gate/tests :run-suite)))
               (unless (uiop:symbol-call :fiveam :results-status results)
                 (error "nhi-gate test suite failed.")))))
