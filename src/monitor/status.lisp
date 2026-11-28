;;;; src/monitor/status.lisp --- the single-line surface
;;;;
;;;; One line, fixed field order, no ANSI colour and no locale-dependent text:
;;;;   [NHI: HIGH RISK | 3 Tokens Live | Host | 2 agents, 1 permissive]
;;;; KDE Plasma command widgets, Waybar and tmux all read this verbatim.

(in-package #:nhi-gate.monitor)

(defun render-status-line (level token-count environment
                           &key (agent-count 0) (permissive-count 0) minimal)
  "Pure formatter, so the status contract is testable without a host."
  (format nil "[NHI: ~a | ~d ~a Live | ~a~@[ | ~a~]]"
          (risk-status-phrase level)
          token-count
          (if (= token-count 1) "Token" "Tokens")
          environment
          (unless minimal
            (if (zerop agent-count)
                "0 agents"
                (format nil "~d ~a, ~d permissive"
                        agent-count
                        (if (= agent-count 1) "agent" "agents")
                        permissive-count)))))

(defun status-line (snapshot &key minimal)
  "Render SNAPSHOT as the status-bar line.  Never signals on a partial snapshot."
  (if (null snapshot)
      (render-status-line :low 0 "Host" :minimal minimal)
      (let ((counts (snapshot-counts snapshot)))
        (render-status-line (snapshot-risk snapshot)
                            (snapshot-live-token-count snapshot)
                            (snapshot-env-tag snapshot)
                            :agent-count (or (getf counts :agents) 0)
                            :permissive-count (or (getf counts :permissive-agents) 0)
                            :minimal minimal))))

(defun status-exit-code (snapshot)
  "0 for LOW/ISOLATED, 1 for MEDIUM, 2 for HIGH.  Only used with --exit-code."
  (case (and snapshot (snapshot-risk snapshot))
    (:medium 1)
    (:high 2)
    (t 0)))
