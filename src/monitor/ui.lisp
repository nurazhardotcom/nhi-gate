;;;; src/monitor/ui.lisp --- HTML fragments for the localhost HTMX page
;;;;
;;;; Every dynamic string passes through escape-html.  Secret *values* never
;;;; reach this layer: the snapshot only carries key names and locations.

(in-package #:nhi-gate.monitor)

(defparameter *page-css* "
:root { color-scheme: dark; --bg:#0b0e14; --card:#131824; --line:#243049;
        --ink:#d7dde8; --muted:#8b98ad; --low:#2e7d32; --medium:#b26a00;
        --high:#b3261e; --isolated:#1565c0; --accent:#5aa9ff; }
* { box-sizing: border-box; }
body { margin:0; background:var(--bg); color:var(--ink);
       font:14px/1.5 ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; }
.top { display:flex; gap:16px; align-items:center; justify-content:space-between;
       flex-wrap:wrap; padding:14px 22px; border-bottom:1px solid var(--line);
       background:#0e1320; position:sticky; top:0; z-index:5; }
.brand { font-weight:700; letter-spacing:0.04em; font-size:16px; }
.brand .version { color:var(--muted); font-weight:400; font-size:12px; margin-left:6px; }
.statusbar { display:block; padding:6px 10px; border:1px solid var(--line);
             border-radius:6px; background:#0a0d15; color:var(--accent);
             white-space:nowrap; overflow-x:auto; max-width:100%; font-size:13px; }
main { max-width:1280px; margin:0 auto; padding:8px 16px 40px; }
.card { background:var(--card); border:1px solid var(--line); border-radius:10px;
        padding:18px; margin:16px 0; }
h1,h2,h3 { margin:0 0 10px; font-weight:650; }
h2 { font-size:15px; letter-spacing:0.03em; text-transform:uppercase; color:#b9c6db; }
h3 { font-size:13px; color:#b9c6db; }
p { margin:8px 0; }
.muted { color:var(--muted); }
.risk-row { display:flex; gap:16px; align-items:center; flex-wrap:wrap; }
.risk-badge { min-width:150px; text-align:center; padding:14px 18px; border-radius:8px;
              font-weight:800; font-size:20px; letter-spacing:0.06em; color:#fff; }
.risk-badge.low { background:var(--low); } .risk-badge.medium { background:var(--medium); }
.risk-badge.high { background:var(--high); } .risk-badge.isolated { background:var(--isolated); }
.risk-badge.unknown { background:#444; }
.risk-copy { flex:1; min-width:240px; }
.risk-copy h2 { margin:0; text-transform:none; font-size:18px; color:var(--ink); }
.reasons { margin:10px 0 0; padding-left:20px; }
.reasons li { margin:3px 0; }
.host { color:var(--muted); font-size:12px; }
.warnings { margin-top:10px; color:#e6c07b; }
.warnings ul { margin:6px 0 0; padding-left:20px; }
table { width:100%; border-collapse:collapse; margin-top:10px; font-size:13px; }
th { text-align:left; color:var(--muted); font-weight:600; padding:7px 8px;
     border-bottom:1px solid var(--line); white-space:nowrap; }
td { padding:7px 8px; border-bottom:1px solid #1b2235; vertical-align:top; }
tr:last-child td { border-bottom:0; }
code { background:#0a0d15; border:1px solid #1d2740; border-radius:4px;
       padding:1px 5px; color:#c7d6ee; font-size:12px; }
pre { background:#080b12; border:1px solid #1d2740; border-radius:6px; padding:10px;
      overflow:auto; max-height:320px; font-size:12px; color:#c7d6ee; }
.tier { display:inline-block; padding:1px 7px; border-radius:999px; font-size:11px;
        font-weight:700; letter-spacing:0.04em; color:#fff; }
.tier.low { background:var(--low); } .tier.medium { background:var(--medium); }
.tier.high { background:var(--high); } .tier.isolated { background:var(--isolated); }
.tier.unknown { background:#444; }
.pill { display:inline-block; padding:1px 7px; border-radius:999px; font-size:11px;
        border:1px solid var(--line); color:var(--muted); }
.pill.live { color:#7ee787; border-color:#2e5b34; }
.pill.absent, .pill.no-identities, .pill.skipped { color:#9aa7bb; }
.pill.missing, .pill.no-agent, .pill.error { color:#ff9b8f; border-color:#5c2a26; }
.pill.isolated { color:#8ec5ff; border-color:#274b73; }
.flags { color:#e6c07b; font-size:12px; }
button { background:#1b2740; color:var(--ink); border:1px solid #30456b;
         border-radius:6px; padding:7px 12px; font:inherit; cursor:pointer; }
button:hover { border-color:var(--accent); }
button.danger { background:#3a1a18; border-color:#6b2c27; color:#ffb4a9; }
button:disabled { opacity:0.45; cursor:not-allowed; }
select { background:#0a0d15; color:var(--ink); border:1px solid #30456b;
         border-radius:6px; padding:7px 10px; font:inherit; }
.actions-grid { display:grid; grid-template-columns:repeat(auto-fit,minmax(320px,1fr)); gap:16px; }
.action { border:1px solid var(--line); border-radius:8px; padding:14px; background:#101522; }
.action .row { display:flex; gap:10px; align-items:center; flex-wrap:wrap; margin-top:10px; }
.feedback { margin:16px 0; padding:12px 14px; border-radius:8px; border:1px solid var(--line);
            background:#101522; color:var(--muted); }
.feedback.good { border-color:#2e5b34; color:#9be8a4; }
.feedback.bad { border-color:#6b2c27; color:#ffb4a9; }
.feedback strong { margin-right:8px; }
footer { max-width:1280px; margin:0 auto; padding:0 16px 30px; color:var(--muted); font-size:12px; }
.count { color:var(--muted); font-weight:400; font-size:12px; }
@media (max-width:760px) { .top { position:static; } td,th { padding:6px 5px; } }
")

(defun tier-badge (tier)
  (format nil "<span class=\"tier ~a\">~a</span>"
          (level-css tier) (level-label tier)))

(defun status-pill (status)
  (let ((name (string-downcase (symbol-name status))))
    (format nil "<span class=\"pill ~a\">~a</span>" name
            (string-upcase (replace-all "-" " " name)))))

(defun isolation-badge (agent)
  (format nil "<span class=\"pill ~a\">~a</span>"
          (if (agent-isolated-p agent) "isolated" "missing")
          (isolation-label (agent-isolation agent))))

;;; ---------------------------------------------------------------------------
;;; Matrix rows
;;; ---------------------------------------------------------------------------

(defun exposure-source-label (exposure)
  (case (exposure-kind exposure)
    (:process-env "env var")
    (:env-file "config file (.env)")
    (:mcp-json "config file (mcp)")
    (:config-flag "config file (flag)")
    (t "exposure")))

(defun matrix-rows (snapshot)
  (let ((permissive (getf (snapshot-counts snapshot) :permissive-agents))
        (rows '()))
    (dolist (credential (snapshot-credentials snapshot))
      (push (list :source (if (eq (credential-kind credential) :ssh-agent)
                              "SSH agent" "CLI session")
                  :kind (credential-command credential)
                  :detail (credential-detail credential)
                  :status (credential-status credential)
                  :tier (item-tier (credential-kind credential)
                                   (credential-status credential)
                                   :host-p (eq (credential-kind credential) :ssh-agent)
                                   :permissive-p (> (or permissive 0) 0))
                  :key (credential-name credential))
            rows))
    (dolist (agent (snapshot-agents snapshot))
      (dolist (flag (agent-flags agent))
        (push (list :source "process argv"
                    :kind "permissive flag"
                    :detail (format nil "~a · pid ~d" flag (agent-pid agent))
                    :status :live
                    :tier :high
                    :key (format nil "~a~d" flag (agent-pid agent)))
              rows)))
    (dolist (exposure (snapshot-exposures snapshot))
      (push (list :source (exposure-source-label exposure)
                  :kind (case (exposure-kind exposure)
                          (:process-env "ambient variable")
                          (:config-flag "permissive flag")
                          (t "plaintext key"))
                  :detail (format nil "~a · ~a"
                                  (exposure-key exposure)
                                  (exposure-line-label exposure))
                  :status :live
                  :tier (item-tier (exposure-kind exposure) :live)
                  :key (format nil "~a~a" (exposure-key exposure)
                                (or (exposure-path exposure) "")))
            rows))
    (let ((sorted (sort rows
                        (lambda (a b)
                          (let ((ra (level-rank (getf a :tier)))
                                (rb (level-rank (getf b :tier))))
                            (if (= ra rb)
                                (string< (getf a :key) (getf b :key))
                                (> ra rb)))))))
      (if (> (length sorted) 200) (subseq sorted 0 200) sorted))))

(defun matrix-fragment (snapshot)
  (let ((rows (matrix-rows snapshot)))
    (with-output-to-string (out)
      (format out "<section id=\"matrix\" class=\"card\" hx-get=\"/fragments/matrix\" hx-trigger=\"every 5s, nhiRefresh from:body\" hx-swap=\"outerHTML\">~%")
      (format out "<h2>Blast-radius matrix <span class=\"count\">~a</span></h2>~%"
              (plural (length rows) "row"))
      (format out "<p class=\"muted\">Credential sources and exposed names. Values are never rendered.</p>~%")
      (if (null rows)
          (format out "<p class=\"muted\">No credentials or exposed keys detected.</p>~%")
          (progn
            (format out "<table><thead><tr><th>Source</th><th>Kind</th><th>Detail</th><th>Status</th><th>Tier</th></tr></thead><tbody>~%")
            (dolist (row rows)
              (format out "<tr><td>~a</td><td>~a</td><td>~a</td><td>~a</td><td>~a</td></tr>~%"
                      (escape-html (getf row :source))
                      (escape-html (getf row :kind))
                      (escape-html (getf row :detail))
                      (status-pill (getf row :status))
                      (tier-badge (getf row :tier))))
            (format out "</tbody></table>~%")))
      (format out "</section>~%"))))

;;; ---------------------------------------------------------------------------
;;; Agents
;;; ---------------------------------------------------------------------------

(defun agents-fragment (snapshot)
  (let ((agents (snapshot-agents snapshot)))
    (with-output-to-string (out)
      (format out "<section id=\"agents\" class=\"card\" hx-get=\"/fragments/agents\" hx-trigger=\"every 5s, nhiRefresh from:body\" hx-swap=\"outerHTML\">~%")
      (format out "<h2>Active agents <span class=\"count\">~a</span></h2>~%"
              (plural (length agents) "process"))
      (if (null agents)
          (format out "<p class=\"muted\">No coding-agent or MCP processes detected.</p>~%")
          (progn
            (format out "<table><thead><tr><th>PID</th><th>Agent</th><th>Isolation</th><th>Flags</th><th>Command</th><th></th></tr></thead><tbody>~%")
            (dolist (agent agents)
              (format out "<tr><td>~d</td><td>~a</td><td>~a</td><td>~a</td><td><code title=\"~a\">~a</code></td><td>~a</td></tr>~%"
                      (agent-pid agent)
                      (escape-html (agent-label agent))
                      (isolation-badge agent)
                      (if (agent-flags agent)
                          (format nil "<span class=\"flags\">~{~a~^, ~}</span>"
                                  (mapcar #'escape-html (agent-flags agent)))
                          "<span class=\"muted\">-</span>")
                      (escape-html (agent-command-line agent :limit 500))
                      (escape-html (agent-command-line agent :limit 160))
                      (format nil "<button class=\"danger\" hx-post=\"/actions/kill\" hx-vals='{\"pid\":~d,\"confirm\":\"yes\"}' hx-confirm=\"Send SIGTERM to PID ~d (~a)?\" hx-target=\"#feedback\" hx-swap=\"innerHTML\">Kill</button>"
                              (agent-pid agent) (agent-pid agent)
                              (escape-html (agent-label agent)))))
            (format out "</tbody></table>~%")))
      (format out "</section>~%"))))

;;; ---------------------------------------------------------------------------
;;; Summary and status
;;; ---------------------------------------------------------------------------

(defun summary-fragment (snapshot)
  (let* ((risk (snapshot-risk snapshot))
         (counts (snapshot-counts snapshot))
         (warnings (snapshot-warnings snapshot))
         (host (snapshot-host snapshot)))
    (with-output-to-string (out)
      (format out "<section id=\"summary\" class=\"card\" hx-get=\"/fragments/summary\" hx-trigger=\"every 5s, nhiRefresh from:body\" hx-swap=\"outerHTML\">~%")
      (format out "<div class=\"risk-row\"><div class=\"risk-badge ~a\">~a</div>~%"
              (level-css risk) (level-label risk))
      (format out "<div class=\"risk-copy\"><h2>Blast radius: ~a</h2>~%"
              (risk-status-phrase risk))
      (format out "<p class=\"muted\">score ~d · ~a · ~a · ~a</p>~%"
              (snapshot-score snapshot)
              (format nil "~d live token~:p" (snapshot-live-token-count snapshot))
              (format nil "~d agent process~:p" (getf counts :agents))
              (format nil "~d exposure record~:p" (getf counts :exposure-records)))
      (format out "<button hx-post=\"/actions/refresh\" hx-target=\"#feedback\" hx-swap=\"innerHTML\">Refresh now</button></div></div>~%")
      (format out "<ul class=\"reasons\">~%")
      (dolist (reason (snapshot-reasons snapshot))
        (format out "<li>~a</li>~%" (escape-html reason)))
      (format out "</ul>~%")
      (format out "<p class=\"host\">~a · ~a · kernel <code>~a</code> · pid 1 <code>~a</code> · snapshot <code>~a</code></p>~%"
              (escape-html (or (getf host :hostname) "unknown"))
              (escape-html (or (getf host :os) "Linux"))
              (escape-html (or (getf host :kernel) ""))
              (escape-html (or (getf host :pid1) ""))
              (escape-html (snapshot-generated-iso snapshot)))
      (when warnings
        (format out "<details class=\"warnings\"><summary>~a</summary><ul>~%"
                (plural (length warnings) "warning"))
        (dolist (warning warnings)
          (format out "<li>~a</li>~%" (escape-html warning)))
        (format out "</ul></details>~%"))
      (format out "</section>~%"))))

(defun status-fragment (snapshot)
  (format nil "<code id=\"statusline\" class=\"statusbar\" hx-get=\"/fragments/status\" hx-trigger=\"every 5s, nhiRefresh from:body\" hx-swap=\"outerHTML\">~a</code>"
          (escape-html (status-line snapshot))))

;;; ---------------------------------------------------------------------------
;;; Actions
;;; ---------------------------------------------------------------------------

(defun ssh-credential (snapshot)
  (find "ssh-agent" (snapshot-credentials snapshot)
        :key #'credential-id :test #'string=))

(defun actions-fragment (snapshot)
  (let* ((ssh (ssh-credential snapshot))
         (ssh-count (and ssh (credential-count ssh)))
         (ssh-status (and ssh (credential-status ssh)))
         (bwrap (executable-path "bwrap"))
         (can-clear (and ssh (member ssh-status '(:live :no-identities) :test #'eq))))
    (with-output-to-string (out)
      (format out "<section id=\"actions\" class=\"card\" hx-get=\"/fragments/actions\" hx-trigger=\"every 10s, nhiRefresh from:body\" hx-swap=\"outerHTML\">~%")
      (format out "<h2>Containment</h2><div class=\"actions-grid\">~%")
      (format out "<div class=\"action\"><h3>SSH agent</h3>~%")
      (format out "<p class=\"muted\">~a</p>~%"
              (escape-html (if ssh (credential-detail ssh) "ssh-add was not probed")))
      (format out "<div class=\"row\"><button class=\"danger\" hx-post=\"/actions/clear-ssh\" hx-vals='{\"confirm\":\"yes\"}' hx-confirm=\"Remove every identity from the running SSH agent?\" hx-target=\"#feedback\" hx-swap=\"innerHTML\"~a>Clear ~a</button></div>~%"
              (if can-clear "" " disabled")
              (if (and ssh-count (> ssh-count 0))
                  (plural ssh-count "identity" "identities")
                  "SSH agent"))
      (format out "<p class=\"muted\">Runs <code>ssh-add -D</code>. Confirmation is required.</p></div>~%")
      (format out "<div class=\"action\"><h3>bwrap launch</h3>~%")
      (format out "<p class=\"muted\">Clears the environment, hides <code>$HOME</code>, <code>/run</code> and <code>/tmp</code>, and binds only the project directory read-write.</p>~%")
      (format out "<form hx-post=\"/actions/sandbox\" hx-target=\"#feedback\" hx-swap=\"innerHTML\" hx-confirm=\"Run this preset inside bubblewrap?\" class=\"row\">~%")
      (format out "<select name=\"preset\">~%")
      (dolist (preset *sandbox-presets*)
        (format out "<option value=\"~a\">~a · ~a</option>~%"
                (escape-html (first preset))
                (escape-html (first preset))
                (escape-html (second preset))))
      (format out "</select><input type=\"hidden\" name=\"confirm\" value=\"yes\"><button type=\"submit\"~a>Run sandboxed</button></form>~%"
              (if (and bwrap (regular-file-p (sandbox-script))) "" " disabled"))
      (format out "<p class=\"muted\">helper <code>~a</code> · bwrap <code>~a</code></p>~%"
              (escape-html (sandbox-script))
              (escape-html (or bwrap "not found")))
      (format out "</div></div></section>~%"))))

(defun feedback-fragment (result)
  "Render a control result plist as the content of #feedback."
  (let* ((ok (getf result :ok))
         (message (or (getf result :message) "no message"))
         (stdout (getf result :stdout))
         (argv (getf result :argv)))
    (with-output-to-string (out)
      (format out "<div class=\"feedback ~a\"><strong>~a</strong> ~a~%"
              (if ok "good" "bad") (clock-utc) (escape-html message))
      (when (and argv (not (string= argv "")))
        (format out "<details class=\"transcript\"><summary>bwrap argv</summary><pre>~a</pre></details>~%"
                (escape-html argv)))
      (when (and stdout (not (string= stdout "")))
        (format out "<details class=\"transcript\" open><summary>output</summary><pre>~a</pre></details>~%"
                (escape-html stdout)))
      (format out "</div>~%"))))

(defun confirmation-fragment ()
  (feedback-fragment (list :ok nil
                           :message "Confirmation required; no action was taken.")))

;;; ---------------------------------------------------------------------------
;;; Page shell
;;; ---------------------------------------------------------------------------

(defun index-page (snapshot)
  (with-output-to-string (out)
    (format out "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">~%")
    (format out "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">~%")
    (format out "<title>nhi-gate · blast radius</title>~%")
    (format out "<style>~a</style>~%</head><body>~%" *page-css*)
    (format out "<header class=\"top\"><div class=\"brand\">nhi-gate <span class=\"version\">~a</span></div>~%"
            (escape-html (snapshot-version snapshot)))
    (format out "~a</header>~%" (status-fragment snapshot))
    (format out "<main>~%")
    (format out "~a~%" (summary-fragment snapshot))
    (format out "~a~%" (matrix-fragment snapshot))
    (format out "~a~%" (agents-fragment snapshot))
    (format out "~a~%" (actions-fragment snapshot))
    (format out "<div id=\"feedback\" class=\"feedback\">No action taken yet.</div>~%")
    (format out "</main>~%")
    (format out "<footer>Bound to <code>127.0.0.1</code> only · local-first · ~a~@[ · offline mode~]</footer>~%"
            (escape-html (snapshot-generated-iso snapshot))
            (snapshot-offline-p snapshot))
    (format out "<script src=\"/static/htmx.min.js\" defer></script>~%")
    (format out "<noscript><p class=\"muted\">This page uses HTMX for refresh and containment actions.</p></noscript>~%")
    (format out "</body></html>~%")))
