# nhi-gate

A deterministic, local-first **Non-Human Identity (NHI) and coding-agent
privilege / blast-radius monitor** in Common Lisp (SBCL). It reads `/proc`,
probes live credential state, scans config files for plaintext keys, computes one
reproducible risk level, and exposes the result as a single status-bar line and a
loopback-only HTMX page.

```text
[NHI: HIGH RISK | 3 Tokens Live | Host | 2 agents, 1 permissive]
```

The monitor itself never prints, stores or transmits a secret value. It records
*names*, locations and counts only.

---

## Quick start

```sh
./scripts/run.sh status                 # one line, from source
./scripts/run.sh report                 # full text audit
./scripts/run.sh serve                  # http://127.0.0.1:8080
./scripts/run.sh serve --port 9090 --offline

./scripts/build.sh                       # standalone ./nhi-gate
./nhi-gate status
./nhi-gate serve --port 8080
```

Requirements: SBCL 2.6+ on Linux (tested with 2.6.6), `bwrap` for the containment launcher, and
optionally `ssh-add`, `gh`, `gcloud`, `aws`, `wrangler`. Missing tools become
`missing` rows, not errors. There are **no Quicklisp or ASDF dependencies** for
the monitor: it uses `sb-posix`, `sb-bsd-sockets` and `sb-thread` only. The
vendored `assets/htmx.min.js` means the UI works offline and needs no CDN.

---

## What one snapshot contains

| Source | What is read | What is kept |
| :-- | :-- | :-- |
| `/proc` | argv (NUL or space separated), comm, status, cwd, exe, cgroup, environ keys, PID/mount namespaces, ancestry | agent kind, PID, isolation class, permissive flags, secret-bearing environment **key names** |
| SSH agent | `ssh-add -l` | identity count, key types, fingerprints, comments |
| GitHub CLI | `gh auth status` | host, account, token scopes; never the token |
| Google Cloud | `gcloud auth list` active accounts | account names |
| AWS | `aws sts get-caller-identity` | 12-digit account id (network probe) |
| Cloudflare | `wrangler whoami` | masked e-mail (network probe) |
| Environment | the monitor's own and each agent's `/proc/PID/environ` | secret-bearing key names with non-empty values |
| Config files | `.env`, `.env.*`, `.envrc`, `mcp.json`, `.mcp.json`, `claude_desktop_config.json`, `opencode.json`, `.claude.json`, Claude `settings.json` | key names, file paths, line numbers, permissive flags |
| Namespaces | `/proc/PID/ns/pid`, `ns/mnt`, cgroup, `/.dockerenv`, `.flatpak-info` | host / bwrap / container / Flatpak / systemd unit / worktree |

The default scan roots are the project directory plus `~/.claude`, `~/.codex`,
`~/.gemini`, `~/.cursor`, `~/.continue`, `~/.config/{opencode,Claude,claude,antigravity}`
and `~/.nodecode`. Add more with `--path DIR` (repeatable). Scans are bounded
to depth 4 and 3,000 accepted files; truncation is reported, never silent.

---

## Deterministic risk model

The model is a pure function of counts. The same host state produces the same
score and level; timestamps, PIDs and wall-clock values do not participate.

| Signal | Points |
| :-- | --: |
| SSH identities | 0 / 1-2 = **2** / 3+ = **3** |
| Authenticated CLI sessions (`gh`, `gcloud`, `aws`, `wrangler`) | 0 / 1-2 = **1** / 3+ = **2** |
| Distinct secret key names (files + process environments) | 0 / 1-2 = **1** / 3+ = **2** |
| Agent processes running on the host | 0 / 1+ = **1** |
| Permissive config flags (files) | 0 / 1-2 = **1** / 3+ = **2** |
| Permissive agents **on the host** (unrestricted flags) | 0 / 1 = **2** / 2+ = **3** |

* `score >= 7` → **HIGH**
* `score >= 4` → **MEDIUM**
* otherwise → **LOW**
* **ISOLATED** overrides the score when at least one agent is detected, *every*
  agent is behind a kernel boundary (bwrap, container, Flatpak, systemd
  transient unit, private namespace) and no plaintext key was found.

`Tokens Live` on the status line is the sum of SSH identities, live CLI sessions
and distinct exposed secret key names.

---

## Interfaces

### Status bar

```text
[NHI: HIGH RISK | 3 Tokens Live | Host | 2 agents, 1 permissive]
```

Fixed field order, plain ASCII, no ANSI, one trailing newline. `--minimal`
drops the agent clause. `--exit-code` makes `status`/`report` exit `0` for
LOW/ISOLATED, `1` for MEDIUM, `2` for HIGH.

Recommended KDE Plasma / Waybar / tmux invocations:

```sh
/path/to/nhi-gate status
/path/to/nhi-gate status --minimal
/path/to/nhi-gate status --json | jq -r .status_bar
```

### CLI

```text
nhi-gate [status] [--json] [--minimal] [--exit-code] [--offline] [--force]
nhi-gate report  [--offline] [--path DIR]...
nhi-gate snapshot [--offline] [--path DIR]...
nhi-gate serve   [--port N] [--host 127.0.0.1] [--offline]
nhi-gate sandbox [--dry-run] [--offline] [--] COMMAND [ARG...]
nhi-gate version | help
```

`--offline` skips the two network probes (`aws`, `wrangler`). `--port` defaults
to `NHI_GATE_PORT` or 8080. `--host` accepts only `127.0.0.1` or `localhost`;
`0.0.0.0` is refused.

### HTTP (loopback only)

| Method | Path | Purpose |
| :-- | :-- | :-- |
| GET | `/` | HTMX page |
| GET | `/fragments/status`, `/fragments/summary`, `/fragments/matrix`, `/fragments/agents`, `/fragments/actions` | refreshable HTML fragments |
| GET | `/api/status` | the status line as `text/plain` |
| GET | `/api/snapshot` | full JSON snapshot |
| GET | `/api/health` | liveness + risk, no secrets |
| GET | `/static/htmx.min.js` | vendored htmx 2.0.11 |
| POST | `/actions/refresh` | invalidate the snapshot cache |
| POST | `/actions/clear-ssh` | `ssh-add -D`, requires `confirm=yes` |
| POST | `/actions/kill` | SIGTERM one detected agent PID, requires `confirm=yes` |
| POST | `/actions/sandbox` | run a fixed preset under bwrap, requires `confirm=yes` |

Action responses carry `HX-Trigger: nhiRefresh`, which makes every fragment
reload. Client-side `hx-confirm` and server-side `confirm=yes` are both
required; a POST without it returns `400` and performs nothing.

The listener is created with `(socket-bind ... (make-inet-address "127.0.0.1"))`.
Request parsing is bounded: 8 KiB request line, 64 headers, 64 KiB body, 6 s
stream timeout. The server is one thread per connection, HTTP/1.1 with
`Connection: close`, and no chunked bodies.

---

## Containment

Three actions, all confirmation-gated:

1. **Clear the SSH agent** — `ssh-add -D`, then re-probe and report the count
   before/after.
2. **Terminate one agent** — SIGTERM only, only to a PID in the current agent
   list, never PID 1 and never the monitor. A still-alive process is reported;
   there is no automatic SIGKILL escalation.
3. **Launch under bwrap** — `scripts/sandbox-run.sh` with fixed presets
   (`identity`, `processes`, `mounts`, `network`). It:
   * clears the environment and sets only `PATH`, `HOME`, `USER`, `LOGNAME`,
     `TERM`, `LANG`, `TMPDIR`;
   * read-only binds `/usr` and `/etc`, private `/tmp`, `/run` and `$HOME`;
   * read-write binds only the current directory;
   * unshares PID, IPC and UTS namespaces, drops capabilities, and dies with the
     parent;
   * `--offline` also unshares the network.

The dry-run form prints the exact bwrap argv without executing anything:

```sh
./scripts/sandbox-run.sh --dry-run -- /bin/sh -c 'echo hello'
```

---

## Determinism, privacy and failure modes

* Every list is sorted before it is stored; the JSON key order is fixed.
* Secret **values** never enter a struct, a log, the HTML or the JSON. The
  scanners test for a non-empty, non-placeholder value and discard it.
* `snapshot-json` and `snapshot-report` are covered by a test that writes a
  marker token to `.env` and `mcp.json` and asserts the marker is absent.
* No external HTTP client; the UI has no CDN. The only outbound probes are
  `aws sts` and `wrangler whoami`, both disabled by `--offline`.
* A missing tool, unreadable `/proc` entry, probe timeout or scan truncation is
  a warning row, never a crash.
* `ssh-add -l` exit 1 → `no-identities`; exit 2 / unset `SSH_AUTH_SOCK` →
  `no-agent`; a bounded timeout → `error`.
* If bwrap is absent the sandbox action is disabled and the reason is shown.
* The risk level is a containment summary, not a proof: a host-level CLI session
  remains live even when every agent is sandboxed, and is reported as
  `Tokens Live`.

---

## Project layout

```text
nhi-gate/
├── nhi-gate.asd              # monitor and monitor/tests systems
├── src/monitor/
│   ├── packages.lisp         # nhi-gate.monitor package
│   ├── util.lisp             # strings, files, JSON, bounded exec
│   ├── proc.lisp             # /proc scan, agent classification, namespaces
│   ├── expose.lisp           # .env / mcp.json / process-env scanners
│   ├── risk.lisp             # pure scoring model
│   ├── creds.lisp            # SSH, gh, gcloud, aws, wrangler probes
│   ├── snapshot.lisp         # assembly, cache, JSON and text report
│   ├── status.lisp           # the one-line contract
│   ├── control.lisp          # clear-ssh, kill, bwrap launch
│   ├── ui.lisp               # HTML fragments and page shell
│   ├── http.lisp             # loopback HTTP/1.1 + HTMX routes
│   └── main.lisp             # CLI dispatch
├── test/monitor-suite.lisp   # 130 checks, built-in harness
├── scripts/
│   ├── run.sh  build.sh  test.sh  smoke.sh
│   └── sandbox-run.sh        # bwrap helper
├── assets/htmx.min.js        # vendored 2.0.11 + license
└── README.md
```

Everything under `src/monitor/` is the monitor; no other system lives here.

---

## Tests

```sh
./scripts/test.sh      # ASDF test-op + live loopback smoke
./scripts/smoke.sh     # server only
```

The suite covers the status contract, the risk table, secret/placeholder
predicates, `.env` and nested `mcp.json` parsing (including permissive flags),
SSH/gh/gcloud/aws/wrangler parsers, agent classification, worktree and
namespace isolation, HTTP parsing/routing/confirmation gates, the bwrap argv,
containment guards, and the no-secret-value guarantee. `scripts/smoke.sh` starts
the real listener on a random loopback port and exercises every surface.

---

## Extension points

* Agent names → `*agent-names*` (`proc.lisp`).
* Unrestricted switches/environment → `*permissive-flag-names*`,
  `*permissive-env-keys*` (`proc.lisp`).
* Secret key names → `*secret-exact-keys*`, `*secret-suffixes*`,
  `*non-secret-keys*` (`util.lisp`).
* Config file names → `*config-file-names*` (`expose.lisp`).
* New credential probe → add a check in `creds.lisp` and a row in
  `run-credential-checks`.
* New risk input → `risk-inputs`, `risk-score`, and the reason list.
* New containment preset → `*sandbox-presets*` (fixed command vectors only).
* New UI panel → a fragment in `ui.lisp` and a GET route in `http.lisp`.

---

## Local architecture explanation (gitignored)

The detailed end-to-end explanation is produced with
[Archify](https://archify.si/) and deliberately **not tracked**:

```text
.archify/explainer-nhi-gate-<timestamp>/candidate.archify.md
.archify/explainer-nhi-gate-<timestamp>/nhi-gate-architecture.html
ARCHITECTURE-LOCAL.md      # plain-markdown end-to-end walkthrough
```

`.gitignore` contains `.archify/` and `ARCHITECTURE-LOCAL.md`, so local
explanation artifacts stay on disk and out of git. Read the delivered page
directly; no browser is opened by the tooling.

---


## Related: the NHI gateway

The PDP/PEP and upstream key-isolation proxy that earlier lived in this
repository now has its own home:
<https://github.com/nurazhardotcom/nhi-gateway>. It is a different product with
different dependencies (`ironclad`, `yason`, `babel`, `bordeaux-threads`,
`dexador`) and a different deployment target. This repository is the host-local
monitor alone, and depends on nothing outside SBCL.
