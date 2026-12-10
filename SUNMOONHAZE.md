# SUNMOONHAZE — CodeAuditAI Engineering & Architecture Log

> Living record of all architectural thinking, design decisions, build steps, problems encountered, solutions, and timeline for **CodeAuditAI**.

---

## Workspace Layout (`01CodeAuditAI/`)

- `SourceCode/` — Core CodeAuditAI codebase (FastAPI, LangGraph multi-agent engine, AST/call-graph analyzers, SQLite, ChromaDB, git history).
- `Web/` — Online web server deployment (GitHub URL + Snippet auditing, stateless/ephemeral storage, zero arbitrary local disk access).
- `App/` — Downloadable desktop application for Windows & Linux (persistent local multi-project storage, local file & repository auditing).
- `Admin/` — Control plane (user & subscription management, license/quota verification, desktop release distribution).

---

## 1. Architectural Thinking & Decisions

### 1.1 Why CodeAuditAI Exists (Problem, Industry Context & Solution)
- **Industry Shift**: AI coding assistants have caused an explosion in code volume ("vibe coding" and rapid AI-assisted shipping), outpacing human code/security review capacity. Polyglot repos (Python, TS/JS, Go, Rust, etc.) frequently ship subtle CWE vulnerabilities, $O(n^2)$ bottlenecks, and leaked secrets.
- **Gaps in Existing Tools**:
  - *Traditional SAST / Linters*: High false positives, no cross-file or architectural reasoning, no auto-verified patches.
  - *Ad-hoc LLM Chat*: No repo-wide call graph or RAG context, syntax-broken fixes, no caching or SARIF/diff exports.
  - *Enterprise Suites*: Expensive, heavy, and cloud-locked.
- **How CodeAuditAI Overcomes Them**:
  - **Hybrid Engine**: Deterministic AST + call-graph pre-pass + ChromaDB semantic RAG + LangGraph multi-agent consensus (parallel Security Auditor & Performance Critic -> Joint Reconciler -> AST-verified Patch Critic).
  - **Efficiency & Privacy**: SHA-256 incremental caching, secret exclusion (`.env*`, keys, certs), and BYOK multi-provider support.
  - **3-Part Product Split**:
    - `Web/`: Instant GitHub URL + snippet audits without server storage bloat.
    - `App/`: Downloadable Windows/Linux desktop app for local repos & persistent multi-project history.
    - `Admin/`: Control plane for subscriptions, auth, quotas, and releases.

### 1.2 How CodeAuditAI Audits (Step-by-Step Pipeline)
1. **Input Acquisition & Safety Check**: Accept a GitHub URL (shallow `git clone --depth=1`), local path (Desktop/App), or code snippet; sanitize paths against traversal (`CWE-22`) and acquire per-repo `asyncio.Lock`.
2. **File Discovery & Secret Filtering**: Walk the repo, skip ignored folders (`.git`, `node_modules`, `.venv`, binaries, >1 MB files) and sensitive files (`.env*`, `*.pem`, `*.key`, credentials).
3. **SHA-256 Change Detection**: Hash each file; skip unchanged files if a cached audit already exists in SQLite.
4. **AST & Call-Graph Extraction**: Parse AST skeletons, sensitive sinks (`eval`, `execute`, `subprocess`, etc.), entry points, and cross-file caller/callee blast radius.
5. **Repo Mapping & Semantic Indexing**: Classify file importance (clamping docs/lockfiles to `Low`), generate summaries, and index code chunks into ChromaDB.
6. **Fan-Out Multi-Agent Review (LangGraph)**: Run **Security Auditor** (OWASP/CWE) and **Performance Critic** (Big-O/async/memory) in parallel with AST, call-graph, and ChromaDB RAG context (bounded concurrency `Semaphore(3)`).
7. **Joint Reconciliation**: Merge security and performance drafts, resolving conflicting recommendations into final reports.
8. **Patch & Syntax Critic**: Extract remediation code blocks, validate syntax via AST, and generate a unified git diff.
9. **Persist & Export**: Save reports/diffs/critic notes to SQLite; export as JSON, Markdown, unified `.patch`, or SARIF 2.1.0 (and auto-clean temporary clones in Web mode).

### 1.3 Repository Strategy: Monorepo vs. Separate Repos
- **Recommendation**: **One Monorepo** (`Web/`, `App/`, `Admin/`, plus a shared `engine/` core) — unless `Admin/` needs to be **private** while `Web/`/`App/` are **public** (in which case: 1 monorepo for `engine/` + `Web/` + `App/`, and 1 private repo for `Admin/`).
- **Rationale**: `Web/` and `App/` share the same AST, call-graph, LangGraph, and exporter core; a monorepo avoids duplicating fixes while still allowing independent deployments (Docker for `Web/`, Workers/server for `Admin/`, GitHub Releases for `App/`).

### 1.4 Clean Responsibility Boundary (`engine/` + `Web/` + `App/` + `Admin/`)
- **`engine/`**: All core auditing logic (AST, call graph, scanner, language detector, LangGraph agents, BYOK LLM client, Markdown/SARIF/diff exporters). No UI or server transport code.
- **`Web/`**: Online FastAPI server + Web UI (GitHub URL + Snippets only, auto-cleanup, calls `engine/` and validates access with `Admin/`).
- **`App/`**: Downloadable Windows & Linux desktop client (native window, local folder access, persistent `~/.codeauditai/` multi-project storage, calls `engine/`, plus build/packaging scripts).
- **`Admin/`** *(Private)*: Users, subscriptions, license verification, quotas, and desktop release distribution.

### 1.5 Modern Auditing Pipeline & Feature Benchmarks
- **Multi-Layer Auditing**:
  1. *Deterministic SAST / AST / Taint*: Trace sources → sinks (`eval`, SQL, `subprocess`, DOM) for CWEs.
  2. *SCA / Dependency & License Check*: Match manifests (`requirements.txt`, `package.json`, etc.) against OSV/NVD CVEs.
  3. *Secret & IaC Scanning*: Catch leaked keys/tokens and insecure Docker/cloud configs.
  4. *AI / Semantic Review*: Catch logic flaws (IDOR, missing authz, race conditions) and performance bottlenecks ($O(n^2)$, blocking async) using call graphs + RAG.
  5. *Verification & Remediation*: Syntax-verified patches, unified diffs, and SARIF 2.1.0 exports.
- **Key Modern Features to Target**: Diff/PR-scoped auditing, reachability filtering (via call graph), one-click patch diffs, SCA/CVE checks, suppression/baseline rules (`.auditignore`), and posture score trends.

### 1.6 Master Management & Execution Plan
1. **Packaging & Code Sharing**: `engine/` is a local Python package (`pyproject.toml`) imported by both `Web/` and `App/`.
2. **Auth & Subscriptions Flow**: `Admin/` issues user/license tokens; `Web/` and `App/` verify plan & quota against `Admin/` (with BYOK or managed keys per tier).
3. **Storage Separation**:
   - `Web/`: Ephemeral `/tmp` clones deleted immediately after audit; browser `localStorage` for user's saved repo list (until user accounts from `Admin/` are wired).
   - `App/`: Persistent `~/.codeauditai/` (SQLite + ChromaDB) on the user's machine for unlimited local projects.
   - `Admin/`: Persistent cloud DB (D1/Postgres) for users, subscriptions, quotas, and app releases.
4. **4-Phase Build Order**:
   - *Phase 1*: Extract `engine/` from `SourceCode/app/`.
   - *Phase 2*: Wire `Web/` to `engine/` (GitHub clone → audit → export → auto-clean).
   - *Phase 3*: Build `App/` (Windows & Linux desktop wrapper + persistent local storage + PyInstaller builds).
   - *Phase 4*: Build & deploy `Admin/` (auth, subscriptions, quotas, release downloads) and connect `Web/` + `App/`.

### 1.7 Direct GitHub Editing (OAuth / GitHub App + Auto Fix PRs)
- **Capability**: Yes—CodeAuditAI can apply AST-verified fixes directly to a user's GitHub repo via **GitHub OAuth / GitHub App** (`contents: write`, `pull_requests: write`).
- **Recommended UX**: Never overwrite `main` blindly; create a fix branch (`codeauditai/fix-...`), commit the patched file(s) via GitHub REST API, and open a **Pull Request** with the CWE/performance summary so the user can review and merge in one click. Also unlocks private repo auditing on `Web/`.

### 1.8 PR-Style Diff Review & One-Click Apply (`Web/` & `App/`)
- **Unified Review UI**: Both `Web/` and `App/` will render a **GitHub PR-style inline/split diff viewer** (red `-` / green `+` lines + CWE/performance annotations) where users can **Accept** or **Reject** proposed edits directly in the file preview.
- **Direct Apply in `Web/`**: Accepting a fix commits the updated file directly to the user's chosen GitHub branch (or opens a PR) via GitHub OAuth + REST API.
- **Direct Apply in `App/`**: Works identically for **both local repositories/files** (writes directly to disk with safe backup/diff) and **GitHub repositories**.

### 1.9 Engine v2 Architectural Upgrades (Over `SourceCode/app/`)
1. **Structured `AuditFinding` Schema (Required for PR-Style Review)**:
   - Replace raw Markdown-table LLM outputs + `max(valid_blocks, key=len)` guessing with structured JSON/Pydantic findings (`id`, `file_path`, `line_start`, `line_end`, `category`, `severity`, `cwe_id`, `description`, `original_snippet`, `fixed_snippet`, `hunk_diff`, `syntax_valid`).
   - Enables per-finding **Accept / Reject** in both `Web/` and `App/`.
2. **Zero-LLM Deterministic Repo Mapping & Triage**:
   - Replace per-file `_summarize_file_llm()` calls (which waste 1 LLM call per file) with fast AST + entry-point + sink + language heuristics (<50 ms, 0 tokens).
3. **Pluggable Storage Abstraction**:
   - Decouple `engine/` from hardcoded SQLite/ChromaDB so `Web/` can run stateless/in-memory (or repo-scoped ephemeral) and `App/` can use persistent `~/.codeauditai/` storage.
4. **Expanded Analyzers & Safe Patcher**:
   - Add deterministic **Secret Scanner** + **Dependency CVE (SCA)** check alongside AST & call-graph analysis, plus a safe hunk **Patch Applier** (for local disk in `App/` and GitHub API in `Web/`).

### 1.10 GitHub-Only Authentication (`Web/` & `App/`)
- **Single Auth Provider**: Login exclusively via **GitHub OAuth** (`repo`, `read:user`, `user:email` scopes).
- **Benefits**: One login gives verified user identity (for `Admin/` subscriptions/quotas), lists all user repos (public + private), and enables direct branch commits / PR creation.
- **Flows**:
  - `Web/`: Standard OAuth2 Web Redirect Flow (`/api/auth/github/login` → `/api/auth/github/callback`).
  - `App/`: GitHub OAuth Device Flow (or loopback `127.0.0.1` callback) for seamless Windows/Linux desktop login.

### 1.11 Repo-Wide Context & GitHub-Backed Audit Store
- **Restoring Repo-Wide Intelligence in `engine/`**: Bring `repo_map`, AST skeletons, `call_graph` blast-radius, and SHA-256 file hashes from `SourceCode/` into `engine/` (used ephemerally per session in `Web/` and persistently with ChromaDB in `App/`).
- **GitHub Repo as Audit Database (`AUDIT_STORE_REPO`)**: Store structured per-repo audit results (`audits/<owner>__<repo>/audit.json`, `report.md`, `report.sarif.json`, plus SHA-256 file hashes for incremental caching) in a private GitHub repository—giving $0 storage, versioned audit history, and zero cloud DB setup. *(Note: Keep ChromaDB ephemeral/local; only commit compact JSON/Markdown/SARIF bundles to GitHub.)*

---

## 2. Build Log & Timeline

- **2026-12-10**: Initialized `01CodeAuditAI/` 4-part workspace structure (`SourceCode/`, `Web/`, `App/`, `Admin/`) and created `SUNMOONHAZE.md`.
- **2026-12-10**: Documented core product thesis (why CodeAuditAI is needed and how it solves today's AI-era code review & security gaps).
- **2026-12-10**: Documented the 9-step CodeAuditAI audit pipeline.
- **2026-12-10**: Built Step 1 of `Web/` — FastAPI server (`Web/app/main.py`) with `/`, `/api/health`, `/api/repos/validate`, and Web UI (`Web/app/static/index.html`) supporting GitHub repo link input saved to browser `localStorage`.
- **2026-12-10**: Moved `.git` to `01CodeAuditAI/` root (public monorepo for `Web/`, `App/`, `SourceCode/`/`engine/`), added root `.gitignore` excluding `Admin/`, `.env*`, `.venv/`, `*.db*`, `chroma_storage/`, and initialized a separate private git repo inside `01CodeAuditAI/Admin/`.
- **2026-12-10**: Built Step 2 of `Web/` — Added `Web/app/github_client.py` (GitHub OAuth + REST API), `/api/auth/github/*` login/session routes, `/api/github/repos`, `/api/github/branches`, `/api/github/tree`, `/api/github/file`, `/api/github/commit`, and an interactive Branch + File Tree + Code Viewer in `Web/app/static/index.html`.
- **2026-12-10**: Added dedicated GitHub login gate (`Web/app/static/login.html` at `/` and `/login`) supporting both GitHub OAuth ("Continue with GitHub") and GitHub Personal Access Token (`POST /api/auth/github/token`).
- **2026-12-10**: Added `can_push` permission detection to `Web/app/github_client.py` & `Web/app/static/index.html` (`Writable` vs `Read-Only` indicator for others' repos), and scaffolded `01CodeAuditAI/engine/` (`pyproject.toml`, `core/models.py`, `analyzers/secret_scanner.py`, `patcher/diff_patcher.py`) as an installable shared Python package.
- **2026-12-10**: Completed `engine/` (`ast_analyzer.py`, structured `reviewer.py` with Gemini/OpenAI BYOK + deterministic pre-pass, `exporters.py` for Markdown & SARIF 2.1.0), wired `Web/` (`/api/audit/file`, `/api/audit/apply`, PR-style diff review + direct GitHub commit UI), built `App/` (persistent `~/.codeauditai/desktop.db`, local file browsing/auditing/disk-patching, `desktop_app.py` + `build.py` for Windows/Linux), and built private `Admin/` (`~/.codeauditai_admin/admin.db`, `/api/verify`, user subscriptions/quotas, Windows/Linux release manager, Admin UI). Verified all 4 parts via `TestClient` + unit assertions.
- **2026-12-10**: Added Desktop App download endpoints (`/api/downloads`, `/downloads/{platform}`) and Windows/Linux download links to `Web/app/static/index.html` and `login.html` (reading from `Admin/` releases, env vars, or `App/dist/`).
- **2026-12-10**: Configured GitHub OAuth App credentials in `Web/.env` (git-ignored) and verified `/api/auth/github/login` redirects (`307`) to GitHub OAuth.
- **2026-12-10**: Simplified `Web/app/static/login.html` to GitHub OAuth-only ("Continue with GitHub") and removed the manual PAT form.
- **2026-12-10**: Upgraded `Web/app/static/index.html` to match `SourceCode`'s Studio UX (sticky top nav, Audit Studio / Snippet Sandbox / Desktop App tabs, Light/Dark mode toggle, repo selector + file filter explorer, PR-style diff review) and added `POST /api/audit/snippet`.
- **2026-12-10**: Configured `GEMINI_API_KEY` / `GOOGLE_API_KEY` in `Web/.env` and verified `engine/` runs full `Static + AI` review with unified PR diff generation (`SQL Injection Vulnerability`, `diff=True`).
- **2026-12-10**: Implemented ephemeral whole-repo intelligence (`engine/analyzers/repo_analyzer.py` with SHA-256 hashing, AST/call-graph triage, & session-scoped ChromaDB) + `Web/app/github_store.py` (GitHub-backed `audit.json` & `report.md` storage/retrieval with local fallback) + `/api/audit/repo`, `/api/audits/history`, `/api/audits/repo`, and **Audit Whole Repo** / **Load Saved Audit** UI buttons. Zero clone/ChromaDB bytes retained on disk after audit.
- **2026-12-10**: Upgraded `engine/` (`reviewer.py` returning both rich `markdown_report` and structured PR-diff `findings`), `Web/app/main.py` (repo audit scopes `high`/`high_medium`/`all`, `files_index` risk/rating metadata, `/api/audits/export/markdown`, `/api/audits/export/sarif`), and `Web/app/static/index.html` (Material Design 3 + VS Code-style 3-tab `Report`/`Code`/`Changes` workspace, Overview landing, Snippet Sandbox, Desktop downloads). Added `Web/tests/test_web_and_engine.py`.
- **2026-12-10**: Made Overview (`#view-overview`) the default landing page at `/`, with a top-right **Sign In** button and an inline **Continue with GitHub** banner inside Audit Studio.
- **2026-12-10**: Enforced strict GitHub login gate on Audit Studio (hides Studio workspace behind `#studio-login-gate` when signed out, and requires authenticated session `_require_session` -> `401` on all `/api/github/*`, `/api/audit/file`, `/api/audit/repo`, and `/api/audits/*` endpoints).
- **2026-12-10**: Added flexible multi-provider BYOK (`Gemini`, `OpenAI`, `Claude`, `DeepSeek` + custom model override), explicit API key / rate-limit / model-limit error surfacing (`llm_status`, `llm_error`), and real-time SSE audit progress streaming (`POST /api/audit/repo/stream` + live progress bar & warning banner in UI).
- **2026-12-10**: Replaced cryptic `H`/`L` Explorer importance indicators with clear `High`/`Med`/`Low` badges with tooltips, changed default repo audit scope to `high_medium` (`max_high_files = 50`), and computed deterministic AST + secret-scan `det_rating` (`CRITICAL`/`WARNING`/`SAFE`) for every file in `engine/analyzers/repo_analyzer.py` so every file in Explorer displays a clear status badge (`CRIT`/`WARN`/`SAFE`).
- **2026-12-10**: Added automatic multi-model & cross-provider fallback in `engine/agents/reviewer.py` (`gemini-2.5-flash` → `gemini-2.5-flash-lite` → `gemini-2.0-flash` → `gemini-1.5-flash`, plus env-key cross-provider fallback) on HTTP 404/429/5xx/timeout, and replaced raw JSON 503 error dumps with calm static-completion notices in amber UI styling.
- **2026-12-10**: Fixed misleading `Low` + `CRIT` Explorer badges: promoted any file with `det_rating == "CRITICAL"` to `High` priority (and `WARNING` from `Low` to `Medium`) in `repo_analyzer.py`, and updated `renderFileTree()` in `Web/app/static/index.html` to display only the audit status badge (`CRIT`/`WARN`/`SAFE`, with priority in tooltip) once audited.
- **2026-12-10**: Persisted `f.committed = true` on committed findings in `Web/app/static/index.html` so switching files and returning keeps the button disabled as `Committed to GitHub ✓`; added cache-busting (`Cache-Control: no-cache`, `cache: "no-store"`, `&_=timestamp`) to GitHub file fetches, synced the committed file from GitHub after commit, and forced single-file **Audit File** to always re-fetch the latest file from GitHub before auditing and update the Explorer badge immediately.
- **2026-12-10**: Upgraded report formatting in `Web/app/static/index.html` (summary header card with severity counts, blast radius, and quick "View Fixes" button; clean `14px` `.markdown-body` typography with `ul`/`ol` lists, styled code blocks, and rounded tables) and updated the LLM prompt in `engine/agents/reviewer.py` to output concise, scannable bulleted sections.
- **2026-12-10**: Fixed two runtime warnings/errors observed in live logs: removed `gemini-2.5-flash-lite` (404) from `PROVIDER_MODEL_FALLBACKS["gemini"]` in favor of `gemini-flash-lite-latest` / `gemini-flash-latest` / `gemini-3-flash-preview` / `gemini-2.5-pro`, and added whitespace/CRLF-tolerant unique block matching (`_find_flexible_match`) in `engine/patcher/diff_patcher.py` so `POST /api/audit/apply` no longer fails with `400 Bad Request` on minor indentation differences.
- **2026-12-10**: Extracted `runSingleFileAudit()` in `Web/app/static/index.html` and wired post-commit auto-sync + auto-reaudit so committing a fix immediately displays the updated code from GitHub, re-audits the file, and refreshes the Report, Changes, and Explorer status badge (`CRIT`/`WARN`/`SAFE`).
- **2026-12-10**: Optimized post-commit re-auditing in `Web/app/static/index.html` to avoid rate-limit spikes on files with multiple findings: each commit immediately updates `activeFile.content`, `activeFile.sha`, and the Code viewer from the commit response, and auto re-audits only once all findings in the file are committed (while manual **Audit File** remains available anytime).
- **2026-12-10**: Enforced 1:1 alignment between Report and PR Changes in `engine/agents/reviewer.py`: `_build_deterministic_markdown()` now renders only `#### Summary`, followed by `#### Security` (only if security findings exist) and `#### Performance` (only if performance findings exist), completely omitting empty sections and filler prose.
- **2026-12-10**: Fixed uncommittable deterministic `CWE-79` `innerHTML` warnings in `engine/analyzers/ast_analyzer.py` & `reviewer.py`: skipped false-positive empty clears (`innerHTML = ""`) and `DOMPurify.sanitize(...)` calls, auto-generated committable `fixed_snippet` patches (`.textContent` or `DOMPurify.sanitize(...)`, plus `yaml.safe_load` / `ast.literal_eval`), and computed `hunk_diff` for deterministic findings so every such warning has a PR diff and **Accept & Commit to GitHub** button.
- **2026-12-10**: Fixed stale state when switching repos or clicking **Load Saved**: `POST /api/audit/file` now updates the saved `audit.json` snapshot in `Web/app/main.py`; `get_repo_branches` & `get_filtered_tree` use `Cache-Control: no-cache`; `openRepoBrowser()` resets previous repo panes, fetches the live GitHub tree (`cache: "no-store"`), and auto-merges the latest saved snapshot (`applyRepoSnapshot(..., { mergeWithLiveTree: true })`).
- **2026-12-10**: Switched `Web/app/github_store.py` & `Web/app/main.py` to **Per-User Private GitHub Storage**: every signed-in user's audit snapshots (for both their own repos and public/other repos) are stored in their own private `<user_login>/codeauditai-store` GitHub repo (auto-created via `POST /user/repos` if missing) using their existing OAuth `repo` token—zero user audit data stored on the developer's GitHub.
- **2026-12-10**: Added Render deployment configuration at repo root (`Dockerfile` with `python:3.12-slim`, `git`, `./engine`, `Web/requirements.txt`, `--workers 1`; `.dockerignore` excluding `Admin/`, `.env*`, `.venv/`, `SourceCode/`; and `render.yaml` Blueprint targeting `/api/health`).
- **2026-12-10**: Replaced Gemini fallback list in `engine/agents/reviewer.py` with quota-ordered text-out models (`gemini-3.5-flash-lite` [15 RPM/500 RPD], `gemini-3.1-flash-lite` [15 RPM/500 RPD], `gemini-3.8-flash`, `gemini-3.6-flash`, `gemini-4-hydrogen`, `gemini-3-flash-preview`, `gemini-flash-lite-latest`, plus 14.4K-RPD `gemma-4-31b-it` & `gemma-4-26b-a4b-it` with 11K-char prompt trim), and added sliding-window RPM budgets + 429/503 cooldowns so multi-file audits rotate models before hitting rate limits.
- **2026-12-10**: Added 1-click **Send Pull Request** (`create_fork_and_pr` in `Web/app/github_client.py`, `POST /api/audit/pr` in `Web/app/main.py`, and PR button + `PR #... Opened ↗` link in `Web/app/static/index.html`) that automatically forks read-only external repos, creates a `codeauditai/fix-...` branch, commits the patched file, and opens a GitHub Pull Request.
- **2026-12-10**: Enabled cross-origin frontend hosting from Project Sun (`/projects/codeauditai` on `https://suraj.shinelikesun.workers.dev`) targeting `https://codeauditai-ija1.onrender.com`: added `CORSMiddleware`, `samesite="none"; secure=True` HTTPS session cookies, `?next=` OAuth callback redirect support in `Web/app/main.py`, and `window.PROJECT_CONFIG.apiBaseUrl` fetch/auth/export rewriting in `Web/app/static/index.html`.

---

## 3. Problems Encountered & Solutions

- **2026-12-10 (`POST /api/audit/apply` 500 AttributeError)**: `ApplyFixRequest` defined `commit_message`, but `api_apply_and_commit_fix` referenced `payload.message`. Fixed to `payload.commit_message` in `Web/app/main.py`.
