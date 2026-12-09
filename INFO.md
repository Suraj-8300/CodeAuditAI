# CodeAuditAI — Complete Project Information

## 1. What Project It Is

**CodeAuditAI** (`codeauditai` v1.2.0) is an autonomous multi-agent code security and performance review studio. It combines deterministic static analysis (AST parsing, call graph construction, pattern scanning) with a **LangGraph** multi-agent AI workflow to audit local codebases, code snippets, or cloned GitHub repositories, producing actionable findings, syntax-verified unified diffs, Markdown reports, and SARIF exports.

---

## 2. Problem It Solves

Traditional code review and security scanning tools have two major gaps:
1. **Static analyzers alone** (linters/regex scanners) produce high false-positive rates and lack cross-file architectural context.
2. **Ad-hoc LLM prompts** lack structured repository context, miss call-graph relationships, and cannot reliably scale across multi-file projects without losing track of state or duplicating work.

**CodeAuditAI** solves this by indexing the repository's structure and semantics first, then orchestrating specialized AI agents over that grounded context—while caching unchanged files via SHA-256 hashes to avoid redundant LLM calls.

---

## 3. Solution

CodeAuditAI implements a **hybrid static + semantic multi-agent pipeline**:
- **Repository Mapping & Indexing**: Scans files (excluding secrets like `.env`, `*.pem`, `*.key` and clamping low-value docs/manifests), detects languages, builds ASTs and call graphs, and stores code chunks in **ChromaDB** while tracking SHA-256 file hashes and audit metadata in **SQLite**.
- **Multi-Agent Review**: Uses **LangGraph** (`app/agents/reviewer.py`) to run **Security Auditor** and **Performance Critic** nodes in parallel, merge them in a **Joint Reconciler** node, and validate remediation code blocks in a **Patch & Critic** node.
- **Concurrency & Path Safety**: Enforces per-repository `asyncio.Lock` guards to prevent overlapping audits, uses bounded concurrency (`asyncio.Semaphore(3)`) for repository-wide audits, and canonicalizes paths (`sanitize_input_path`, `ASTAnalyzer.analyze_file`) to prevent directory traversal (`CWE-22`).
- **Standardized Outputs**: Exports findings as human-readable Markdown reports (`/export/markdown`), machine-readable **SARIF** reports (`/export/sarif`), or unified git patches (`/export/patch`).

---

## 4. Architecture

### High-Level Flow

```text
Client (Web Studio / API)
      │
      ▼
FastAPI Server (app/main.py)
      ├──► Repository Mapper (repo_mapper.py)
      │         ├──► Secret & Ignore Filtering (.env, keys, binaries)
      │         ├──► Language Detector & Scanner
      │         ├──► AST Analyzer & Call Graph Service
      │         ├──► SQLite Storage (codeaudit.db, SHA-256 cache)
      │         └──► ChromaDB Vector Store (chroma_storage/)
      ├──► LangGraph Reviewer (app/agents/reviewer.py)
      │         ├──► [Parallel] Security Auditor + Performance Critic
      │         ├──► Joint Reconciler (merges & resolves conflicts)
      │         └──► Patch & Critic (AST syntax check + unified diff)
      │         └──► BYOK LLM Client (llm_client.py)
      └──► Exporters (report_generator.py, sarif_exporter.py, diff_builder.py)
```

### Core Modules

- **`app/main.py`**: FastAPI entry point, static UI mounting, per-repo `asyncio.Lock`, SHA-256 cache checks, path sanitization (`CWE-22`), and REST/streaming endpoints (`/analyze`, `/analyze-repo`, `/analyze-github`, `/api/analyze/stream`, `/export/*`, `/api/byok/*`).
- **`app/agents/reviewer.py`**: LangGraph `StateGraph` (`AuditState`) orchestrating parallel Security & Performance analysis, Joint Reconciliation, and AST-verified unified diff generation.
- **`app/services/repo_mapper.py`**: Coordinates repository traversal, secret/ignore filtering, importance clamping, and indexing into SQLite and ChromaDB.
- **`app/services/ast_analyzer.py` & `app/services/call_graph.py`**: Structural code analysis, sensitive sink detection, entry-point extraction, and call-graph mapping.
- **`app/services/scanner.py` & `app/services/language_detector.py`**: File discovery and polyglot language detection across 20+ languages.
- **`app/services/sqlite_db.py` & `app/services/vector_db.py`**: Persistence layers for audit state, SHA-256 hashes, and vector embeddings.
- **`app/services/storage_paths.py`**: Centralized storage path resolution (`get_data_dir()`, `get_cloned_repos_dir()`) that uses `./app/services/` locally, `/data/codeaudit` when Hugging Face Persistent Storage is attached, or `/tmp/codeaudit_data` on free-tier HF Spaces.
- **`app/services/llm_client.py`**: Bring-Your-Own-Key (BYOK) async LLM client manager supporting Google AI Studio, Anthropic Claude, OpenAI, DeepSeek, and GitHub Copilot/custom endpoints.
- **`app/services/sarif_exporter.py` & `app/services/report_generator.py`**: SARIF and Markdown report generation with accurate overall-rating extraction and inline Markdown sanitization.
- **`app/utils/diff_builder.py`**: Generates unified git diffs for validated remediation blocks.

---

## 5. Tech Stack (What Is Used For What)

| Technology | Role / Purpose |
| :--- | :--- |
| **FastAPI + Uvicorn** | Asynchronous REST API server, SSE streaming (`/api/analyze/stream`), and static UI hosting. |
| **Pydantic** | Request/response schema validation. |
| **LangGraph + LangChain** | Stateful multi-agent orchestration (fan-out/fan-in) and text splitting (`langchain-text-splitters`). |
| **Google Gemini (`langchain-google-genai`) & HTTPX** | Async LLM invocation across Google AI Studio (default) and BYOK providers (Claude, OpenAI, DeepSeek, Copilot). |
| **ChromaDB** | Local vector database (`chroma_storage/`) for semantic code search and RAG context retrieval. |
| **SQLite** | Local relational database (`codeaudit.db`) for SHA-256 file hashes, audit history, and repository metadata. |
| **Vanilla HTML / JS** | Lightweight web studio interface (`app/static/index.html`, `docs.html`). |

---

## 6. Techniques & Patterns Used

- **Fan-Out / Fan-In Multi-Agent Graph**: Security Auditor and Performance Critic execute in parallel from `START` and converge at the Joint Reconciler before AST-verified patch generation.
- **SHA-256 Incremental Caching**: `calculate_file_hash()` and `RepositoryMapperService._calculate_sha256()` both compute SHA-256 hashes so unchanged files are served directly from SQLite without re-invoking LLMs.
- **Bounded Concurrency + Per-Repo Locking**: `get_repo_lock()` prevents conflicting concurrent audits on the same repo, while `asyncio.Semaphore(3)` parallelizes multi-file audits without exhausting provider rate limits.
- **Secret Exclusion & Token Clamping**: `_should_ignore()` blocks `.env*`, private keys, and certificates from ever being indexed or sent to LLMs, while `_clamp_importance()` prevents documentation/lockfiles from triggering full multi-agent audits.
- **Path Traversal Prevention (`CWE-22`)**: `sanitize_input_path()` and `ASTAnalyzer.analyze_file()` reject null bytes and resolve canonical `realpath` paths before filesystem I/O.
- **SARIF Standard Export**: Formats security findings into SARIF 2.1.0 for integration with GitHub Code Scanning and CI pipelines.
