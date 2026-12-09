---
title: CodeAuditAI
emoji: 🛡️
colorFrom: indigo
colorTo: slate
sdk: docker
app_port: 7860
pinned: false
license: mit
---

# CodeAuditAI

An autonomous multi-agent code security and performance review studio built with **FastAPI**, **LangGraph**, **ChromaDB**, and **SQLite**.

## Features

- **Multi-Agent Security & Performance Audits**: LangGraph-orchestrated review pipeline (`app/agents/reviewer.py`) that runs parallel Security Auditor and Performance Critic nodes, followed by a Joint Reconciler and AST-verified Patch Critic.
- **Static & Structural Analysis**: Built-in AST analysis (`ast_analyzer.py`), call graph generation (`call_graph.py`), and polyglot language detection (`language_detector.py`).
- **Semantic Code Indexing & Smart Caching**: Indexes repository chunks into ChromaDB (`vector_db.py`) alongside SHA-256 file hashes in SQLite (`sqlite_db.py`) for incremental caching, while excluding sensitive files (`.env`, keys, certificates).
- **Multiple Export Formats**: Generates Markdown audit reports (`/export/markdown`), SARIF reports (`/export/sarif`), and unified git patches (`/export/patch`).
- **Web Studio & REST API**: Interactive web UI (`app/static/index.html`, `/docs`) and FastAPI endpoints (`/api/docs`) supporting single-file analysis, full repository audits (`/analyze-repo`), GitHub repo cloning (`/analyze-github`), and BYOK provider configuration (`/api/byok/config`).

## Tech Stack

- **Backend**: Python 3.10+, FastAPI, Uvicorn, Pydantic
- **AI / Agents**: LangGraph, LangChain, `langchain-google-genai` (with BYOK support for Google AI Studio, Anthropic, OpenAI, DeepSeek, and GitHub Copilot)
- **Storage**: SQLite (`codeaudit.db`), ChromaDB (`chroma_storage/`)
- **Frontend**: Static HTML/JS (`app/static/index.html`, `app/static/docs.html`)

## Getting Started

### Prerequisites

- Python 3.10+
- `pip`

### Installation

```bash
pip install -r requirements.txt
```

Or run the provided setup script:

```bash
./install.sh
```

### Environment Setup

Configure your `.env` file with the required LLM API key(s) (e.g., `GEMINI_API_KEY` / `GOOGLE_API_KEY`), or configure keys at runtime via the BYOK settings UI.

### Running the Studio

```bash
uvicorn app.main:app --reload
```

Then open `http://127.0.0.1:8000` for the web studio or `http://127.0.0.1:8000/api/docs` for the interactive API documentation.

## Project Structure

```text
├── app/
│   ├── agents/          # LangGraph multi-agent reviewer (Security, Performance, Reconciler, Patch Critic)
│   ├── api/             # API modules
│   ├── services/        # AST, call graph, scanner, SQLite, ChromaDB, BYOK LLM client, SARIF & report exporters
│   ├── static/          # Web studio UI (index.html, docs.html)
│   ├── utils/           # Diff builder and helpers
│   └── main.py          # FastAPI application entry point & routes
├── examples/            # Sample demo application for testing audits
├── cloned_repos/        # Target directory for cloned GitHub repositories
├── pyproject.toml       # Package metadata and dependencies
└── requirements.txt     # Pinned Python dependencies
```

## License

MIT
