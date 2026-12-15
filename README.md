---
title: TraceGraph AI API
emoji: 🔍
colorFrom: blue
colorTo: indigo
sdk: gradio
app_file: app.py
pinned: false
---
# TraceGraph AI

An incident root-cause analysis and investigation workspace combining a FastAPI backend, a Next.js frontend, Neon PostgreSQL, ChromaDB, and graph-based retrieval/analysis workflows, orchestrated locally with Docker Compose.

> **Honest Scope Note:** This README reflects the verified architecture, services, and local Docker Compose setup built for TraceGraph AI. Where exact module/script names or optional tool integrations vary across branches or local files, placeholders are explicitly noted so only verified components are documented.

---

## Key Capabilities & Architecture

* **Multi-Service Local Stack (`docker-compose.yml`):**
  * **Backend (`tg-backend`):** Python 3.12 + FastAPI served via Uvicorn on port `8000`.
  * **Frontend (`tg-frontend`):** Next.js application served on port `3000` (configured for local development via Docker Compose with `.dockerignore` excluding host `node_modules` and `.next`).
* **Retrieval, Graph & Storage Layer:**
  * **ChromaDB:** Vector/embedding retrieval (with embedding model initialization such as `all-MiniLM-L6-v2` on startup).
  * **Graph / Hybrid RAG & Agentic Workflows:** Graph-assisted context and root-cause analysis pipelines alongside structured/relational persistence on **Neon PostgreSQL**.
  * **LLM Providers:** Configured via environment variables (such as Groq / Gemini API keys depending on active service configuration).
  * **Access & UI Workflows:** Role/session handling (e.g., `frontend/lib/rbac.ts`) and views such as `/` and `/history`.
* **Tools & Integrations (Verify Exact Repo Wiring Before Claiming):**
  * If your repo includes Model Context Protocol (MCP) servers/tools, external observability connectors, or specific agent tool definitions, list only the exact tools and endpoints present in your codebase—do not list unverified integrations.

---

## Project Structure (Full Layout with Placeholders for Exact Local Files)

> Adjust exact filenames below to match what is currently committed in `tracegraph-ai`.

```text
tracegraph-ai/
├── .env                          # Local secrets & config (gitignored & dockerignored; never commit)
├── .gitignore                    # Ignores .env, build artifacts, caches, etc.
├── docker-compose.yml            # Orchestrates tg-backend (8000) and tg-frontend (3000)
├── README.md                     # Project documentation
│
├── backend/
│   ├── Dockerfile                # Python 3.12 + FastAPI + Uvicorn image definition
│   ├── .dockerignore             # Excludes venv, __pycache__, .env, local cache files
│   ├── requirements.txt          # Python dependencies (FastAPI, Uvicorn, ChromaDB, LLM/Graph libs, etc.)
│   ├── main.py                   # FastAPI app entrypoint [verify exact path, e.g., backend/main.py]
│   ├── ingestion.py              # Data/trace/document ingestion logic [verify exact filename]
│   ├── api/                      # Route handlers / routers [verify exact folder & filenames]
│   │   └── ...
│   ├── services/                 # GraphRAG, ChromaDB, LLM, DB & tool services [verify exact structure]
│   │   ├── graph/                # Graph construction / traversal / root-cause logic [if present]
│   │   ├── rag_or_vector/        # ChromaDB / retrieval modules [if present]
│   │   ├── agents_or_tools/      # Agent / tool / MCP modules [only if present in repo]
│   │   └── db/                   # Neon PostgreSQL connection / models / queries [if present]
│   └── tests/                    # Backend tests [if present]
│       └── ...
│
└── frontend/
    ├── Dockerfile                # Node / Next.js container build & startup command
    ├── .dockerignore             # Excludes node_modules, .next, .env*, .git (prevents OS binary clash)
    ├── package.json              # Frontend dependencies & scripts (e.g., dev, build, lint)
    ├── package-lock.json         # Lockfile for deterministic npm ci installs
    ├── next.config.ts            # Next.js configuration [or next.config.mjs / next.config.js]
    ├── tsconfig.json             # TypeScript configuration
    ├── eslint.config.mjs         # Linting rules [if present]
    ├── AGENTS.md                 # Agent/contributor notes [if present in repo]
    ├── public/                   # Static assets [if present]
    │   └── ...
    ├── lib/
    │   └── rbac.ts               # Role levels & session helpers [verify exact exports]
    └── src/                      # Next.js App Router / UI components [verify if app/ is inside src/ or root]
        ├── app/
        │   ├── page.tsx          # Main workspace view (/)
        │   ├── history/
        │   │   └── page.tsx      # History view (/history)
        │   └── ...
        └── components/           # UI components [if present]
            └── ...

            