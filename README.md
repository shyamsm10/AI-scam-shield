# ScamShield AI — Full-Stack Scam Detection Platform

ScamShield AI is a production-grade full-stack security platform that detects and explains digital scams across **text/emails**, **URLs**, and **uploaded screenshots**. Every submission returns a calibrated risk verdict (`Safe`, `Suspicious`, `Dangerous`), a confidence index (`0–100`), plain-language red flags with sanitized evidence, and actionable next steps.

---

## Key Capabilities

- **Multi-Modal Scam Analysis**:
  - **Text / Email / Offer Scanner**: Detects artificial urgency, credential/OTP/seed-phrase harvesting, irreversible payment demands (gift cards, wire, crypto), authority impersonation, embedded malicious URLs, and adversarial prompt-injection attempts.
  - **SSRF-Hardened URL Inspector**: Safely fetches web pages using DNS-pinned IP validation, private/metadata IP blocking, manual redirect hop bounds, 512 KB streaming limits, and HTML DOM analysis (mismatched anchor text vs. `href`, external password-harvesting `<form>` actions, meta-refresh redirects, obfuscated scripts).
  - **Screenshot / Image Analyzer**: Validates image magic bytes (`PNG`, `JPEG`, `WEBP`, `GIF`), blocks SVG/HTML polyglots, strips EXIF metadata, and supports multimodal LLM vision analysis.
- **Prompt-Injection-Isolated AI Layer**: Uses per-request cryptographic nonce boundaries (`<untrusted_input_{nonce}>`), boundary-tag neutralization, strict Pydantic JSON validation, and a monotonic deterministic safety floor so injected payloads cannot force a `Dangerous` input to return `Safe`. Works seamlessly with OpenAI, Google Gemini, or offline in deterministic heuristic mode (`AI_PROVIDER=heuristic` / `auto`).
- **Authenticated Scan History Dashboard**: Signed-in users get persisted scan records in PostgreSQL with KPI summaries, verdict/type filters, search, detail inspection modals, and deletion.
- **Rate-Limited Public Quick-Check API**: Unauthenticated users can run quick checks throttled via Redis sliding-window counters with `X-RateLimit-*` and `Retry-After` headers.
- **Reference-Quality Frontend**: React + TypeScript + Vite with a custom Obsidian telemetry design system, Framer Motion (`prefers-reduced-motion` aware), an interactive **React Three Fiber** 3D Threat Telemetry Core (with automatic SVG fallback), and WCAG AA accessibility.

---

## Repository Structure

```text
AI Scam Shield/
├── .github/workflows/ci.yml        # Backend + Frontend lint, typecheck, tests, security audits
├── .env.example                    # Environment configuration template
├── docker-compose.yml              # PostgreSQL 16, Redis 7, FastAPI backend, Nginx frontend
├── SECURITY.md                     # Threat model, SSRF, prompt-injection, auth & disclosure policy
├── README.md
├── docs/
│   └── openapi.json                # Exported OpenAPI 3.1 specification
├── backend/
│   ├── Dockerfile
│   ├── pyproject.toml
│   ├── alembic.ini
│   ├── alembic/                    # Database migrations
│   ├── scripts/export_openapi.py
│   ├── app/
│   │   ├── main.py                 # FastAPI app factory & security headers middleware
│   │   ├── core/                   # Config, Argon2id/JWT/CSRF primitives, Redis, JSON logging
│   │   ├── db/                     # Async SQLAlchemy 2.0 engine & base
│   │   ├── models/                 # User, RefreshToken, ScanRecord ORM models
│   │   ├── schemas/                # Pydantic v2 request/response contracts
│   │   ├── repositories/           # Typed data access repositories
│   │   ├── services/               # AuthService, SSRF fetcher, HeuristicEngine, AIAnalyzer, ScanService
│   │   └── controllers/            # Health, Auth, and Scan API routers + dependencies
│   └── tests/
│       ├── unit/                   # Security, SSRF, heuristic engine, AI isolation tests
│       └── integration/            # Auth rotation/reuse/lockout, scan endpoints, rate limiting tests
└── frontend/
    ├── Dockerfile
    ├── nginx.conf
    ├── package.json
    ├── vite.config.ts
    └── src/
        ├── App.tsx
        ├── index.css               # Custom design system tokens & accessible primitives
        ├── lib/api.ts              # Typed API client with automatic refresh rotation & CSRF
        ├── context/AuthContext.tsx
        ├── components/
        │   ├── Auth/AuthModal.tsx
        │   ├── Dashboard/          # ScanHistoryDashboard, ScanDetailModal
        │   ├── Layout/             # Navbar, Footer
        │   ├── RiskMeter/          # RiskMeter3D (R3F + SVG fallback), RiskScoreBadge
        │   └── Scanner/            # ScannerWorkbench, ImageDropzone, ScanResultsPanel
        └── __tests__/              # Vitest + Testing Library unit tests
```

---

## Quick Start (Docker Compose — Recommended)

1. **Copy environment variables**:
   ```bash
   cp .env.example .env
   ```
   Update `JWT_SECRET_KEY` in `.env` with a strong 64+ character random string (e.g. `openssl rand -hex 32`), and optionally add `OPENAI_API_KEY` or `GEMINI_API_KEY`. If no LLM key is provided, ScamShield AI runs in `deterministic_heuristic` mode with full URL, DOM, text, and image forensics.

2. **Start the full stack**:
   ```bash
   docker compose up --build
   ```

3. **Access the services**:
   - **Frontend UI**: http://localhost:3000
   - **Backend API**: http://localhost:8000/api/v1/health
   - **Interactive Swagger UI**: http://localhost:8000/docs
   - **ReDoc**: http://localhost:8000/redoc

---

## Local Development Setup

### Prerequisites
- Python `3.11+` and [`uv`](https://docs.astral.sh/uv/)
- Node.js `20+` and `npm`
- PostgreSQL `16` and Redis `7` (you can run just the DBs via `docker compose up -d postgres redis`)

### 1. Backend
```bash
cd backend
uv sync --all-extras

# Run database migrations against PostgreSQL
uv run alembic upgrade head

# Start development server
uv run uvicorn app.main:app --reload --port 8000
```

#### Backend Tests, Linting, Typechecking & OpenAPI Export
```bash
cd backend
uv run pytest -v --cov=app --cov-report=term-missing
uv run ruff check app tests
uv run mypy app
uv run bandit -r app -ll
uv run python scripts/export_openapi.py --check
```

### 2. Frontend
```bash
cd frontend
npm install
npm run dev
```

#### Frontend Checks & Production Build
```bash
cd frontend
npm run typecheck
npm run lint
npm test
npm run build
```

---

## API Overview & OpenAPI Documentation

The complete OpenAPI 3.1 specification is exported at [`docs/openapi.json`](docs/openapi.json) and served live at `/openapi.json`, `/docs`, and `/redoc`.

| Method | Endpoint | Auth | Description |
| :--- | :--- | :--- | :--- |
| `GET` | `/api/v1/health` | Public | Healthcheck for API, PostgreSQL, and Redis |
| `POST` | `/api/v1/auth/register` | Public | Register account, issue JWT + `HttpOnly` refresh & CSRF cookies |
| `POST` | `/api/v1/auth/login` | Public | Login with Argon2id verification & brute-force lockout (`423`) |
| `POST` | `/api/v1/auth/refresh` | Cookie + CSRF | Rotate refresh token; revokes token family on reuse detection |
| `POST` | `/api/v1/auth/logout` | Cookie + CSRF | Revoke active refresh token family and clear cookies |
| `GET` | `/api/v1/auth/me` | Bearer JWT | Fetch current user profile |
| `POST` | `/api/v1/scans/text` | Optional JWT | Analyze text/email/SMS (persists to history when signed in) |
| `POST` | `/api/v1/scans/url` | Optional JWT | SSRF-safe URL fetch + DOM/brand phishing analysis |
| `POST` | `/api/v1/scans/image` | Optional JWT | Upload screenshot (`multipart/form-data`), strip EXIF & analyze |
| `GET` | `/api/v1/scans/history` | Bearer JWT | Paginated scan history with verdict stats, search & filters |
| `GET` | `/api/v1/scans/{scan_id}` | Bearer JWT | Retrieve details of a saved scan |
| `DELETE` | `/api/v1/scans/{scan_id}` | Bearer JWT | Delete a saved scan |

---

## Production Deployment Checklist

- Set `ENVIRONMENT=production` and `COOKIE_SECURE=true` behind a TLS-terminating reverse proxy.
- Generate a unique 64+ character `JWT_SECRET_KEY` (startup fails fast if a weak/default secret is detected).
- Restrict `CORS_ORIGINS` to your exact production frontend origin(s).
- Configure managed PostgreSQL TLS (`sslmode=require`) and authenticated Redis.
- Schedule regular `pip-audit` and `npm audit` checks (automated in `.github/workflows/ci.yml`).
