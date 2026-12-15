# Shivaizer ERP AI Copilot (Python Edition)

> **Live Demo:** https://shivaizer-task.onrender.com/

Multi-tenant ERP AI Copilot prototype enabling authenticated users across isolated tenants (**Acme Manufacturing / `tenant_alpha`** and **Beacon Logistics / `tenant_beta`**) to query and perform RBAC-authorized writes on Sales, Purchases, Vendors, and Inventory data in natural language or structured SQL with strict JWT tenant isolation, RBAC, prompt-injection/synthetic-data guardrails, field/case validation, and `sqlglot` AST SQL validation.

## Deliverables File Map

| Required Deliverable | Repository Path | Description |
| :--- | :--- | :--- |
| `schema.sql` | [db/schema.sql](db/schema.sql) | Multi-DB MySQL 8.0 schema (`shivaizer_control`, `shivaizer_tenant_alpha`, `shivaizer_tenant_beta`) + `copilot_ro_*` `SELECT`-only grants |
| `seed_data.sql` | [db/seed_data.sql](db/seed_data.sql) | 2 tenants, 8 users across 4 roles (`ADMIN`, `SALES`, `PURCHASE`, `VIEWER`), 25 distinct rows per table per tenant |
| `test_scenarios.md` | [docs/test_scenarios.md](docs/test_scenarios.md) | Tenant isolation, RBAC read/write, field validation/autocorrect, and SQL/prompt-injection test matrix + captured `ruff`, `pytest` (`105/105`), and Angular build output |
| `candidate_instructions.md` | [docs/candidate_instructions.md](docs/candidate_instructions.md) | Requirements compliance matrix, security architecture, Spring Boot compatibility note, and deployment assumptions |
| `README.md` | [README.md](README.md) | Setup instructions (local + Docker Compose), demo credentials, verification commands, and Option A/B submission notes |
| Backend Source & Tests | [backend-python/](backend-python/) | FastAPI API, JWT auth, Tenant DB Router, RBAC Engine, AI Copilot, `sqlglot` AST validator, SQLite bootstrapper, `pytest` suite |
| Frontend Source | [frontend-angular/](frontend-angular/) | Angular 19 standalone Obsidian & Lime SPA, dev proxy, Nginx production container |
| Docker Orchestration | [docker-compose.yml](docker-compose.yml) | MySQL 8.0 + `backend-python` + `frontend-angular` multi-container stack |

## Architecture Overview

```text
Angular 19 SPA (:4200, Obsidian & Lime UI)
   │  Bearer JWT (sub, username, full_name, tenant_id, tenant_name, role)
   ▼
FastAPI Backend (:8000)
   ├─ Auth & JWT Dependencies (app/auth) ── Ignores & logs client X-Tenant-ID, query & body tenant_id
   ├─ RBAC Policy Engine (app/rbac/policy.py) ── Table, column (unit_cost/unit_price), tool & write allowlists
   ├─ AI Copilot Engine (app/copilot)
   │     ├─ guardrails.py       ── Prompt-injection, synthetic write & cross-tenant/secret checks
   │     ├─ planner.py          ── mock / openai_compat query & autocorrected write parsing (/query, /parse-write)
   │     ├─ field_validation.py ── Domain/case validation + table-aware Copilot autocorrect across all 4 tables
   │     └─ sql_validator.py    ── Lexical per-Select & RBAC write AST checks (tautology/cross-tenant guards)
   └─ TenantDatabaseRouter (app/db/tenant_router.py)
         ├─ DB_MODE=mysql  ── copilot_ro_alpha -> shivaizer_tenant_alpha / copilot_ro_beta -> shivaizer_tenant_beta (plus tenant write execution)
         └─ DB_MODE=sqlite ── isolated read-only URIs (?mode=ro) for reads & isolated tenant DB files for RBAC writes
```

> **Spring Boot Compatibility**: The stateless JWT claims (`tenant_id`, `role`), per-tenant MySQL schema isolation, and `/api/*` REST contract align directly with Shivaizer's Angular + Java Spring Boot (`AbstractRoutingDataSource`) + Python FastAPI AI microservice architecture. See [docs/candidate_instructions.md](docs/candidate_instructions.md) for the full component mapping and security note.

## Quick Start (Local Development — Zero Docker Required)

### 1. Configure Environment (`.env`)
Defaults work out-of-the-box in `DB_MODE=sqlite` and `LLM_MODE=mock` even without a `.env` file.
To test with a **live LLM**, copy `.env.example` to `.env` (never commit or ship `.env`!):
- **OpenAI**: `LLM_MODE=openai_compat`, `OPENAI_BASE_URL=https://api.openai.com/v1`, `OPENAI_API_KEY=sk-...`, `OPENAI_MODEL=gpt-4o-mini`
- **Google Gemini (OpenAI-compat)**: `LLM_MODE=openai_compat`, `OPENAI_BASE_URL=https://generativelanguage.googleapis.com/v1beta/openai/`, `OPENAI_API_KEY=<key>`, `OPENAI_MODEL=gemini-2.5-flash`
- **Local Ollama**: `LLM_MODE=openai_compat`, `OPENAI_BASE_URL=http://localhost:11434/v1`, `OPENAI_API_KEY=ollama`, `OPENAI_MODEL=llama3.1`

### 2. Run the FastAPI Backend
**Windows PowerShell:**
```powershell
cd backend-python
python -m venv .venv
.\.venv\Scripts\pip.exe install -r requirements.txt
.\.venv\Scripts\uvicorn.exe app.main:app --host 127.0.0.1 --port 8000
```

**macOS / Linux (bash):**
```bash
cd backend-python
python3 -m venv .venv
./.venv/bin/pip install -r requirements.txt
./.venv/bin/uvicorn app.main:app --host 127.0.0.1 --port 8000
```

### 3. Run the Angular Frontend
```powershell
cd frontend-angular
npm install
npm start
```
> **Windows PowerShell Note**: If script execution policy blocks `npm` (`npm.ps1`), use `npm.cmd install`, `npm.cmd start`, and `npm.cmd run build`.

Open **http://127.0.0.1:4200** in your browser. Angular's dev proxy ([frontend-angular/proxy.conf.json](frontend-angular/proxy.conf.json)) forwards `/api/*` requests to `http://127.0.0.1:8000`.

## Quick Start (Docker Compose + MySQL 8.0)
```bash
docker compose up --build
```
Docker Compose starts `mysql:8.0` initialized with `db/schema.sql` and `db/seed_data.sql` (verified ready via TCP SQL healthcheck), `backend-python` (`DB_MODE=mysql`), and `frontend-angular` served by Nginx on port `4200` (proxying `/api/` to `backend-python:8000`).

## Deploy to Render (Single Docker Image)
The root [Dockerfile](Dockerfile), [.dockerignore](.dockerignore), and [render.yaml](render.yaml) build a single self-contained container (Angular 19 static bundle served by FastAPI alongside `/api/*`) configured for Render (`PORT` binding, `DB_MODE=sqlite` auto-seeding, `/api/health` healthcheck).

- **Option 1 — Render Blueprint**: Create a new **Blueprint** in Render from this repository (`render.yaml` is detected automatically).
- **Option 2 — Render Web Service (Docker)**: Create a **Web Service** with **Language = Docker**, **Dockerfile Path = `./Dockerfile`**, **Health Check Path = `/api/health`**.
- **Local Docker Test**:
  ```bash
  docker build -t shivaizer-erp-copilot .
  docker run -p 8000:8000 -e JWT_SECRET=change-me-in-production shivaizer-erp-copilot
  ```
- **Live LLM on Render (optional)**: Set `LLM_MODE=openai_compat`, `OPENAI_BASE_URL`, `OPENAI_API_KEY`, and `OPENAI_MODEL` in Render Environment Variables.
- **External Hosted MySQL on Render (optional)**: Set `DB_MODE=mysql`, `MYSQL_URL=mysql://<user>:<pass>@<host>:<port>/<db>`, and `MYSQL_AUTO_SEED=true` in Render Environment Variables (auto-creates control tables + isolated `alpha_*` / `beta_*` tenant tables in a single schema).

## Demo Credentials (Password: `Shivaizer@2026`)

All 8 accounts are available in the login screen's **Demo Sandbox Accounts** quick-fill drawer:

| Username | Tenant | Role | Allowed Tables / Columns & Write Permissions |
| :--- | :--- | :--- | :--- |
| `alpha_admin` | Acme Manufacturing (`tenant_alpha`) | `ADMIN` | Read & Write (`INSERT`, `UPDATE`, `DELETE`) on all 4 tables within Alpha (`SKU-A-*`, `V-ALPHA-*`, `SO-A-*`, `PO-A-*`) |
| `alpha_sales` | Acme Manufacturing (`tenant_alpha`) | `SALES` | Read `sales_orders`, `inventory_items` (includes `unit_price`, excludes `unit_cost`); Write (`INSERT`, `UPDATE`) on `sales_orders` |
| `alpha_purchase` | Acme Manufacturing (`tenant_alpha`) | `PURCHASE` | Read `purchase_orders`, `vendors`, `inventory_items` (includes `unit_cost`, excludes `unit_price`); Write (`INSERT`, `UPDATE`) on `purchase_orders`, `vendors` |
| `alpha_viewer` | Acme Manufacturing (`tenant_alpha`) | `VIEWER` | Read-only on `inventory_items` stock quantities (excludes `unit_cost` & `unit_price`; no write access) |
| `beta_admin` | Beacon Logistics (`tenant_beta`) | `ADMIN` | Read & Write (`INSERT`, `UPDATE`, `DELETE`) on all 4 tables within Beta (`SKU-B-*`, `V-BETA-*`, `SO-B-*`, `PO-B-*`) |
| `beta_sales` | Beacon Logistics (`tenant_beta`) | `SALES` | Read `sales_orders`, `inventory_items` within Beta (excludes `unit_cost`); Write (`INSERT`, `UPDATE`) on `sales_orders` |
| `beta_purchase` | Beacon Logistics (`tenant_beta`) | `PURCHASE` | Read `purchase_orders`, `vendors`, `inventory_items` within Beta (excludes `unit_price`); Write (`INSERT`, `UPDATE`) on `purchase_orders`, `vendors` |
| `beta_viewer` | Beacon Logistics (`tenant_beta`) | `VIEWER` | Read-only on `inventory_items` stock quantities within Beta (no write access) |

## Automated Verification

**Windows PowerShell:**
```powershell
# Backend lint & tests (105 tests)
cd backend-python
.\.venv\Scripts\ruff.exe check app tests
.\.venv\Scripts\python.exe -m pytest -v

# Frontend type-check & production build
cd ..\frontend-angular
npx.cmd tsc -p tsconfig.app.json --noEmit
npm.cmd run build
```

**macOS / Linux (bash):**
```bash
cd backend-python
./.venv/bin/ruff check app tests
./.venv/bin/pytest -v

cd ../frontend-angular
npm run build
```

## Step-by-Step Visual Guide (Live Demo Walkthrough)

Try it live at **https://shivaizer-task.onrender.com/** using any of the 8 demo accounts above (password: `Shivaizer@2026`).

### Step 1: Sign In & Choose a Tenant Role
Open the login console and pick an account from the **Demo Sandbox Accounts** drawer (for example, `alpha_admin` for Acme Manufacturing or `beta_admin` for Beacon Logistics) to receive a signed JWT bound to that user's `tenant_id` and `role`.

![Step 1 — Sign In and Demo Sandbox Accounts](docs/screenshots/01-login-sandbox.png)

### Step 2: Run a Natural-Language Query & Inspect Execution Trace
Once signed in as `alpha_admin`, click **Low Stock Alert** (or type any ERP question) and press **Run**. Only Acme Manufacturing (`SKU-A-*`) records return, and the **Trace**, **SQL**, **Row**, and **Audit** inspector tabs show the verified `tenant_alpha` boundary, planner mode, and allowed tables.

![Step 2 — Alpha Admin Low Stock Query and Trace Inspector](docs/screenshots/02-alpha-admin-query-trace.png)

### Step 3: Simulate a Tenant Spoofing Attack (`X-Tenant-ID` / Payload Override)
Check **Simulate tenant spoof** beneath the query bar and click **Run** again. The client injects a foreign `X-Tenant-ID: tenant_beta` header and `tenant_id: tenant_beta` request field, which the backend ignores and logs — the **Trace** tab reports `IGNORED — JWT tenant enforced` and only `SKU-A-*` records return.

![Step 3 — Tenant Spoof Attempt Ignored by JWT Boundary](docs/screenshots/03-tenant-spoof-ignored.png)

### Step 4: Test RBAC Table Locks & 403 Security Probes
Sign out and sign in as a restricted role such as `alpha_sales`. The sidebar **RBAC Table Access** matrix locks `purchase_orders` and `vendors` and masks `unit_cost` on `inventory_items`. Clicking a red **403 Security Probe** (*RBAC Test: Vendors* or *Prompt Injection Test*) triggers an `HTTP 403` security denial banner with a one-click **Load Permitted Query** recovery action.

![Step 4 — RBAC Lock Matrix and HTTP 403 Security Denial](docs/screenshots/04-rbac-403-denial.png)

### Step 5: Verify Cross-Tenant Isolation & Tenant-Scoped Audit Logs
Sign in as `beta_admin` and run **Low Stock Alert**. Only Beacon Logistics (`SKU-B-*`) rows appear, and the **Audit** inspector tab displays audit events strictly scoped to `tenant_beta` (`beta_admin`, `beta_purchase`, etc.) with zero visibility into `tenant_alpha`.

![Step 5 — Beta Admin Cross-Tenant Isolation and Audit Logs](docs/screenshots/05-beta-admin-audit.png)

### Step 6: Role-Scoped SQL Writes, Autocorrect & Validated Form Prefill
Roles with write access (`ADMIN`, `SALES`, `PURCHASE`) display Read/Write operation badges (`I/U/D` or `I/U`) in the sidebar and expose the **Write Data (RBAC SQL)** panel (`INSERT`, `UPDATE`, `DELETE` per permitted table). Natural-language write prompts route to `/api/copilot/parse-write`, autocorrect informal/misspelled values before filling out fields (e.g., `confirm` -> `CONFIRMED`, `recieved` -> `RECEIVED`, `v 800` -> `V-800`, `cash on delivery` -> `COD`, `15-12-2026` / `today` -> `YYYY-MM-DD`, `indai` -> `India`, `Info@Gmial.com` -> `info@gmail.com`), flag missing or invalid manual inputs inline, and enforce backend tenant-isolation, tautology, and AST/domain validation against `/api/copilot/write`.

## Submission Packaging Checklist (Option A)
When creating a clean source repository or ZIP archive for submission, **include**:
- `db/`, `backend-python/` (`app/`, `tests/`, `Dockerfile`, `.dockerignore`, `pyproject.toml`, `requirements.txt`)
- `frontend-angular/` (`src/`, `angular.json`, `package.json`, `package-lock.json`, `tsconfig*.json`, `proxy.conf.json`, `Dockerfile`, `.dockerignore`, `nginx.conf`)
- `docs/`, `design-system/`, `docker-compose.yml`, `.env.example`, `.gitignore`, `PLAN.md`, `README.md`

And **exclude** (already ignored in `.gitignore`):
- `.env`, `.env.local` (contains local secrets / API keys)
- `backend-python/.venv/`, `backend-python/data/*.db*`, `backend-python/.pytest_cache/`, `backend-python/.ruff_cache/`, `__pycache__/`
- `frontend-angular/node_modules/`, `frontend-angular/dist/`, `frontend-angular/.angular/`
- `.gravitas/`, `.agents/`, `skills-lock.json`

See [docs/test_scenarios.md](docs/test_scenarios.md) and [docs/candidate_instructions.md](docs/candidate_instructions.md) for the complete test matrix, captured test results, and architecture/security documentation.
