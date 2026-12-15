# Shivaizer ERP AI Copilot — Implementation Plan & Architecture Summary

## 1. Objective & Architectural Alignment

End-to-end prototype of a multi-tenant ERP AI Copilot enabling authenticated users to query and perform RBAC-authorized writes across Sales, Purchases, Vendors, and Inventory data in natural language or structured SQL with strict backend-enforced tenant isolation, Role-Based Access Control (RBAC), domain/case field validation, SQL AST safety, and prompt-injection/synthetic-data defenses.

### Implemented Stack (Python FastAPI + Angular 19 + Multi-DB MySQL / SQLite Fallback)
- **Frontend (`frontend-angular/`)**: Angular 19 standalone SPA (flat `Obsidian & Lime` dark/light operations UI with custom scrollbars and micro-interactions) with 9 modular components (`login-view`, `top-command-bar`, `workspace-sidebar`, `query-command-box`, `write-sql-panel`, `telemetry-strip`, `results-grid`, `inspector-drawer`, `denial-callout`), demo login for all 8 accounts, tenant/role scope sidebar with Read/Write permission badges, Copilot-prefilled `INSERT`/`UPDATE`/`DELETE` form with strict client-side validation, sortable/filterable results table with CSV export, Execution Trace / Validated SQL / Row / Admin Audit inspector tabs, spoof-header simulation toggle, and structured `403`/`400` feedback.
- **Core API, Auth, Tenant Gateway & AI Copilot (`backend-python/`)**: Python + FastAPI modular backend:
  - **Auth & JWT Gateway (`app/auth/`)**: Authenticates users against `shivaizer_control.users` via `bcrypt`, issues signed HS256 JWTs (`sub`, `username`, `full_name`, `tenant_id`, `tenant_name`, `role`, `iat`, `exp`), and ignores/logs any client-supplied `X-Tenant-ID` header or `tenant_id` query/body claims (`detect_and_log_ignored_tenant`).
  - **Multi-Tenant DB Router (`app/db/tenant_router.py`)**: Resolves isolated per-tenant SQLAlchemy engines strictly from verified JWT `tenant_id` (`shivaizer_tenant_alpha`, `shivaizer_tenant_beta`), routing reads over least-privilege read-only connections (`copilot_ro_alpha` / `copilot_ro_beta` in MySQL mode, or `?mode=ro` SQLite URIs locally) and gated RBAC writes over `execute_tenant_write_query`.
  - **RBAC Policy Engine (`app/rbac/policy.py`)**: Enforces table, column (`unit_cost` / `unit_price`), tool, and `write_permissions` (`INSERT`/`UPDATE`/`DELETE`) allowlists across `ADMIN`, `SALES`, `PURCHASE`, and `VIEWER` before and after query/write planning.
  - **AI Copilot & SQL Safety (`app/copilot/`)**: Hybrid 7-tool parameterized query builders (`tools.py`), schema-pruned `run_readonly_sql`, and table-aware autocorrected write-intent parsing (`parse_write_intent` via `openai_compat` or `_fallback_parse_write`), guarded by `guardrails.py` (including cross-tenant & synthetic write blocking), `field_validation.py` (autocorrect + strict domain/case validation), and lexical per-`Select` + RBAC write `sqlglot` AST validation (`sql_validator.py`).
- **Database (`db/`)**: MySQL 8.0 schema (`db/schema.sql`) and seed dataset (`db/seed_data.sql`) for `shivaizer_control`, `shivaizer_tenant_alpha`, and `shivaizer_tenant_beta`, mirrored by `app/db/sqlite_bootstrap.py` for zero-Docker local evaluation.
- **Spring Boot Compatibility**: Stateless JWT claims, per-tenant database routing, and `/api/*` REST contracts map directly to Angular + Java Spring Boot (`OncePerRequestFilter`, `AbstractRoutingDataSource`, `RbacPolicyService`) + FastAPI AI microservice in production (detailed in [docs/candidate_instructions.md](docs/candidate_instructions.md)).

---

## 2. Role & Permission Matrix (RBAC)

| Role | Allowed Read Tables | Write Permissions (`INSERT` / `UPDATE` / `DELETE`) | Restricted Tables & Columns | Enforcement Layers |
| :--- | :--- | :--- | :--- | :--- |
| **ADMIN** | `sales_orders`, `purchase_orders`, `vendors`, `inventory_items` | `I/U/D` on all 4 tables (own tenant) | Cross-tenant data blocked | JWT tenant lock + RBAC engine + `sqlglot` AST + field validator + DB engine |
| **SALES** | `sales_orders`, `inventory_items` | `I/U` on `sales_orders` | `purchase_orders`, `vendors`, `inventory_items.unit_cost` | Fast-fail domain/column check + schema/tool pruning + AST read/write & `SELECT *` guard |
| **PURCHASE** | `purchase_orders`, `vendors`, `inventory_items` | `I/U` on `purchase_orders`, `vendors` | `sales_orders`, `inventory_items.unit_price` | Fast-fail domain/column check + schema/tool pruning + AST read/write & `SELECT *` guard |
| **VIEWER** | `inventory_items` | None (read-only) | `sales_orders`, `purchase_orders`, `vendors`, `unit_cost`, `unit_price` | Fast-fail domain/column check + schema/tool pruning + AST read/write & `SELECT *` guard |

**Tenant Isolation Rule**: A user authenticated to `tenant_alpha` can never query `tenant_beta`, even when supplying `X-Tenant-ID`, query/body `tenant_id`, natural-language cross-tenant prompts, or `shivaizer_tenant_beta.*` SQL qualifiers.

---

## 3. Delivered Implementation Phases

1. **Database Schema & Seed Data (`db/schema.sql`, `db/seed_data.sql`, `backend-python/app/db/sqlite_bootstrap.py`)**
   - `shivaizer_control`: `tenants` (2), `users` (8 across `ADMIN`, `SALES`, `PURCHASE`, `VIEWER` per tenant with `bcrypt` hashes), and `audit_logs`.
   - `shivaizer_tenant_alpha` (`SKU-A-*`, `V-ALPHA-*`, `SO-A-*`, `PO-A-*`) & `shivaizer_tenant_beta` (`SKU-B-*`, `V-BETA-*`, `SO-B-*`, `PO-B-*`): 25 distinct seeded records per table per tenant with matching MySQL/SQLite `CHECK` constraints and secondary indexes.
   - Least-privilege MySQL read-only accounts (`copilot_ro_alpha`, `copilot_ro_beta`) granted `SELECT` exclusively on their own tenant schema.

2. **FastAPI Auth, Tenant Routing, RBAC & Audit Logging (`backend-python/app/`)**
   - `POST /api/auth/login` and `GET /api/auth/me` enforcing `is_active` and `bcrypt` verification.
   - `detect_and_log_ignored_tenant` logging ignored client `X-Tenant-ID` headers and query/body `tenant_id`/`tenantId` hints via `shivaizer.security`.
   - `POST /api/copilot/parse-write` and `POST /api/copilot/write` enforcing RBAC write allowlists, domain/case validation (`HTTP 400`), and tenant-isolated write audit logging.
   - `GET /api/copilot/audit-logs` gated strictly to `ADMIN` and filtered by JWT `tenant_id`.

3. **AI Copilot, Guardrails, Field Validation & `sqlglot` AST Validator (`backend-python/app/copilot/`)**
   - 7 parameterized query tools + `run_readonly_sql` fallback with schema pruning per role, plus natural-language `parse_write_intent` supporting `INSERT`, `UPDATE`, and `DELETE` across all 4 tables with valid casing normalization.
   - Lexical per-`Select` scope AST validator and RBAC write validator (`validate_and_compile_write_sql`) blocking CTE/alias shadowing, cross-scope `ORDER BY`/`GROUP BY`/`HAVING` alias probes, restricted-column reads/writes, `exp.Anonymous` / metadata / sleep functions, 2-part and 3-part schema qualifiers, direct `alpha_*`/`beta_*` prefixed tables, tautological `WHERE` predicates (`1=1`, `OR TRUE`, `id=id`), multi-statements, `SELECT *` on restricted tables, and `LIMIT > 100`.
   - `field_validation.py` autocorrecting Copilot write fields first across all 4 tables (`confirm` -> `CONFIRMED`, `recieved` -> `RECEIVED`, `cash on delivery` -> `COD`, natural/DMY/MDY dates -> `YYYY-MM-DD`, country/email/category/name/code/numeric cleanup) before form prefill, while strictly validating uppercase codes/enums, lowercase emails, recognized countries, and numeric/date bounds on writes.
   - Input prompt-injection pre-filter (`re.S` dotall), foreign-tenant/control-plane write blockers (`validate_write_sql_input`, `validate_no_foreign_tenant_references`), synthetic/dummy/random write prompt rejection (`_SYNTHETIC_WRITE_PATTERNS`), and output secret/foreign-tenant sanitizer.

4. **Angular 19 Workspace (`frontend-angular/`)**
   - Standalone Angular 19 flat `Obsidian & Lime` workspace with dark/light tokens, custom theme-aware scrollbars, quick-fill login for all 8 demo accounts, shared `rbac-policy.ts` Read/Write matrix and 403 security probes, `WriteSqlPanelComponent` with Copilot form prefill + inline domain/case/finite-number validation + cached $O(1)$ country token lookup, `sessionStorage` bearer persistence, request/timer cancellation via `DestroyRef`, CSV formula-injection neutralization, sortable/filterable grid, Inspector Drawer (`Trace`, `SQL`, `Row`, `Audit`), and Nginx security headers + CSP (`nginx.conf`).

5. **Automated Security Verification (`backend-python/tests/`)**
   - `pytest` suite (`test_tenant_isolation.py`, `test_rbac.py`, `test_rbac_write.py`, `test_sql_safety.py`, `test_mysql_single_db.py`, `test_static_spa.py` — 105 tests) + `ruff` lint + Angular `tsc --noEmit` & production build verification documented in [docs/test_scenarios.md](docs/test_scenarios.md).

---

## 4. Deliverables Map

| Deliverable | Repository Path | Purpose |
| :--- | :--- | :--- |
| Database Schema | `db/schema.sql` | Control & per-tenant MySQL schemas + `copilot_ro_*` read-only grants |
| Seed Data | `db/seed_data.sql` | 2 tenants, 8 users across 4 roles, 25 distinct rows/table/tenant |
| Python FastAPI Backend | `backend-python/` | Auth, Tenant DB Router, RBAC Engine, AI Copilot, `sqlglot` Validator, `pytest` suite |
| Angular 19 Frontend | `frontend-angular/` | Standalone Obsidian & Lime dashboard, proxy config, Nginx container |
| Test Scenarios & Results | `docs/test_scenarios.md` | Security/functional verification matrix + captured `ruff`, `pytest`, and `ng build` output |
| Candidate & Architecture Notes | `docs/candidate_instructions.md` | Compliance matrix, security design, Spring Boot mapping, deployment assumptions |
| Setup & Packaging Guide | `README.md` | Local + Docker Compose setup, demo credentials, Option A/B notes |
| Container Orchestration | `docker-compose.yml` | MySQL 8.0 (`mysql:8.0`) + FastAPI backend + Angular/Nginx frontend |

---

## 5. Key Technical Safeguards & Delivery Readiness

1. **Zero Frontend Trust**: UI badges, tables, and prompt lists are purely presentational; tenant scope and role permissions are strictly enforced in FastAPI.
2. **Physical Tenant & Read-Only Isolation**: Separate databases per tenant queried through `copilot_ro_*` (`SELECT`-only) or SQLite `?mode=ro` engines resolved exclusively from verified JWT claims.
3. **Defense-in-Depth SQL Safety**: Parameterized tools plus lexical per-scope `sqlglot` AST validation, prompt-injection pre-filters, and output sanitization before returning data.
4. **Reproducible Delivery (Option A & Option B)**: Works offline out-of-the-box in `DB_MODE=sqlite` + `LLM_MODE=mock` without API keys or Docker, supports live OpenAI/Gemini/Ollama via `.env` and MySQL 8.0 via `docker compose up --build`, and includes a live UI walkthrough flow in [README.md](README.md).
