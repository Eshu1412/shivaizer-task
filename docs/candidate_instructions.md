# Candidate Instructions & Architecture Note

## 1. Requirements Compliance Matrix

| Requirement | Implementation File(s) | Key Design Choice |
| :--- | :--- | :--- |
| Multi-DB MySQL schema & RO grants | `db/schema.sql`, `db/seed_data.sql` | Separate schemas (`shivaizer_control`, `shivaizer_tenant_alpha`, `shivaizer_tenant_beta`) + `copilot_ro_alpha` / `copilot_ro_beta` `SELECT`-only MySQL users + secondary indexes & `ENUM` constraints |
| Isolated local SQLite runtime | `backend-python/app/db/sqlite_bootstrap.py`, `backend-python/app/db/tenant_router.py` | 3 distinct `.db` files with `CHECK` status constraints, 6 matching indexes, `PRAGMA foreign_keys = ON`, and `contextlib.closing`; tenant engines open with `file:...?mode=ro` URI mirroring MySQL isolation locally |
| JWT Auth & Tenant Propagation | `backend-python/app/auth/security.py`, `app/auth/dependencies.py`, `app/auth/router.py`, `app/copilot/router.py` | HS256 JWT carrying `sub`, `username`, `full_name`, `tenant_id`, `tenant_name`, `role`, `iat`, `exp`; `detect_and_log_ignored_tenant` ignores and logs client `X-Tenant-ID` headers and query/body `tenant_id` across auth & copilot routes (`/query`, `/write`, `/samples`, `/audit-logs`) |
| RBAC Policy Engine | `backend-python/app/rbac/policy.py` | Declarative table, column, tool, and `write_permissions` allowlists for `ADMIN`, `SALES`, `PURCHASE`, `VIEWER` (including column exclusion of `unit_cost` / `unit_price` and operation-scoped `INSERT`/`UPDATE`/`DELETE`) |
| Hybrid Tool-Calling, NL2SQL & Write Intent Parsing | `backend-python/app/copilot/tools.py`, `app/copilot/planner.py`, `app/copilot/field_validation.py` | 7 role-filtered parameterized query tools + schema-pruned `openai_compat` LLM planner + deterministic `mock` fallback; `/parse-write` extracts `INSERT`/`UPDATE`/`DELETE` intents across all 4 tables, finds matching records, and autocorrects/normalizes all field values |
| SQL AST Validator, Field Validation & Guardrails | `backend-python/app/copilot/sql_validator.py`, `app/copilot/field_validation.py`, `app/copilot/guardrails.py` | Lexical per-`Select` & RBAC write (`validate_and_compile_write_sql`) `sqlglot` AST checks (including tautological `WHERE` & direct prefixed-table blocks); strict domain/case validation (`WriteValueValidationError` -> HTTP `400`); dotall (`re.S`) prompt-injection, cross-tenant write SQL, synthetic write blocking, and output leakage guards |
| Audit Logging | `backend-python/app/db/audit.py`, `app/copilot/router.py` | Persists `ALLOWED` & `DENIED` decisions (including `sql_write` and `write_parse`) in `shivaizer_control.audit_logs`, exposed via `GET /api/copilot/audit-logs` strictly to `ADMIN` scoped by JWT `tenant_id` |
| Angular 19 Obsidian & Lime Dashboard | `frontend-angular/src/app/app.component.*`, `components/*`, `rbac-policy.ts`, `copilot.service.ts`, `models.ts`, `styles.css`, `styles/tokens.css` | Flat dark/light standalone Angular 19 dashboard with 9 components (including `WriteSqlPanelComponent`), shared `rbac-policy.ts` permissions, `sessionStorage` bearer storage, cancellation lifecycle via `DestroyRef`, CSV formula neutralization, cached country validation, custom scrollbars, filterable/sortable grid, and 4-tab Inspector Drawer |
| Containerization & Proxy | `docker-compose.yml`, `backend-python/Dockerfile`, `backend-python/.dockerignore`, `frontend-angular/{Dockerfile,.dockerignore,nginx.conf}` | TCP SQL healthcheck (`start_period: 30s`) waiting for MySQL seed completion, parameterized `CORS_ORIGINS`, build-context `.dockerignore` hygiene, and Nginx `/api/` reverse proxy with hardened CSP, `X-Frame-Options`, `nosniff`, `Referrer-Policy`, and `Permissions-Policy` headers |
| Automated Tests & Scenarios | `backend-python/tests/*.py`, `docs/test_scenarios.md` | 105 `pytest` tests covering tenant isolation, spoofing, all 8 users across RBAC read & write (`test_all_8_accounts_role_and_table_matrix`), `JOIN USING`/`NATURAL JOIN`/session-var blocks, expanded write tautologies & positional `INSERT`/`UPSERT` guards, `NaN`/`Inf` rejection, LIKE wildcard escaping, field autocorrect & validation, config `APP_ENV=prod` guards, single-DB MySQL rewriting, static SPA fallback, and `sqlglot` AST/prompt-injection/secret-leak defenses |

---

## 2. Architecture & Security Design Notes

### Identity & Tenant Propagation
1. Users authenticate via `POST /api/auth/login` against `shivaizer_control.users` (`is_active` check + `bcrypt` password verification).
2. The backend issues an HS256 JWT containing immutable claims (`sub`, `username`, `full_name`, `tenant_id`, `tenant_name`, `role`, `iat`, `exp`).
3. Protected endpoints resolve identity exclusively from the verified JWT signature via `get_current_user` (`app/auth/dependencies.py`).
4. `detect_and_log_ignored_tenant` (`app/auth/dependencies.py`) inspects any client-supplied `X-Tenant-ID` header, query parameter (`tenant_id`/`tenantId`), or JSON body field (`tenant_id`/`tenantId`) across `/api/auth/login`, `/api/auth/me`, `/api/copilot/query`, `/api/copilot/write`, `/api/copilot/samples`, and `/api/copilot/audit-logs`. Client hints are always ignored, logged as warnings on the `shivaizer.security` logger, and flagged as `spoof_ignored=True` in `ExecutionTrace`.
5. `TenantDatabaseRouter` (`app/db/tenant_router.py`) resolves the target database engine exclusively from `principal.tenant_id` (`tenant_alpha` -> `shivaizer_tenant_alpha`, `tenant_beta` -> `shivaizer_tenant_beta`).

### Authorization (Backend-Enforced RBAC)
- **Zero Frontend Trust**: UI navigation, sidebar lock icons, and sample prompts are purely presentational hints; all enforcement occurs in FastAPI before and after planning.
- **Role Matrix** (`app/rbac/policy.py`):
  - `ADMIN`: Read & Write (`INSERT`, `UPDATE`, `DELETE`) across `sales_orders`, `purchase_orders`, `vendors`, `inventory_items` (own tenant only).
  - `SALES`: Read `sales_orders`, `inventory_items` (excludes `unit_cost`); Write (`INSERT`, `UPDATE`) on `sales_orders`; denied `purchase_orders`, `vendors`.
  - `PURCHASE`: Read `purchase_orders`, `vendors`, `inventory_items` (excludes `unit_price`); Write (`INSERT`, `UPDATE`) on `purchase_orders`, `vendors`; denied `sales_orders`.
  - `VIEWER`: Read-only on `inventory_items` stock metadata & quantities (excludes `unit_cost` and `unit_price`); zero write permissions.
- **Multi-Stage Enforcement**:
  1. `RbacPolicyEngine.check_question_domain_access` fails fast (`403 Forbidden`) when natural-language input targets a restricted domain (`sales`, `purchase orders`/`POs`, `vendors`, `unit_cost`, `unit_price`).
  2. In LLM mode (`openai_compat`), both tool schemas (`get_openai_tools_for_role`) and system schema DDL (`get_allowed_schema_ddl`) are pruned strictly to the caller's role.
  3. After planning, `validate_tool_access` and `validate_and_compile_sql` re-verify every tool, table, and column in every query scope against the caller's RBAC allowlist before DB execution.

### Query Generation & Validation
- **Primary Path (Parameterized Tools)**: Standard ERP intents map to 7 parameterized query builders in `app/copilot/tools.py` (`get_sales_summary`, `list_sales_orders`, `list_inventory_items`, `list_low_stock_inventory`, `get_vendor_spend`, `list_purchase_orders`, `list_vendors`). Inventory projections dynamically select only role-permitted columns. When `planned.params` is non-empty, `planner.py` substitutes `:param -> 1` solely for `sqlglot` AST checking and executes the dual-compatible parameterized SQL with bound parameters intact.
- **Controlled NL2SQL Fallback**: Ad-hoc analytical questions invoke `run_readonly_sql` (in `openai_compat` mode) or deterministic analytical templates (in `mock` mode). Because `nl2sql` queries carry no bound parameters (`planned.params == {}`), `:word` string literals are preserved unmodified, validated via `sqlglot` (`mysql` dialect), and compiled to `sqlite_sql` or `mysql_sql` before execution.

### SQL Safety, Write Validation & Guardrails (Defense-in-Depth)
`app/copilot/sql_validator.py`, `app/copilot/field_validation.py`, and `app/copilot/guardrails.py` enforce:
1. **No comments or multi-statements**: Rejects `--`, `/* */`, `#`, and semicolon-chained statements.
2. **Scoped AST checks for reads and writes**: Read queries require a `SELECT`-only root AST (`validate_and_compile_sql`); RBAC writes (`validate_and_compile_write_sql` via `POST /api/copilot/write`) allow only single-statement `INSERT`, `UPDATE` (with non-tautological `WHERE`), or `DELETE` (with non-tautological `WHERE`) permitted by `policy.write_permissions`, blocking restricted columns in `INSERT`/`SET`/`WHERE`, subqueries on forbidden tables/columns, multi-table `JOIN`/`FROM`/`USING`, root `WITH` CTEs, `INSERT ... SELECT`, tautological predicates (`1=1`, `OR TRUE`, `id=id`), direct `alpha_*`/`beta_*` prefixed table names, and cross-DB schema prefixes.
3. **Domain/case validation & Copilot autocorrect (`field_validation.py`)**: Raw writes to `POST /api/copilot/write` strictly reject lowercase codes/payment terms/order statuses (e.g., `v-800`, `net15`, `CONFIRM`), uppercase emails, unrecognized/lowercase countries, uncapitalized names/categories, and out-of-range numbers/dates (`WriteValueValidationError` -> HTTP `400`). Meanwhile, `/api/copilot/parse-write` runs table-aware autocorrection first across all 4 tables (e.g., `confirm` -> `CONFIRMED` for `sales_orders` and `APPROVED` for `purchase_orders`, `recieved` -> `RECEIVED`, `cash on delivery` -> `COD`, `v 800` -> `V-800`, `15-12-2026` / `today` -> `YYYY-MM-DD`, `indai` -> `India`, `Info@Gmial.com` -> `info@gmail.com`, `machning` -> `Machining`) before filling out UI fields.
4. **No cross-DB or system tables/qualifiers**: Rejects 2-part and 3-part schema-qualified references (`db.table`, `db.table.col`, `db.table.*`) and blocks `information_schema`, `performance_schema`, `mysql`, `sys`, `sqlite_master`, `users`, `tenants`, `audit_logs`.
5. **No side-channel/metadata functions**: Checks `node.sql_name()`, `node.name`, and string `node.this` across `exp.Func` and `exp.Anonymous` nodes against `FORBIDDEN_FUNCTIONS` (`SLEEP`, `BENCHMARK`, `LOAD_FILE`, `DATABASE`, `VERSION`, `USER`, `CURRENT_USER`, `SESSION_USER`, `ZEROBLOB`, `LOAD_EXTENSION`, `GET_LOCK`, `SQLITE_SOURCE_ID`, `INET_ATON`, `PG_SLEEP`, etc.).
6. **Lexical per-`Select` scope column & `SELECT *` guard**: Validates each `Select`, CTE, derived table, and subquery in lexical scope so CTE names or subquery aliases cannot shadow real tables, `SELECT` aliases are scoped strictly to their own `ORDER BY`/`GROUP BY`/`HAVING` (and never exempt restricted columns), and bare `SELECT *` (outside `COUNT(*)`) is rejected on any table with restricted columns.
7. **Row-limit clamping**: Injects `LIMIT 100` if omitted on reads and clamps values `<= 0` or `> 100`.
8. **Database-level isolation & safe error handling**: Read queries execute as MySQL `copilot_ro_alpha` / `copilot_ro_beta` or SQLite `?mode=ro` URI connections; gated writes execute via `TenantDatabaseRouter.execute_tenant_write_query` inside the authenticated tenant scope.

### Prompt-Injection, Synthetic Write & Data-Leakage Safeguards
- **Input Pre-Filter (`guardrails.validate_question_input` & `validate_write_prompt_input`)**: Blocks multiline (`re.S`) instruction overrides (`ignore previous instructions`), prompt/secret exfiltration (`reveal system prompt`, `JWT_SECRET`, `OPENAI_API_KEY`), tenant/role switching (`switch tenant`, `all tenants`), SQL smuggling (`DROP TABLE`, `UNION SELECT`), cross-tenant identifiers (`Beacon Logistics` / `SKU-B-*` vs Alpha), and synthetic/dummy/random placeholder record generation (`_SYNTHETIC_WRITE_PATTERNS`).
- **Output Sanitizer (`guardrails.sanitize_copilot_output`)**: Scans generated summaries, result rows, and `openai_compat` refusal messages before returning HTTP responses so foreign tenant identifiers, secrets, or raw upstream `OpenAIError` details (`503`) never leak.
- **Immutable Audit Trail**: Every `ALLOWED` and `DENIED` attempt (reads, writes, and write parses) is written to `shivaizer_control.audit_logs`.

### Angular 19 Dashboard (`frontend-angular/`)
- **Modular Flat Obsidian & Lime UI**: Built with 9 standalone components under `frontend-angular/src/app/components/`: `login-view` (with `bento-showcase` and `methodology-footer`), `top-command-bar`, `workspace-sidebar`, `query-command-box`, `write-sql-panel`, `telemetry-strip`, `results-grid`, `inspector-drawer`, and `denial-callout`.
- **Evaluator-Friendly & Write Features**: Dual dark/light themes (`styles/tokens.css`), thin custom scrollbars (`styles.css`), micro-interactions, Read/Write table badges (`I/U/D`, `I/U`), 8 quick-fill demo accounts, `WriteSqlPanelComponent` prefill from natural-language Copilot prompts with client-side validation parity, keyboard-accessible table/tabs (`Ctrl+K`, `/`, `Esc`), client-side sorting/filtering/CSV export, 4-tab Inspector Drawer (`Trace`, `SQL`, `Row`, and `ADMIN`-only `Audit`), **Simulate tenant spoof** toggle, and clean handling of HTTP `400`/`403`/`422`/offline states.

---

## 3. Spring Boot Architectural Compatibility Note

Although this prototype implements both the core API/RBAC gateway and the AI Copilot inside a modular Python/FastAPI service (`backend-python/`) for unified AI integration and rapid local verification, it is **compatible in principle** with Shivaizer's target production stack:
- **Angular Frontend**: Communicates strictly over REST `/api/auth/*` and `/api/copilot/*` using standard Bearer JWTs (`sub`, `tenant_id`, `role`), requiring zero frontend changes if routed to a Java Spring Boot gateway.
- **Spring Boot Gateway Mapping**:
  - `auth/dependencies.py` (`get_current_user`, `detect_and_log_ignored_tenant`) maps directly to a Spring Security `OncePerRequestFilter` populating `SecurityContext` and a `ThreadLocal` `TenantContext` while ignoring/logging client `X-Tenant-ID` headers.
  - `db/tenant_router.py` (`TenantDatabaseRouter`) maps 1-to-1 to Spring's `AbstractRoutingDataSource` resolving `shivaizer_tenant_alpha` vs `shivaizer_tenant_beta` using `copilot_ro_*` connection pools.
  - `rbac/policy.py` + `copilot/*` map cleanly to a Spring `RbacPolicyService` calling an isolated Python FastAPI `/v1/copilot/plan-query` microservice over an internal service token, with secondary Java SQL AST validation before executing on the tenant `JdbcTemplate`.

---

## 4. Deployment Assumptions, Demo Notes & Verification Scope

- **Production Assumptions**:
  1. Replace `.env` development `JWT_SECRET` with KMS/Vault-managed asymmetric signing keys (`RS256`).
  2. Enforce TLS/HTTPS at the ingress/API gateway and mTLS if Spring Boot and FastAPI run as separate services.
  3. Store per-tenant MySQL credentials and LLM API keys in a secrets manager (never in source control or `.env` archives).
  4. Enable per-user/per-tenant API rate limiting and query execution timeouts on MySQL read replicas.
- **Submission & Demo Notes**:
  - **Option A (Source Archive)**: Exclude `.env`, `.venv/`, `backend-python/data/*.db*`, `node_modules/`, `dist/`, `.angular/`, `.gravitas/`, `.agents/`, `skills-lock.json`, and caches; `.env.example` and `LLM_MODE=mock` + `DB_MODE=sqlite` allow evaluators to run immediately without external keys or Docker.
  - **Option B (Live Walkthrough)**: See the 4-step walkthrough in [README.md](../README.md) demonstrating `alpha_admin` -> `Trace`/`SQL`/`Row`/`Audit`, spoof-toggle isolation, `alpha_sales`/`alpha_purchase`/`alpha_viewer` 403 probes, and `beta_admin` parity.
- **Verification Scope in This Environment**:
  - Backend `ruff` lint (`0` errors), `pytest` (`105/105` passed in `17.14s` against `DB_MODE=sqlite` isolated DBs), Angular `tsc --noEmit` (`0` errors), and Angular production build (`npm.cmd run build`, `369.60 kB` initial bundle in `4.772s`) all passed after the final code edits.
  - `docker compose up --build` and live MySQL 8.0 execution were not run locally because Docker and MySQL are not installed on this workstation; `db/schema.sql`, `db/seed_data.sql`, `.dockerignore` files, and `docker-compose.yml` are provided and syntax-verified for containerized MySQL 8.0 deployment.
