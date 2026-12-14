import { CommonModule } from '@angular/common';
import { Component } from '@angular/core';

interface GuardrailRule {
  code: string;
  rule: string;
}

interface RoleBoundary {
  role: string;
  tables: string;
  restriction: string;
}

@Component({
  selector: 'app-bento-showcase',
  standalone: true,
  imports: [CommonModule],
  template: `
    <section id="bento" class="bento-section" aria-labelledby="bento-heading">
      <div class="section-head">
        <div class="system-status-tag">
          <span class="status-dot-static" aria-hidden="true"></span>
          <span>ENFORCEMENT MATRIX</span>
        </div>
        <h2 id="bento-heading" class="section-title">
          Tenant isolation and role enforcement on every query.
        </h2>
      </div>

      <div class="bento-grid">
        <article class="bento-card bento-large">
          <div class="bento-top">
            <span class="bento-tag">AST &amp; WRITE GUARDRAILS</span>
            <span class="bento-metric">SQLGLOT</span>
          </div>
          <h3>Deterministic Query &amp; Write Checks</h3>
          <p>
            Every generated or submitted SQL statement passes structural AST inspection before
            reaching a tenant database engine.
          </p>

          <ul class="rule-list">
            @for (item of guardrails; track item.code) {
              <li>
                <code class="rule-code">{{ item.code }}</code>
                <span class="rule-text">{{ item.rule }}</span>
              </li>
            }
          </ul>
        </article>

        <article class="bento-card bento-tall">
          <div class="bento-top">
            <span class="bento-tag">RBAC SCOPE</span>
            <span class="bento-tag">4 ROLES</span>
          </div>
          <h3>Role Read &amp; Write Boundaries</h3>
          <p>Table, column, and write-operation allowlists are enforced per JWT role.</p>

          <div class="role-stack">
            @for (rb of roleBoundaries; track rb.role) {
              <div class="role-row">
                <span class="role-badge">{{ rb.role }}</span>
                <div class="role-meta">
                  <strong>{{ rb.tables }}</strong>
                  <code>{{ rb.restriction }}</code>
                </div>
              </div>
            }
          </div>
        </article>

        <article class="bento-card bento-accent">
          <div class="bento-top">
            <span class="accent-tag">TENANT BOUNDARY</span>
            <span class="accent-tag">JWT ONLY</span>
          </div>
          <h3>Zero Cross-Tenant Leakage</h3>
          <p>
            Spoofed <code>X-Tenant-ID</code> headers and payload overrides are ignored at gateway
            verification.
          </p>
        </article>

        <article class="bento-card bento-standard">
          <div class="bento-top">
            <span class="bento-tag">AST VALIDATOR</span>
            <span class="emerald-pill">RBAC AST</span>
          </div>
          <h3>Scoped Read &amp; Write SQL</h3>
          <p>
            Enforces <code>LIMIT 100</code> on reads, requires <code>WHERE</code> on
            <code>UPDATE</code>/<code>DELETE</code>, and blocks DDL and system tables.
          </p>
        </article>
      </div>
    </section>
  `,
  styles: [
    `
      .bento-section {
        padding: 2rem 2.5rem 4rem;
      }
      .section-head {
        display: flex;
        flex-direction: column;
        gap: 0.75rem;
        margin-bottom: 1.75rem;
      }
      .section-title {
        margin: 0;
        font-size: clamp(1.9rem, 3.2vw, 3rem);
        font-weight: 700;
        line-height: 1.05;
        color: var(--ink-primary);
        text-wrap: balance;
      }
      .bento-grid {
        display: grid;
        grid-template-columns: repeat(4, minmax(0, 1fr));
        gap: 1.25rem;
      }
      .bento-large {
        grid-column: span 2;
        grid-row: span 2;
        justify-content: space-between;
      }
      .bento-tall {
        grid-column: span 1;
        grid-row: span 2;
        justify-content: space-between;
      }
      .bento-accent {
        background: var(--accent-lime);
        color: var(--ink-contrast);
        border-color: var(--accent-lime);
      }
      .bento-card h3 {
        margin: 0;
        font-size: 1.5rem;
        font-weight: 700;
        line-height: 1.1;
        text-wrap: balance;
      }
      .bento-card p {
        margin: 0;
        font-size: 13.5px;
        color: var(--ink-secondary);
        text-wrap: pretty;
      }
      .bento-accent h3,
      .bento-accent p {
        color: var(--ink-contrast);
      }
      .bento-top {
        display: flex;
        justify-content: space-between;
        align-items: center;
        gap: 8px;
      }
      .bento-tag,
      .accent-tag {
        font-family: var(--font-mono);
        font-size: 10px;
        letter-spacing: 0.18em;
        text-transform: uppercase;
      }
      .bento-tag {
        color: var(--ink-secondary);
      }
      .bento-metric {
        font-family: var(--font-mono);
        font-size: 12px;
        font-weight: 700;
        color: var(--code-accent);
      }
      .emerald-pill {
        font-family: var(--font-mono);
        font-size: 10px;
        padding: 3px 8px;
        border-radius: var(--radius-pill);
        background: var(--status-ok-bg);
        color: var(--status-ok);
        border: 1px solid var(--status-ok-border);
      }
      .rule-list {
        list-style: none;
        margin: 0.5rem 0 0;
        padding: 0;
        display: flex;
        flex-direction: column;
        gap: 0.55rem;
      }
      .rule-list li {
        display: flex;
        align-items: baseline;
        gap: 0.75rem;
        padding: 0.55rem 0.75rem;
        border-radius: var(--radius-sm);
        background: var(--bg-subtle);
        border: 1px solid var(--surface-border);
      }
      .rule-code {
        font-family: var(--font-mono);
        font-size: 10.5px;
        font-weight: 700;
        color: var(--code-accent);
        white-space: nowrap;
      }
      .rule-text {
        font-size: 12.5px;
        color: var(--ink-primary);
      }
      .role-stack {
        display: flex;
        flex-direction: column;
        gap: 10px;
      }
      .role-row {
        display: flex;
        flex-direction: column;
        gap: 4px;
        padding: 10px 12px;
        border-radius: var(--radius-sm);
        background: var(--bg-subtle);
        border: 1px solid var(--surface-border);
      }
      .role-badge {
        align-self: flex-start;
        font-family: var(--font-mono);
        font-size: 10px;
        font-weight: 700;
        letter-spacing: 0.12em;
        padding: 2px 8px;
        border-radius: var(--radius-pill);
        background: var(--role-pill-bg);
        color: var(--role-pill-fg);
      }
      .role-meta {
        display: flex;
        flex-direction: column;
        font-size: 12px;
      }
      .role-meta code {
        font-size: 10.5px;
        color: var(--ink-secondary);
      }
      @media (max-width: 1120px) {
        .bento-grid {
          grid-template-columns: repeat(2, minmax(0, 1fr));
        }
      }
      @media (max-width: 768px) {
        .bento-section {
          padding: 1.5rem 1.15rem 2.75rem;
        }
        .bento-grid {
          grid-template-columns: 1fr;
        }
        .bento-large,
        .bento-tall {
          grid-column: span 1;
          grid-row: span 1;
        }
      }
    `,
  ],
})
export class BentoShowcaseComponent {
  readonly guardrails: GuardrailRule[] = [
    { code: 'SINGLE_STMT', rule: 'Blocks chained statements, SQL comments, and INTO OUTFILE.' },
    { code: 'ROW_CAP_100', rule: 'Injects or clamps SELECT LIMIT <= 100 on all read queries.' },
    { code: 'WHERE_GUARD', rule: 'Requires explicit WHERE clauses on UPDATE and DELETE.' },
    { code: 'COL_SCOPE', rule: 'Blocks restricted columns in SELECT, CTEs, SET, and subqueries.' },
  ];

  readonly roleBoundaries: RoleBoundary[] = [
    { role: 'ADMIN', tables: 'All 4 ERP tables', restriction: 'Read + Write (INSERT, UPDATE, DELETE)' },
    { role: 'SALES', tables: 'sales_orders, inventory_items', restriction: 'Write: sales_orders (I/U); no unit_cost' },
    { role: 'PURCHASE', tables: 'purchase_orders, vendors, inventory', restriction: 'Write: POs & vendors (I/U); no unit_price' },
    { role: 'VIEWER', tables: 'inventory_items only', restriction: 'Read-only; excludes cost & price' },
  ];
}
