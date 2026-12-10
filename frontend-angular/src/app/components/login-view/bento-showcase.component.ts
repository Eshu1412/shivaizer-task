import { CommonModule } from '@angular/common';
import { Component, signal } from '@angular/core';

interface TelemetryBar {
  label: string;
  heightPct: number;
  latencyMs: number;
  tone: 'lime' | 'emerald';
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
          Multi-layered isolation across every query path.
        </h2>
      </div>

      <div class="bento-grid">
        <article class="bento-card bento-large">
          <div class="bento-top">
            <span class="bento-tag">STAGE TELEMETRY</span>
            <span class="bento-metric">{{ telemetryBars[activeBarIdx()].latencyMs }} MS AVG</span>
          </div>
          <h3>Query Pipeline Latency Profile</h3>
          <p>
            Deterministic validation stages complete under 20 ms before rows leave the tenant DB.
          </p>

          <div class="bar-viz" role="group" aria-label="Pipeline stage latency bars">
            @for (bar of telemetryBars; track bar.label; let idx = $index) {
              <button
                type="button"
                class="bar-col"
                [class.active]="activeBarIdx() === idx"
                (mouseenter)="activeBarIdx.set(idx)"
                (click)="activeBarIdx.set(idx)"
                [attr.aria-label]="bar.label + ' stage ' + bar.latencyMs + ' ms'"
              >
                <span class="bar-track">
                  <span
                    class="bar-fill"
                    [class.fill-emerald]="bar.tone === 'emerald'"
                    [style.height.%]="bar.heightPct"
                  ></span>
                </span>
                <span class="bar-label">{{ bar.label }}</span>
              </button>
            }
          </div>
        </article>

        <article class="bento-card bento-tall">
          <div class="bento-top">
            <span class="bento-tag">RBAC SCOPE</span>
            <span class="bento-tag">4 ROLES</span>
          </div>
          <h3>Role Access Boundaries</h3>
          <p>Schema pruning and column projections enforce least-privilege access per JWT role.</p>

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
            <span class="emerald-pill">SELECT ONLY</span>
          </div>
          <h3>SQLGlot Defense</h3>
          <p>Blocks DDL/DML, multi-statements, cross-DB qualifiers, and metadata side-channels.</p>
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
      }
      .bento-card p {
        margin: 0;
        font-size: 13.5px;
        color: var(--ink-secondary);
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
      .bar-viz {
        display: grid;
        grid-template-columns: repeat(8, minmax(0, 1fr));
        gap: 10px;
        height: 170px;
        align-items: end;
        padding-top: 12px;
      }
      .bar-col {
        height: 100%;
        background: transparent;
        border: none;
        padding: 0;
        display: flex;
        flex-direction: column;
        align-items: center;
        gap: 8px;
      }
      .bar-track {
        width: 100%;
        flex: 1;
        border-radius: var(--radius-pill);
        background: var(--bg-subtle);
        display: flex;
        align-items: flex-end;
        overflow: hidden;
        padding: 3px;
      }
      .bar-fill {
        width: 100%;
        border-radius: var(--radius-pill);
        background: var(--accent-lime);
        transition: height var(--dur-base) var(--ease-standard), opacity var(--dur-fast) var(--ease-standard);
        opacity: 0.78;
      }
      .bar-fill.fill-emerald {
        background: var(--accent-emerald);
      }
      .bar-col.active .bar-fill,
      .bar-col:hover .bar-fill {
        opacity: 1;
      }
      .bar-label {
        font-family: var(--font-mono);
        font-size: 9.5px;
        letter-spacing: 0.1em;
        color: var(--ink-secondary);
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
  readonly activeBarIdx = signal(4);

  readonly telemetryBars: TelemetryBar[] = [
    { label: 'AUTH', heightPct: 44, latencyMs: 11, tone: 'emerald' },
    { label: 'JWT', heightPct: 68, latencyMs: 6, tone: 'lime' },
    { label: 'RBAC', heightPct: 82, latencyMs: 4, tone: 'lime' },
    { label: 'PRUNE', heightPct: 58, latencyMs: 9, tone: 'emerald' },
    { label: 'AST', heightPct: 96, latencyMs: 12, tone: 'lime' },
    { label: 'MYSQL', heightPct: 74, latencyMs: 18, tone: 'emerald' },
    { label: 'GUARD', heightPct: 64, latencyMs: 5, tone: 'lime' },
    { label: 'AUDIT', heightPct: 88, latencyMs: 8, tone: 'emerald' },
  ];

  readonly roleBoundaries: RoleBoundary[] = [
    { role: 'ADMIN', tables: 'All 4 ERP tables', restriction: 'Scoped to JWT tenant' },
    { role: 'SALES', tables: 'sales_orders, inventory_items', restriction: 'Excludes unit_cost' },
    { role: 'PURCHASE', tables: 'purchase_orders, vendors, inventory', restriction: 'Excludes unit_price' },
    { role: 'VIEWER', tables: 'inventory_items only', restriction: 'Stock quantities only' },
  ];
}
