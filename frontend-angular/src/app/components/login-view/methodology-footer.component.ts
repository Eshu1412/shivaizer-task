import { CommonModule } from '@angular/common';
import { Component, output } from '@angular/core';

@Component({
  selector: 'app-methodology-footer',
  standalone: true,
  imports: [CommonModule],
  template: `
    <footer id="footer" class="obsidian-footer">
      <div class="footer-cta-wrap">
        <p class="footer-cta-label">ISOLATED MULTI-TENANT ERP QUERY ENGINE</p>
        <button type="button" class="footer-cta-btn" (click)="accessConsole.emit()">
          <span class="cta-text">Sign in to Workspace</span>
        </button>
      </div>

      <div class="footer-bottom">
        <div class="footer-links">
          <a href="#hero">Tenant Isolation</a>
          <a href="#bento">RBAC Policy</a>
          <a href="#bento">AST Rules</a>
        </div>

        <div class="footer-socials" aria-label="Architecture links">
          <a href="#hero" class="hollow-circle" aria-label="Security Shield Overview">
            <svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="1.8" aria-hidden="true">
              <path d="M12 2L3 7v6c0 5.55 3.84 10.74 9 12 5.16-1.26 9-6.45 9-12V7l-9-5z" />
            </svg>
          </a>
          <a href="#bento" class="hollow-circle" aria-label="Enforcement Matrix">
            <svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="1.8" aria-hidden="true">
              <rect x="3" y="3" width="7" height="7" rx="1.5" />
              <rect x="14" y="3" width="7" height="7" rx="1.5" />
              <rect x="3" y="14" width="7" height="7" rx="1.5" />
              <rect x="14" y="14" width="7" height="7" rx="1.5" />
            </svg>
          </a>
          <a href="#footer" class="hollow-circle" aria-label="Workspace Sign In">
            <svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="1.8" aria-hidden="true">
              <polyline points="16 18 22 12 16 6" />
              <polyline points="8 6 2 12 8 18" />
            </svg>
          </a>
        </div>

        <div class="footer-copy">&copy; 2026 SHIVAIZER SYSTEMS // OBSIDIAN &amp; LIME</div>
      </div>
    </footer>
  `,
  styles: [
    `
      .obsidian-footer {
        background: #000000;
        border-top: 1px solid var(--surface-border);
        padding: 3rem 2.5rem 2.25rem;
        display: flex;
        flex-direction: column;
        align-items: center;
        gap: 2.25rem;
      }
      .footer-cta-wrap {
        display: flex;
        flex-direction: column;
        align-items: center;
        gap: 1rem;
      }
      .footer-cta-label {
        margin: 0;
        font-family: var(--font-mono);
        font-size: 10px;
        letter-spacing: 0.22em;
        color: rgba(235, 235, 235, 0.65);
      }
      .footer-cta-btn {
        position: relative;
        overflow: hidden;
        border: 1px solid var(--accent-lime);
        border-radius: var(--radius-pill);
        padding: 1.15rem 2.5rem;
        background: var(--accent-lime);
        color: var(--ink-contrast);
        font-size: 1rem;
        font-weight: 700;
      }
      .footer-cta-btn::before {
        content: '';
        position: absolute;
        inset: 0;
        background: #ffffff;
        transform: translateY(100%);
        transition: transform 0.24s var(--ease-standard);
      }
      .footer-cta-btn:hover::before {
        transform: translateY(0);
      }
      .cta-text {
        position: relative;
        z-index: 1;
      }
      .footer-bottom {
        width: 100%;
        display: grid;
        grid-template-columns: repeat(3, minmax(0, 1fr));
        align-items: center;
        gap: 1.25rem;
        padding-top: 1.75rem;
        border-top: 1px solid rgba(255, 255, 255, 0.1);
      }
      .footer-links {
        display: flex;
        flex-wrap: wrap;
        gap: 1.1rem;
      }
      .footer-links a {
        color: rgba(235, 235, 235, 0.65);
        text-decoration: none;
        font-size: 12.5px;
      }
      .footer-links a:hover {
        color: var(--accent-lime);
      }
      .footer-socials {
        display: flex;
        justify-content: center;
        gap: 0.75rem;
      }
      .hollow-circle {
        width: 38px;
        height: 38px;
        border-radius: 50%;
        border: 1px solid rgba(255, 255, 255, 0.22);
        color: #ebebeb;
        display: grid;
        place-items: center;
        transition: border-color var(--dur-fast) var(--ease-standard), color var(--dur-fast) var(--ease-standard);
      }
      .hollow-circle:hover {
        border-color: var(--accent-lime);
        color: var(--accent-lime);
      }
      .footer-copy {
        text-align: right;
        font-family: var(--font-mono);
        font-size: 10px;
        letter-spacing: 0.16em;
        color: rgba(235, 235, 235, 0.56);
      }
      @media (max-width: 768px) {
        .obsidian-footer {
          padding: 2.25rem 1.25rem 1.75rem;
        }
        .footer-bottom {
          grid-template-columns: 1fr;
          text-align: center;
        }
        .footer-links {
          justify-content: center;
        }
        .footer-copy {
          text-align: center;
        }
      }
    `,
  ],
})
export class MethodologyFooterComponent {
  readonly accessConsole = output<void>();
}
