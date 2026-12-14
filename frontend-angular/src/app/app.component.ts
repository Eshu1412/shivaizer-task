import { CommonModule } from '@angular/common';
import { HttpErrorResponse } from '@angular/common/http';
import { Component, OnInit, inject, signal } from '@angular/core';
import { DenialCalloutComponent } from './components/denial-callout/denial-callout.component';
import { InspectorDrawerComponent } from './components/inspector-drawer/inspector-drawer.component';
import { LoginViewComponent } from './components/login-view/login-view.component';
import { QueryCommandBoxComponent } from './components/query-command-box/query-command-box.component';
import { ResultsGridComponent } from './components/results-grid/results-grid.component';
import { TelemetryStripComponent } from './components/telemetry-strip/telemetry-strip.component';
import { TopCommandBarComponent } from './components/top-command-bar/top-command-bar.component';
import { WorkspaceSidebarComponent } from './components/workspace-sidebar/workspace-sidebar.component';
import { WriteSqlPanelComponent } from './components/write-sql-panel/write-sql-panel.component';
import { CopilotService } from './copilot.service';
import {
  AuditLogRow,
  CopilotQueryResponse,
  DemoAccount,
  HealthStatus,
  SamplePrompt,
  TenantId,
  UserPrincipal,
} from './models';

const TOKEN_STORAGE_KEY = 'shivaizer2_access_token';
const THEME_STORAGE_KEY = 'shivaizer2_theme';

@Component({
  selector: 'app-root',
  standalone: true,
  imports: [
    CommonModule,
    LoginViewComponent,
    WorkspaceSidebarComponent,
    TopCommandBarComponent,
    QueryCommandBoxComponent,
    TelemetryStripComponent,
    ResultsGridComponent,
    InspectorDrawerComponent,
    DenialCalloutComponent,
    WriteSqlPanelComponent,
  ],
  templateUrl: './app.component.html',
  styleUrl: './app.component.css',
})
export class AppComponent implements OnInit {
  private readonly api = inject(CopilotService);

  readonly demoAccounts: DemoAccount[] = [
    { username: 'alpha_admin', tenantLabel: 'Acme (Alpha)', role: 'ADMIN' },
    { username: 'alpha_sales', tenantLabel: 'Acme (Alpha)', role: 'SALES' },
    { username: 'alpha_purchase', tenantLabel: 'Acme (Alpha)', role: 'PURCHASE' },
    { username: 'alpha_viewer', tenantLabel: 'Acme (Alpha)', role: 'VIEWER' },
    { username: 'beta_admin', tenantLabel: 'Beacon (Beta)', role: 'ADMIN' },
    { username: 'beta_sales', tenantLabel: 'Beacon (Beta)', role: 'SALES' },
    { username: 'beta_purchase', tenantLabel: 'Beacon (Beta)', role: 'PURCHASE' },
    { username: 'beta_viewer', tenantLabel: 'Beacon (Beta)', role: 'VIEWER' },
  ];

  readonly darkMode = signal(true);
  readonly sidebarOpen = signal(false);
  readonly health = signal<HealthStatus | null>(null);

  readonly token = signal<string | null>(null);
  readonly currentUser = signal<UserPrincipal | null>(null);
  readonly loginError = signal<string | null>(null);
  readonly loginLoading = signal(false);

  readonly question = signal('');
  readonly simulateSpoof = signal(false);
  readonly tableFilter = signal('');
  readonly queryHistory = signal<string[]>([]);

  readonly queryLoading = signal(false);
  readonly showSkeleton = signal(false);
  readonly queryError = signal<{ status: number; message: string } | null>(null);
  readonly result = signal<CopilotQueryResponse | null>(null);
  readonly samples = signal<SamplePrompt[]>([]);

  readonly sortColumn = signal<string | null>(null);
  readonly sortAsc = signal(true);
  readonly selectedRowIndex = signal<number | null>(null);
  readonly selectedRow = signal<Record<string, unknown> | null>(null);
  readonly auditLogs = signal<AuditLogRow[]>([]);
  readonly writePrefill = signal<{
    table: string;
    operation: 'INSERT' | 'UPDATE' | 'DELETE';
    values: Record<string, string>;
    matches?: Record<string, unknown>[];
    where_clause?: string;
    update_column?: string;
    update_value?: string;
    seq: number;
  } | null>(null);

  private skeletonTimer: ReturnType<typeof setTimeout> | null = null;

  ngOnInit(): void {
    const savedTheme = localStorage.getItem(THEME_STORAGE_KEY);
    this.applyTheme(savedTheme !== 'light');

    this.api.health().subscribe({
      next: (status) => this.health.set(status),
      error: () => this.health.set(null),
    });

    const saved = localStorage.getItem(TOKEN_STORAGE_KEY);
    if (saved) {
      this.api.me(saved).subscribe({
        next: (user) => {
          this.token.set(saved);
          this.currentUser.set(user);
          this.loadSamples();
          if (user.role === 'ADMIN') {
            this.loadAuditLogs();
          }
        },
        error: () => localStorage.removeItem(TOKEN_STORAGE_KEY),
      });
    }
  }

  private tryHandleWriteIntent(prompt: string, role: UserPrincipal['role']): boolean {
    const isReadOnlyLead = /^\s*(show|list|get|find|what|which|how|count|sum|total|top|display|select|tell|give|describe|explain)\b/i.test(
      prompt
    );
    if (isReadOnlyLead) return false;

    const hasWriteVerb = /\b(add|insert|create|new|generate|populate|seed|invent|fabricate|update|set|change|modify|edit|delete|remove)\b/i.test(
      prompt
    );
    const mentionsErpTarget = /\b(vendors?|suppliers?|sales(?:\s+orders?)?|customers?|purchase(?:\s+orders?)?|pos?|inventory(?:\s+items?)?|items?|stock|skus?|sku-[a-z0-9-]+|so-[a-z0-9-]+|po-[a-z0-9-]+|v-[a-z0-9-]+|unit\s*(?:cost|price)|reorder\s*level|payment\s*(?:terms|method)|warehouse|order\s*(?:number|date|status)|po\s*number|vendor\s*(?:code|name)|records?|data|details?)\b/i.test(
      prompt
    );
    if (!hasWriteVerb || !mentionsErpTarget) return false;

    const tok = this.token();
    if (!tok) return false;

    this.queryLoading.set(true);
    this.queryError.set(null);
    this.api.parseWrite(tok, prompt).subscribe({
      next: (res) => {
        this.queryLoading.set(false);
        this.writePrefill.set({
          table: res.table,
          operation: res.operation,
          values: res.values,
          matches: res.matches ?? [],
          where_clause: res.where_clause ?? '',
          update_column: res.update_column ?? '',
          update_value: res.update_value ?? '',
          seq: Date.now(),
        });
      },
      error: (err: HttpErrorResponse) => {
        this.queryLoading.set(false);
        this.result.set(null);
        const detail =
          typeof err.error?.detail === 'string'
            ? err.error.detail
            : err.message || `Role '${role}' is not authorized for this write operation.`;
        this.queryError.set({ status: err.status || 403, message: detail });
        if (this.currentUser()?.role === 'ADMIN') {
          this.loadAuditLogs();
        }
      },
    });
    return true;
  }

  submitWriteSql(sql: string): void {
    const token = this.token();
    const user = this.currentUser();
    if (!token || !user) return;

    this.queryLoading.set(true);
    this.queryError.set(null);

    const spoofTenant: TenantId | null = this.simulateSpoof()
      ? user.tenant_id === 'tenant_alpha'
        ? 'tenant_beta'
        : 'tenant_alpha'
      : null;

    this.api.writeSql(token, sql, spoofTenant).subscribe({
      next: (res) => {
        this.queryLoading.set(false);
        this.result.set({
          summary: `${res.operation} on ${res.target_table} succeeded (${res.affected_rows} row(s) affected).`,
          columns: ['operation', 'target_table', 'affected_rows', 'validated_sql'],
          rows: [
            {
              operation: res.operation,
              target_table: res.target_table,
              affected_rows: res.affected_rows,
              validated_sql: res.validated_sql,
            },
          ],
          trace: res.trace,
        });
        if (user.role === 'ADMIN') {
          this.loadAuditLogs();
        }
      },
      error: (err: HttpErrorResponse) => {
        this.queryLoading.set(false);
        this.result.set(null);
        const detail =
          typeof err.error?.detail === 'string'
            ? err.error.detail
            : err.message || 'Write SQL request failed.';
        this.queryError.set({ status: err.status || 403, message: detail });
        if (user.role === 'ADMIN') {
          this.loadAuditLogs();
        }
      },
    });
  }

  toggleTheme(): void {
    this.applyTheme(!this.darkMode());
  }

  private applyTheme(isDark: boolean): void {
    this.darkMode.set(isDark);
    document.documentElement.setAttribute('data-theme', isDark ? 'dark' : 'light');
    localStorage.setItem(THEME_STORAGE_KEY, isDark ? 'dark' : 'light');
  }

  handleLogin(creds: { username: string; password: string }): void {
    if (!creds.username.trim() || !creds.password) {
      this.loginError.set('Both username and password are required.');
      return;
    }
    this.loginLoading.set(true);
    this.loginError.set(null);

    this.api.login(creds.username.trim(), creds.password).subscribe({
      next: (res) => {
        this.token.set(res.access_token);
        this.currentUser.set(res.user);
        localStorage.setItem(TOKEN_STORAGE_KEY, res.access_token);
        this.loginLoading.set(false);
        this.resetWorkspaceState();
        this.loadSamples();
        if (res.user.role === 'ADMIN') {
          this.loadAuditLogs();
        }
      },
      error: (err: HttpErrorResponse) => {
        this.loginLoading.set(false);
        this.loginError.set(
          this.extractErrorMessage(err, 'Login failed. Verify username and password.')
        );
      },
    });
  }

  logout(): void {
    localStorage.removeItem(TOKEN_STORAGE_KEY);
    this.token.set(null);
    this.currentUser.set(null);
    this.samples.set([]);
    this.auditLogs.set([]);
    this.sidebarOpen.set(false);
    this.resetWorkspaceState();
  }

  runSample(sample: SamplePrompt): void {
    this.question.set(sample.question);
    this.sidebarOpen.set(false);
    this.submitQuery();
  }

  submitQuery(): void {
    const tok = this.token();
    const user = this.currentUser();
    const prompt = this.question().trim();
    if (!tok || !user || !prompt) return;

    this.queryHistory.update((hist) => [prompt, ...hist.filter((h) => h !== prompt)].slice(0, 15));

    if (this.tryHandleWriteIntent(prompt, user.role)) {
      return;
    }

    this.queryLoading.set(true);
    this.queryError.set(null);
    this.sortColumn.set(null);
    this.selectedRowIndex.set(null);
    this.selectedRow.set(null);
    this.tableFilter.set('');

    if (this.skeletonTimer) clearTimeout(this.skeletonTimer);
    this.skeletonTimer = setTimeout(() => {
      if (this.queryLoading()) {
        this.showSkeleton.set(true);
      }
    }, 150);

    const spoofTarget: TenantId | null = this.simulateSpoof()
      ? user.tenant_id === 'tenant_alpha'
        ? 'tenant_beta'
        : 'tenant_alpha'
      : null;

    this.api.query(tok, prompt, spoofTarget).subscribe({
      next: (res) => {
        this.stopLoadingTimer();
        this.result.set(res);
        if (user.role === 'ADMIN') {
          this.loadAuditLogs();
        }
      },
      error: (err: HttpErrorResponse) => {
        this.stopLoadingTimer();
        this.result.set(null);
        this.queryError.set({
          status: err.status,
          message: this.extractErrorMessage(err, 'Request blocked by security policy.'),
        });
        if (user.role === 'ADMIN') {
          this.loadAuditLogs();
        }
      },
    });
  }

  recoverFromDenial(): void {
    this.queryError.set(null);
    const firstSafe = this.samples().find((s) => !s.domain.toLowerCase().includes('test'));
    if (firstSafe) {
      this.question.set(firstSafe.question);
    }
  }

  handleToggleSort(col: string): void {
    this.selectedRowIndex.set(null);
    this.selectedRow.set(null);
    if (this.sortColumn() === col) {
      this.sortAsc.update((v) => !v);
    } else {
      this.sortColumn.set(col);
      this.sortAsc.set(true);
    }
  }

  handleSelectRow(sel: { index: number; row: Record<string, unknown> }): void {
    if (this.selectedRowIndex() === sel.index) {
      this.clearSelection();
    } else {
      this.selectedRowIndex.set(sel.index);
      this.selectedRow.set(sel.row);
    }
  }

  handleFilterChange(val: string): void {
    this.tableFilter.set(val);
    this.clearSelection();
  }

  clearSelection(): void {
    this.selectedRowIndex.set(null);
    this.selectedRow.set(null);
  }

  handleExportCsv(rows: Record<string, unknown>[]): void {
    const res = this.result();
    if (!res || rows.length === 0) return;

    const cols = res.columns;
    const escapeCell = (v: unknown): string => {
      const s = v === null || v === undefined ? '' : String(v);
      return /[",\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
    };
    const lines = [
      cols.map(escapeCell).join(','),
      ...rows.map((r) => cols.map((c) => escapeCell(r[c])).join(',')),
    ];
    const blob = new Blob([lines.join('\n')], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `shivaizer-${this.currentUser()?.tenant_id ?? 'report'}.csv`;
    a.click();
    URL.revokeObjectURL(url);
  }

  loadAuditLogs(): void {
    const tok = this.token();
    if (!tok) return;
    this.api.getAuditLogs(tok).subscribe({
      next: (logs) => this.auditLogs.set(logs),
      error: () => this.auditLogs.set([]),
    });
  }

  private loadSamples(): void {
    const tok = this.token();
    if (!tok) return;
    this.api.getSamples(tok).subscribe({
      next: (items) => this.samples.set(items),
      error: () => this.samples.set([]),
    });
  }

  private extractErrorMessage(err: HttpErrorResponse, fallback: string): string {
    if (err.status === 0) {
      return 'Backend API is unreachable. Ensure the FastAPI server is running.';
    }
    const detail = err.error?.detail;
    if (typeof detail === 'string' && detail.trim()) {
      return detail;
    }
    if (Array.isArray(detail) && detail.length > 0) {
      return detail
        .map((item) =>
          item && typeof item === 'object' && 'msg' in item
            ? String((item as { msg: unknown }).msg)
            : String(item)
        )
        .join('; ');
    }
    if (
      typeof err.error === 'string' &&
      err.error.trim() &&
      !err.error.trimStart().startsWith('<')
    ) {
      return err.error.trim();
    }
    return fallback;
  }

  private stopLoadingTimer(): void {
    if (this.skeletonTimer) {
      clearTimeout(this.skeletonTimer);
      this.skeletonTimer = null;
    }
    this.queryLoading.set(false);
    this.showSkeleton.set(false);
  }

  private resetWorkspaceState(): void {
    this.result.set(null);
    this.queryError.set(null);
    this.question.set('');
    this.tableFilter.set('');
    this.selectedRowIndex.set(null);
    this.selectedRow.set(null);
    this.queryHistory.set([]);
    this.writePrefill.set(null);
  }
}
