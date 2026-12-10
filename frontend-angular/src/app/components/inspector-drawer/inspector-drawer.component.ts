import { CommonModule } from '@angular/common';
import { Component, computed, effect, input, output, signal, untracked } from '@angular/core';
import { AuditLogRow, CopilotQueryResponse, RoleType, UserPrincipal } from '../../models';

type InspectorTab = 'trace' | 'sql' | 'row' | 'audit';

interface SqlToken {
  text: string;
  kind: 'kw' | 'str' | 'plain';
}

const SQL_KEYWORD_RE =
  /(\b(?:SELECT|FROM|WHERE|JOIN|LEFT|RIGHT|INNER|ON|GROUP|BY|ORDER|LIMIT|AS|AND|OR|DESC|ASC|COUNT|SUM|ROUND|COALESCE|LOWER|WITH)\b|'[^']*')/gi;

@Component({
  selector: 'app-inspector-drawer',
  standalone: true,
  imports: [CommonModule],
  templateUrl: './inspector-drawer.component.html',
  styleUrl: './inspector-drawer.component.css',
})
export class InspectorDrawerComponent {
  readonly user = input<UserPrincipal | null>(null);
  readonly role = input.required<RoleType>();
  readonly result = input<CopilotQueryResponse | null>(null);
  readonly selectedRow = input<Record<string, unknown> | null>(null);
  readonly auditLogs = input<AuditLogRow[]>([]);
  readonly errorStatus = input<number | null>(null);
  readonly simulateSpoof = input<boolean>(false);

  readonly refreshAudit = output<void>();

  readonly activeTab = signal<InspectorTab>('trace');
  readonly copied = signal(false);

  readonly fallbackAllowedTables = computed<string[]>(() => {
    switch (this.role()) {
      case 'ADMIN':
        return ['inventory_items', 'purchase_orders', 'sales_orders', 'vendors'];
      case 'PURCHASE':
        return ['inventory_items', 'purchase_orders', 'vendors'];
      case 'SALES':
        return ['inventory_items', 'sales_orders'];
      default:
        return ['inventory_items'];
    }
  });

  readonly fallbackRestrictedCols = computed<string[]>(() => {
    switch (this.role()) {
      case 'ADMIN':
        return [];
      case 'SALES':
        return ['purchase_orders.*', 'vendors.*', 'inventory_items.unit_cost'];
      case 'PURCHASE':
        return ['sales_orders.*', 'inventory_items.unit_price'];
      default:
        return [
          'sales_orders.*',
          'purchase_orders.*',
          'vendors.*',
          'inventory_items.unit_cost',
          'inventory_items.unit_price',
        ];
    }
  });

  constructor() {
    effect(() => {
      if (this.selectedRow()) {
        this.activeTab.set('row');
      }
    });
    effect(() => {
      this.result();
      this.errorStatus();
      if (!untracked(() => this.selectedRow()) && untracked(() => this.activeTab()) === 'row') {
        this.activeTab.set('trace');
      }
    });
  }

  readonly sqlTokens = computed<SqlToken[]>(() => {
    const sql = this.result()?.trace.validated_sql;
    if (!sql) return [];
    const tokens: SqlToken[] = [];
    let last = 0;
    SQL_KEYWORD_RE.lastIndex = 0;
    let match: RegExpExecArray | null;
    while ((match = SQL_KEYWORD_RE.exec(sql)) !== null) {
      if (match.index > last) {
        tokens.push({ text: sql.slice(last, match.index), kind: 'plain' });
      }
      const val = match[0];
      tokens.push({
        text: val,
        kind: val.startsWith("'") ? 'str' : 'kw',
      });
      last = match.index + val.length;
    }
    if (last < sql.length) {
      tokens.push({ text: sql.slice(last), kind: 'plain' });
    }
    return tokens;
  });

  switchTab(tab: InspectorTab): void {
    this.activeTab.set(tab);
    if (tab === 'audit' && this.role() === 'ADMIN') {
      this.refreshAudit.emit();
    }
  }

  copySql(): void {
    const sql = this.result()?.trace.validated_sql;
    if (!sql || !navigator.clipboard) return;
    navigator.clipboard.writeText(sql).then(() => {
      this.copied.set(true);
      setTimeout(() => this.copied.set(false), 1500);
    });
  }

  cellText(row: Record<string, unknown>, col: string): string {
    const val = row[col];
    return val === null || val === undefined ? '—' : String(val);
  }
}
