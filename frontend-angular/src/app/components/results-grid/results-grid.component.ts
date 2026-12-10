import { CommonModule } from '@angular/common';
import { Component, computed, input, model, output } from '@angular/core';
import { FormsModule } from '@angular/forms';
import { CopilotQueryResponse, SamplePrompt } from '../../models';

const MONO_COLS = new Set(['sku', 'order_number', 'po_number', 'vendor_code', 'order_date', 'expected_date']);

@Component({
  selector: 'app-results-grid',
  standalone: true,
  imports: [CommonModule, FormsModule],
  templateUrl: './results-grid.component.html',
  styleUrl: './results-grid.component.css',
})
export class ResultsGridComponent {
  readonly result = input<CopilotQueryResponse | null>(null);
  readonly showSkeleton = input<boolean>(false);
  readonly samples = input<SamplePrompt[]>([]);
  readonly sortColumn = input<string | null>(null);
  readonly sortAsc = input<boolean>(true);
  readonly selectedRowIndex = input<number | null>(null);

  readonly tableFilter = model<string>('');

  readonly toggleSort = output<string>();
  readonly selectRow = output<{ index: number; row: Record<string, unknown> }>();
  readonly exportCsv = output<Record<string, unknown>[]>();
  readonly runStarter = output<SamplePrompt>();

  readonly starterQueries = computed(() =>
    this.samples().filter((s) => !s.domain.toLowerCase().includes('test')).slice(0, 3)
  );

  readonly filteredRows = computed(() => {
    const res = this.result();
    if (!res) return [];
    const term = this.tableFilter().trim().toLowerCase();
    let rows = [...res.rows];

    if (term) {
      rows = rows.filter((row) =>
        res.columns.some((col) => {
          const val = row[col];
          return val !== null && val !== undefined && String(val).toLowerCase().includes(term);
        })
      );
    }

    const col = this.sortColumn();
    if (!col) return rows;
    const asc = this.sortAsc();
    return rows.sort((a, b) => {
      const va = a[col];
      const vb = b[col];
      if (va === vb) return 0;
      if (va === null || va === undefined) return 1;
      if (vb === null || vb === undefined) return -1;
      if (typeof va === 'number' && typeof vb === 'number') {
        return asc ? va - vb : vb - va;
      }
      return asc ? String(va).localeCompare(String(vb)) : String(vb).localeCompare(String(va));
    });
  });

  ariaSortValue(col: string): string {
    if (this.sortColumn() !== col) return 'none';
    return this.sortAsc() ? 'ascending' : 'descending';
  }

  isNumericCol(col: string): boolean {
    const rows = this.result()?.rows;
    return Boolean(rows && rows.length > 0 && typeof rows[0][col] === 'number');
  }

  isMonoCol(col: string): boolean {
    return MONO_COLS.has(col);
  }

  isStatusCol(col: string): boolean {
    return col === 'status';
  }

  statusTone(val: unknown): 'ok' | 'warn' | 'deny' {
    const s = String(val ?? '').toUpperCase();
    if (s === 'DELIVERED' || s === 'RECEIVED' || s === 'APPROVED') return 'ok';
    if (s === 'CANCELLED') return 'deny';
    return 'warn';
  }

  cellText(row: Record<string, unknown>, col: string): string {
    const val = row[col];
    return val === null || val === undefined ? '—' : String(val);
  }
}
