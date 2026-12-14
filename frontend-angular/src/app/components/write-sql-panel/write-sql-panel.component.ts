import { CommonModule } from '@angular/common';
import { Component, ElementRef, computed, effect, input, output, signal, untracked, viewChild } from '@angular/core';
import { FormsModule } from '@angular/forms';
import { RoleType } from '../../models';

export interface TableFieldSpec {
  name: string;
  label: string;
  type: 'text' | 'number' | 'email' | 'date';
  placeholder: string;
  required: boolean;
}

type WriteOp = 'INSERT' | 'UPDATE' | 'DELETE';

const TABLE_FIELDS: Record<string, TableFieldSpec[]> = {
  vendors: [
    { name: 'vendor_code', label: 'Vendor Code', type: 'text', placeholder: 'e.g. V-900', required: true },
    { name: 'vendor_name', label: 'Vendor Name', type: 'text', placeholder: 'e.g. Acme Supplies', required: true },
    { name: 'contact_email', label: 'Contact Email', type: 'email', placeholder: 'e.g. sales@acme.com', required: true },
    { name: 'country', label: 'Country', type: 'text', placeholder: 'e.g. US', required: true },
    { name: 'payment_terms', label: 'Payment Terms', type: 'text', placeholder: 'e.g. NET30', required: true },
    { name: 'rating', label: 'Rating (0-5)', type: 'number', placeholder: 'e.g. 4.5', required: true },
  ],
  sales_orders: [
    { name: 'order_number', label: 'Order Number', type: 'text', placeholder: 'e.g. SO-9001', required: true },
    { name: 'customer_name', label: 'Customer Name', type: 'text', placeholder: 'e.g. Globex Corp', required: true },
    { name: 'sku', label: 'SKU', type: 'text', placeholder: 'e.g. SKU-101', required: true },
    { name: 'quantity', label: 'Quantity', type: 'number', placeholder: 'e.g. 5', required: true },
    { name: 'unit_price', label: 'Unit Price', type: 'number', placeholder: 'e.g. 25.00', required: true },
    { name: 'total_amount', label: 'Total Amount', type: 'number', placeholder: 'e.g. 125.00', required: true },
    { name: 'status', label: 'Status', type: 'text', placeholder: 'e.g. CONFIRMED', required: true },
    { name: 'order_date', label: 'Order Date', type: 'date', placeholder: 'YYYY-MM-DD', required: true },
  ],
  purchase_orders: [
    { name: 'po_number', label: 'PO Number', type: 'text', placeholder: 'e.g. PO-9001', required: true },
    { name: 'vendor_id', label: 'Vendor ID', type: 'number', placeholder: 'e.g. 1', required: true },
    { name: 'sku', label: 'SKU', type: 'text', placeholder: 'e.g. SKU-101', required: true },
    { name: 'quantity', label: 'Quantity', type: 'number', placeholder: 'e.g. 10', required: true },
    { name: 'unit_cost', label: 'Unit Cost', type: 'number', placeholder: 'e.g. 12.50', required: true },
    { name: 'total_cost', label: 'Total Cost', type: 'number', placeholder: 'e.g. 125.00', required: true },
    { name: 'status', label: 'Status', type: 'text', placeholder: 'e.g. ORDERED', required: true },
    { name: 'expected_date', label: 'Expected Date', type: 'date', placeholder: 'YYYY-MM-DD', required: true },
  ],
  inventory_items: [
    { name: 'sku', label: 'SKU', type: 'text', placeholder: 'e.g. SKU-900', required: true },
    { name: 'item_name', label: 'Item Name', type: 'text', placeholder: 'e.g. Steel Bolt', required: true },
    { name: 'category', label: 'Category', type: 'text', placeholder: 'e.g. Hardware', required: true },
    { name: 'quantity_on_hand', label: 'Quantity On Hand', type: 'number', placeholder: 'e.g. 50', required: true },
    { name: 'reorder_level', label: 'Reorder Level', type: 'number', placeholder: 'e.g. 10', required: true },
    { name: 'unit_cost', label: 'Unit Cost', type: 'number', placeholder: 'e.g. 4.00', required: true },
    { name: 'unit_price', label: 'Unit Price', type: 'number', placeholder: 'e.g. 9.50', required: true },
    { name: 'warehouse_location', label: 'Warehouse Location', type: 'text', placeholder: 'e.g. WH-A1', required: true },
  ],
};

const TABLE_STATUS_ALLOWLIST: Record<string, readonly string[]> = {
  sales_orders: ['PENDING', 'CONFIRMED', 'SHIPPED', 'DELIVERED', 'CANCELLED'],
  purchase_orders: ['DRAFT', 'APPROVED', 'ORDERED', 'RECEIVED', 'CANCELLED'],
};

const UPPERCASE_CODE_FIELDS = new Set(['vendor_code', 'order_number', 'po_number', 'sku']);
const CAPITALIZED_NAME_FIELDS = new Set([
  'vendor_name',
  'customer_name',
  'item_name',
  'warehouse_location',
]);

const ROLE_WRITE_TABLES: Record<RoleType, string[]> = {
  ADMIN: ['sales_orders', 'purchase_orders', 'vendors', 'inventory_items'],
  SALES: ['sales_orders'],
  PURCHASE: ['purchase_orders', 'vendors'],
  VIEWER: [],
};

const ROLE_WRITE_OPS: Record<RoleType, WriteOp[]> = {
  ADMIN: ['INSERT', 'UPDATE', 'DELETE'],
  SALES: ['INSERT', 'UPDATE'],
  PURCHASE: ['INSERT', 'UPDATE'],
  VIEWER: [],
};

const COUNTRY_ALIASES: Record<string, string> = {
  ind: 'IN',
  usa: 'US',
  'united state of america': 'US',
  'united states of america': 'US',
  'united states': 'US',
  uk: 'GB',
  gbr: 'GB',
  uae: 'AE',
  can: 'CA',
  aus: 'AU',
  deu: 'DE',
  ger: 'DE',
  fra: 'FR',
  jpn: 'JP',
  chn: 'CN',
  sgp: 'SG',
  nld: 'NL',
  bra: 'BR',
  mex: 'MX',
  ita: 'IT',
  esp: 'ES',
  kor: 'KR',
  zaf: 'ZA',
};

function isValidCountry(raw: string): boolean {
  const normalized = raw.trim().toLowerCase().replace(/\s+/g, ' ');
  if (!normalized || !/^[a-z\s.-]{2,64}$/.test(normalized)) return false;
  if (COUNTRY_ALIASES[normalized]) return true;
  try {
    const regionNames = new Intl.DisplayNames(['en'], { type: 'region' });
    // Check all ISO 3166-1 alpha-2 combinations AA..ZZ
    for (let i = 65; i <= 90; i++) {
      for (let j = 65; j <= 90; j++) {
        const code = String.fromCharCode(i, j);
        const name = regionNames.of(code);
        if (name && name !== code && !/^unknown region$/i.test(name)) {
          if (code.toLowerCase() === normalized || name.toLowerCase() === normalized) {
            return true;
          }
        }
      }
    }
    return false;
  } catch {
    return /^[a-z\s]{2,64}$/.test(normalized);
  }
}

@Component({
  selector: 'app-write-sql-panel',
  standalone: true,
  imports: [CommonModule, FormsModule],
  templateUrl: './write-sql-panel.component.html',
  styleUrl: './write-sql-panel.component.css',
})
export class WriteSqlPanelComponent {
  readonly role = input.required<RoleType>();
  readonly loading = input<boolean>(false);
  readonly prefill = input<{
    table: string;
    operation: WriteOp;
    values: Record<string, string>;
    matches?: Record<string, unknown>[];
    where_clause?: string;
    update_column?: string;
    update_value?: string;
    seq: number;
  } | null>(null);
  readonly submitWrite = output<string>();

  readonly expanded = signal(false);
  readonly selectedTable = signal<string>('');
  readonly selectedOp = signal<WriteOp>('INSERT');
  readonly fieldValues = signal<Record<string, string>>({});
  readonly updateColumn = signal<string>('');
  readonly updateValue = signal<string>('');
  readonly whereClause = signal<string>('');

  readonly validationError = signal<string | null>(null);
  readonly missingFields = signal<string[]>([]);
  readonly fieldErrors = signal<Record<string, string>>({});
  readonly promptedFieldNames = signal<string[] | null>(null);
  readonly matchingRows = signal<Record<string, unknown>[]>([]);
  private readonly errorSummaryRef = viewChild<ElementRef<HTMLDivElement>>('errorSummary');

  readonly allowedTables = computed(() => ROLE_WRITE_TABLES[this.role()] ?? []);
  readonly allowedOps = computed(() => ROLE_WRITE_OPS[this.role()] ?? []);
  readonly canWrite = computed(() => this.allowedTables().length > 0);

  readonly activeFields = computed<TableFieldSpec[]>(
    () => TABLE_FIELDS[this.selectedTable()] ?? []
  );

  readonly prefilledEntries = computed<{ label: string; value: string }[]>(() => {
    const prompted = this.promptedFieldNames();
    if (!prompted) return [];
    const promptedSet = new Set(prompted);
    const values = this.fieldValues();
    return this.activeFields()
      .filter((f) => !promptedSet.has(f.name) && (values[f.name] ?? '').trim())
      .map((f) => ({ label: f.label, value: (values[f.name] ?? '').trim() }));
  });

  readonly visibleFields = computed<TableFieldSpec[]>(() => {
    const all = this.activeFields();
    const prompted = this.promptedFieldNames();
    if (!prompted) return all;
    const promptedSet = new Set(prompted);
    return all.filter((f) => promptedSet.has(f.name));
  });

  constructor() {
    effect(
      () => {
        const tables = this.allowedTables();
        const ops = this.allowedOps();
        if (tables.length > 0 && !tables.includes(this.selectedTable())) {
          this.selectedTable.set(tables[0]);
          this.resetFormState();
        }
        if (ops.length > 0 && !ops.includes(this.selectedOp())) {
          this.selectedOp.set(ops[0]);
        }
      },
      { allowSignalWrites: true }
    );

    effect(
      () => {
        const req = this.prefill();
        if (!req) return;
        untracked(() => {
          this.expanded.set(true);
          if (this.allowedTables().includes(req.table)) {
            this.selectedTable.set(req.table);
            this.selectedOp.set(req.operation);
            this.fieldValues.set({ ...req.values });
            this.promptedFieldNames.set(null);
            this.matchingRows.set(req.matches ?? []);
            this.whereClause.set(req.where_clause ?? '');
            this.validationError.set(null);
            this.missingFields.set([]);
            this.fieldErrors.set({});

            if (req.operation === 'INSERT') {
              const tableFields = TABLE_FIELDS[req.table] ?? [];
              const missingOrInvalid: string[] = [];
              const nextErrors: Record<string, string> = {};
              const invalidMsgs: string[] = [];

              for (const f of tableFields) {
                const val = String(req.values[f.name] ?? '').trim();
                const err = this.validateFieldValue(f, val);
                if (err) {
                  missingOrInvalid.push(f.name);
                  nextErrors[f.name] = err;
                  if (val) invalidMsgs.push(err);
                }
              }

              this.fieldErrors.set(nextErrors);
              this.missingFields.set(missingOrInvalid);
              if (missingOrInvalid.length > 0) {
                this.promptedFieldNames.set(missingOrInvalid);
                const missingOnly = missingOrInvalid.filter(
                  (name) => !String(req.values[name] ?? '').trim()
                );
                const parts: string[] = [];
                if (missingOnly.length > 0) {
                  parts.push(`Missing required input values: ${missingOnly.join(', ')}`);
                }
                if (invalidMsgs.length > 0) {
                  parts.push(invalidMsgs.join('; '));
                }
                this.validationError.set(
                  `Incomplete or invalid input for ${req.table}. ${parts.join('. ')}.`
                );
              }
            } else {
              const tableFields = TABLE_FIELDS[req.table] ?? [];
              if (req.operation === 'UPDATE') {
                const targetCol =
                  req.update_column && tableFields.some((f) => f.name === req.update_column)
                    ? req.update_column
                    : (tableFields[0]?.name ?? '');
                this.updateColumn.set(targetCol);
                this.updateValue.set(req.update_value ?? '');
                if (req.update_value) {
                  this.onUpdateValueBlur();
                }
              }
              const matches = req.matches ?? [];
              if (matches.length === 0) {
                const msg = `No matching records found in ${req.table}. Enter a WHERE condition (e.g. id = 1) to proceed.`;
                this.missingFields.update((prev) =>
                  prev.includes('whereClause') ? prev : [...prev, 'whereClause']
                );
                this.fieldErrors.update((prev) => ({ ...prev, whereClause: msg }));
                this.validationError.set(msg);
              } else if (matches.length > 1 && !req.where_clause) {
                const msg = `Found ${matches.length} matching records in ${req.table}. Select a record below to target its ID.`;
                this.missingFields.update((prev) =>
                  prev.includes('whereClause') ? prev : [...prev, 'whereClause']
                );
                this.fieldErrors.update((prev) => ({
                  ...prev,
                  whereClause: 'Select a matching record below or enter WHERE Condition',
                }));
                this.validationError.set(msg);
              }
            }
          }
        });
      },
      { allowSignalWrites: true }
    );
  }

  onTableChange(table: string): void {
    this.selectedTable.set(table);
    this.promptedFieldNames.set(null);
    this.resetFormState();
  }

  showAllFields(): void {
    this.promptedFieldNames.set(null);
  }

  onOpChange(op: WriteOp): void {
    this.selectedOp.set(op);
    this.validationError.set(null);
    this.missingFields.set([]);
    this.fieldErrors.set({});
  }

  setFieldValue(name: string, value: unknown): void {
    const strVal = value == null ? '' : String(value);
    this.fieldValues.update((prev) => ({ ...prev, [name]: strVal }));
    if (this.missingFields().includes(name) && strVal.trim()) {
      this.missingFields.update((prev) => prev.filter((f) => f !== name));
    }
    if (this.fieldErrors()[name]) {
      const spec = this.activeFields().find((f) => f.name === name);
      if (spec && !this.validateFieldValue(spec, strVal)) {
        this.fieldErrors.update((prev) => {
          const next = { ...prev };
          delete next[name];
          return next;
        });
      }
    }
  }

  onUpdateColumnChange(col: string): void {
    this.updateColumn.set(col);
    if (this.updateValue().trim() || this.fieldErrors()['updateValue']) {
      this.onUpdateValueBlur();
    }
  }

  onUpdateValueChange(val: string): void {
    this.updateValue.set(val);
    if (this.fieldErrors()['updateValue'] || this.missingFields().includes('updateValue')) {
      this.onUpdateValueBlur();
    }
  }

  onWhereChange(val: string): void {
    this.whereClause.set(val);
    if (val.trim() && (this.fieldErrors()['whereClause'] || this.missingFields().includes('whereClause'))) {
      this.setSimpleFieldError('whereClause', null);
    }
  }

  onUpdateValueBlur(): void {
    const col = this.updateColumn().trim();
    const spec = this.activeFields().find((f) => f.name === col);
    const val = this.updateValue().trim();
    const err = !val
      ? 'New Value is required'
      : spec
        ? this.validateFieldValue(spec, val)
        : null;
    this.setSimpleFieldError('updateValue', err);
  }

  onWhereBlur(): void {
    const val = this.whereClause().trim();
    this.setSimpleFieldError('whereClause', val ? null : 'WHERE Condition is required');
  }

  private setSimpleFieldError(key: string, err: string | null): void {
    this.fieldErrors.update((prev) => {
      const next = { ...prev };
      if (err) next[key] = err;
      else delete next[key];
      return next;
    });
    if (err) {
      this.missingFields.update((prev) => (prev.includes(key) ? prev : [...prev, key]));
    } else {
      this.missingFields.update((prev) => prev.filter((f) => f !== key));
    }
  }

  onFieldBlur(field: TableFieldSpec): void {
    const val = this.fieldValues()[field.name] ?? '';
    const err = this.validateFieldValue(field, val);
    this.fieldErrors.update((prev) => {
      const next = { ...prev };
      if (err) next[field.name] = err;
      else delete next[field.name];
      return next;
    });
    if (err) {
      this.missingFields.update((prev) => (prev.includes(field.name) ? prev : [...prev, field.name]));
    } else {
      this.missingFields.update((prev) => prev.filter((f) => f !== field.name));
    }
  }

  private validateFieldValue(f: TableFieldSpec, raw: unknown): string | null {
    const val = String(raw ?? '').trim();
    if (f.required && !val) {
      return `${f.label} is required`;
    }
    if (!val) return null;

    if (f.type === 'number') {
      const num = Number(val);
      if (Number.isNaN(num)) {
        return `${f.label} must be a valid number`;
      }
      if (f.name === 'rating' && (num < 0 || num > 5)) {
        return `${f.label} must be between 0 and 5`;
      }
      if (f.name === 'vendor_id' && (!Number.isInteger(num) || num < 1)) {
        return `${f.label} must be a positive integer`;
      }
      if (f.name === 'quantity' && (!Number.isInteger(num) || num <= 0)) {
        return `${f.label} must be a positive integer`;
      }
      if (['unit_price', 'unit_cost', 'total_amount', 'total_cost'].includes(f.name) && num <= 0) {
        return `${f.label} must be greater than 0`;
      }
      if (['quantity_on_hand', 'reorder_level'].includes(f.name) && (!Number.isInteger(num) || num < 0)) {
        return `${f.label} must be a non-negative integer`;
      }
      return null;
    }

    if (f.type === 'email') {
      if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(val)) {
        return `${f.label} must be a valid email address`;
      }
      if (val !== val.toLowerCase()) {
        return `${f.label} must be lowercase (e.g. '${val.toLowerCase()}', got '${val}')`;
      }
      return null;
    }

    if (f.type === 'date') {
      if (!/^\d{4}-\d{2}-\d{2}$/.test(val) || Number.isNaN(Date.parse(val))) {
        return `${f.label} must be a valid YYYY-MM-DD date`;
      }
      return null;
    }

    if (UPPERCASE_CODE_FIELDS.has(f.name)) {
      if (val !== val.toUpperCase()) {
        return `${f.label} must be UPPERCASE (e.g. '${val.toUpperCase()}', got '${val}')`;
      }
      if (!/^[A-Z0-9][A-Z0-9_-]{1,31}$/.test(val)) {
        return `${f.label} must contain only uppercase letters, digits, '-' or '_' (2-32 chars)`;
      }
      return null;
    }

    if (f.name === 'payment_terms') {
      if (!/^(NET-?(15|30|45|60|90)|COD|PREPAID)$/i.test(val)) {
        return `${f.label} must be UPPERCASE one of NET15, NET30, NET45, NET60, NET90, COD, PREPAID (got '${val}')`;
      }
      if (val !== val.toUpperCase()) {
        return `${f.label} must be UPPERCASE (e.g. '${val.toUpperCase()}', got '${val}')`;
      }
      return null;
    }

    if (f.name === 'status') {
      const allowed = TABLE_STATUS_ALLOWLIST[this.selectedTable()];
      if (allowed) {
        const upper = val.toUpperCase();
        if (!allowed.includes(upper)) {
          return `${f.label} must be UPPERCASE one of ${allowed.join(', ')} (got '${val}')`;
        }
        if (val !== upper) {
          return `${f.label} must be UPPERCASE (e.g. '${upper}', got '${val}')`;
        }
      } else if (val !== val.toUpperCase()) {
        return `${f.label} must be UPPERCASE (e.g. '${val.toUpperCase()}', got '${val}')`;
      }
      return null;
    }

    if (f.name === 'country') {
      if (!isValidCountry(val)) {
        return `${f.label} '${val}' is not a recognized country`;
      }
      if (/^[A-Za-z]{2,3}$/.test(val) && val !== val.toUpperCase()) {
        return `${f.label} code must be UPPERCASE (e.g. '${val.toUpperCase()}', got '${val}')`;
      }
      if (!/^[A-Z]/.test(val)) {
        return `${f.label} must start with an uppercase letter (got '${val}')`;
      }
      return null;
    }

    if (CAPITALIZED_NAME_FIELDS.has(f.name)) {
      if (val.length < 2) {
        return `${f.label} must be at least 2 characters`;
      }
      if (!/^[A-Z0-9]/.test(val)) {
        return `${f.label} must start with an uppercase letter or digit (got '${val}')`;
      }
      return null;
    }

    if (f.name === 'category') {
      if (val.length < 2) {
        return `${f.label} must be at least 2 characters`;
      }
      if (!/^[A-Z]/.test(val)) {
        return `${f.label} must start with an uppercase letter (got '${val}')`;
      }
      return null;
    }

    return null;
  }

  private resetFormState(): void {
    this.fieldValues.set({});
    const fields = TABLE_FIELDS[this.selectedTable()] ?? [];
    this.updateColumn.set(fields[0]?.name ?? '');
    this.updateValue.set('');
    this.whereClause.set('');
    this.matchingRows.set([]);
    this.validationError.set(null);
    this.missingFields.set([]);
    this.fieldErrors.set({});
  }

  selectMatchRow(row: Record<string, unknown>): void {
    const id = row['id'];
    if (id === undefined || id === null) return;
    this.whereClause.set(`id = ${id}`);
    this.setSimpleFieldError('whereClause', null);
    this.validationError.set(null);
  }

  formatMatchSummary(row: Record<string, unknown>): string {
    return Object.entries(row)
      .filter(([k]) => k !== 'id')
      .slice(0, 4)
      .map(([k, v]) => `${k}: ${v}`)
      .join(' · ');
  }

  private formatSqlValue(raw: string, type: TableFieldSpec['type']): string {
    if (type === 'number') {
      return String(Number(raw.trim()));
    }
    const escaped = raw.trim().replace(/'/g, "''");
    return `'${escaped}'`;
  }

  onSubmit(focusError = true): void {
    if (!this.canWrite() || this.loading()) return;

    const table = this.selectedTable();
    const op = this.selectedOp();
    const fields = this.activeFields();

    if (op === 'INSERT') {
      const values = this.fieldValues();
      const missing: string[] = [];
      const badFields: string[] = [];
      const invalid: string[] = [];
      const nextErrors: Record<string, string> = {};

      for (const f of fields) {
        const val = String(values[f.name] ?? '').trim();
        const err = this.validateFieldValue(f, val);
        if (err) {
          nextErrors[f.name] = err;
          if (f.required && !val) {
            missing.push(f.name);
          } else {
            badFields.push(f.name);
            invalid.push(err);
          }
        }
      }

      this.fieldErrors.set(nextErrors);
      if (missing.length > 0 || invalid.length > 0) {
        this.missingFields.set([...new Set([...missing, ...badFields])]);
        const parts: string[] = [];
        if (missing.length > 0) {
          parts.push(`Missing required input values: ${missing.join(', ')}`);
        }
        if (invalid.length > 0) {
          parts.push(invalid.join('; '));
        }
        this.validationError.set(
          `Incomplete or invalid input for ${table}. ${parts.join('. ')}.`
        );
        if (focusError) {
          queueMicrotask(() => this.errorSummaryRef()?.nativeElement.focus());
        }
        return;
      }

      const colsSql = fields.map((f) => f.name).join(', ');
      const valsSql = fields
        .map((f) => this.formatSqlValue(values[f.name] ?? '', f.type))
        .join(', ');
      this.validationError.set(null);
      this.missingFields.set([]);
      this.fieldErrors.set({});
      this.submitWrite.emit(`INSERT INTO ${table} (${colsSql}) VALUES (${valsSql})`);
      return;
    }

    if (op === 'UPDATE') {
      const col = this.updateColumn().trim();
      const val = this.updateValue().trim();
      const where = this.whereClause().trim();
      const missing: string[] = [];
      const nextErrors: Record<string, string> = {};
      if (!col) {
        missing.push('updateColumn');
        nextErrors['updateColumn'] = 'Target column is required';
      }
      const spec = fields.find((f) => f.name === col);
      const valErr = !val
        ? 'New Value is required'
        : spec
          ? this.validateFieldValue(spec, val)
          : null;
      if (valErr) {
        missing.push('updateValue');
        nextErrors['updateValue'] = valErr;
      }
      if (!where) {
        missing.push('whereClause');
        nextErrors['whereClause'] = 'WHERE Condition is required';
      }

      this.fieldErrors.set(nextErrors);
      if (missing.length > 0) {
        this.missingFields.set(missing);
        this.validationError.set(
          Object.values(nextErrors).join('; ') + '.'
        );
        if (focusError) {
          queueMicrotask(() => this.errorSummaryRef()?.nativeElement.focus());
        }
        return;
      }

      this.validationError.set(null);
      this.missingFields.set([]);
      this.fieldErrors.set({});
      const formatted = this.formatSqlValue(val, spec?.type ?? 'text');
      this.submitWrite.emit(`UPDATE ${table} SET ${col} = ${formatted} WHERE ${where}`);
      return;
    }

    // DELETE
    const where = this.whereClause().trim();
    if (!where) {
      this.missingFields.set(['whereClause']);
      this.fieldErrors.set({ whereClause: 'WHERE Condition is required' });
      this.validationError.set('DELETE requires a WHERE condition to prevent full-table deletion.');
      if (focusError) {
        queueMicrotask(() => this.errorSummaryRef()?.nativeElement.focus());
      }
      return;
    }
    this.validationError.set(null);
    this.missingFields.set([]);
    this.fieldErrors.set({});
    this.submitWrite.emit(`DELETE FROM ${table} WHERE ${where}`);
  }
}
