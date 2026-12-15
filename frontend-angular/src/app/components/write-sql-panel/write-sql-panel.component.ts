import { Component, ElementRef, computed, effect, input, output, signal, untracked, viewChild } from '@angular/core';
import { FormsModule } from '@angular/forms';
import { RoleType, WriteOp, WritePrefillRequest } from '../../models';
import { getWriteOpsForRole, getWriteTablesForRole } from '../../rbac-policy';

export interface TableFieldSpec {
  name: string;
  label: string;
  type: 'text' | 'number' | 'email' | 'date';
  placeholder: string;
  required: boolean;
}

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

const COUNTRY_ALIASES: Record<string, string> = {
  ind: 'IN',
  usa: 'US',
  'united state of america': 'US',
  'united states of america': 'US',
  'united states': 'US',
  turkey: 'TR',
  turkiye: 'TR',
  'czech republic': 'CZ',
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

let cachedCountryTokens: Set<string> | null = null;
let countryLookupUnavailable = false;

function getValidCountryTokens(): Set<string> | null {
  if (cachedCountryTokens) return cachedCountryTokens;
  if (countryLookupUnavailable) return null;
  try {
    const regionNames = new Intl.DisplayNames(['en'], { type: 'region' });
    const tokens = new Set<string>(Object.keys(COUNTRY_ALIASES));
    for (let i = 65; i <= 90; i++) {
      for (let j = 65; j <= 90; j++) {
        const code = String.fromCharCode(i, j);
        const name = regionNames.of(code);
        if (name && name !== code && !/^unknown region$/i.test(name)) {
          tokens.add(code.toLowerCase());
          tokens.add(name.toLowerCase());
        }
      }
    }
    cachedCountryTokens = tokens;
    return cachedCountryTokens;
  } catch {
    countryLookupUnavailable = true;
    return null;
  }
}

function isValidCountry(raw: string): boolean {
  const normalized = raw.trim().toLowerCase().replace(/\s+/g, ' ');
  if (!normalized || !/^[a-z\s.-]{2,64}$/.test(normalized)) return false;
  if (COUNTRY_ALIASES[normalized]) return true;
  const tokens = getValidCountryTokens();
  return tokens ? tokens.has(normalized) : /^[a-z\s]{2,64}$/.test(normalized);
}

@Component({
  selector: 'app-write-sql-panel',
  standalone: true,
  imports: [FormsModule],
  templateUrl: './write-sql-panel.component.html',
  styleUrl: './write-sql-panel.component.css',
})
export class WriteSqlPanelComponent {
  readonly role = input.required<RoleType>();
  readonly loading = input<boolean>(false);
  readonly prefill = input<WritePrefillRequest | null>(null);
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

  readonly allowedTables = computed(() => getWriteTablesForRole(this.role()));
  readonly allowedOps = computed(() => getWriteOpsForRole(this.role()));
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
    effect(() => {
      const tables = this.allowedTables();
      const ops = this.allowedOps();
      untracked(() => {
        if (tables.length > 0 && !tables.includes(this.selectedTable())) {
          this.selectedTable.set(tables[0]);
          this.resetFormState();
        }
        if (ops.length > 0 && !ops.includes(this.selectedOp())) {
          this.selectedOp.set(ops[0]);
        }
      });
    });

    effect(() => {
      const req = this.prefill();
      if (!req) return;
      untracked(() => {
        if (!this.allowedTables().includes(req.table)) {
          return;
        }
        this.expanded.set(true);
        this.selectedTable.set(req.table);
        this.selectedOp.set(req.operation);
        this.fieldValues.set({ ...req.values });
        this.promptedFieldNames.set(null);
        this.matchingRows.set(req.matches ?? []);
        this.whereClause.set(req.where_clause ?? '');
        this.validationError.set(null);
        this.missingFields.set([]);
        this.fieldErrors.set({});

        const tableFields = TABLE_FIELDS[req.table] ?? [];
        if (req.operation === 'INSERT') {
          this.applyInsertValidation(req.table, tableFields, req.values, true);
          return;
        }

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
          this.setSimpleFieldError('whereClause', msg);
          this.validationError.set(msg);
        } else if (matches.length > 1 && !req.where_clause) {
          const msg = `Found ${matches.length} matching records in ${req.table}. Select a record below to target its ID.`;
          this.setSimpleFieldError(
            'whereClause',
            'Select a matching record below or enter WHERE Condition'
          );
          this.validationError.set(msg);
        }
      });
    });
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
    if (this.fieldErrors()[name] || this.missingFields().includes(name)) {
      const spec = this.activeFields().find((f) => f.name === name);
      if (spec) {
        this.setSimpleFieldError(name, this.validateFieldValue(spec, strVal));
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
      if (Object.keys(this.fieldErrors()).length === 0 && this.missingFields().length === 0) {
        this.validationError.set(null);
      }
    }
  }

  onFieldBlur(field: TableFieldSpec): void {
    const val = this.fieldValues()[field.name] ?? '';
    this.setSimpleFieldError(field.name, this.validateFieldValue(field, val));
  }

  private validateFieldValue(f: TableFieldSpec, raw: unknown): string | null {
    const val = String(raw ?? '').trim();
    if (f.required && !val) {
      return `${f.label} is required`;
    }
    if (!val) return null;

    if (f.type === 'number') {
      const num = Number(val);
      if (!Number.isFinite(num)) {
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

  onSubmit(): void {
    if (!this.canWrite() || this.loading()) return;

    const table = this.selectedTable();
    const op = this.selectedOp();
    const fields = this.activeFields();

    if (op === 'INSERT') {
      const values = this.fieldValues();
      if (!this.applyInsertValidation(table, fields, values, false)) {
        queueMicrotask(() => this.errorSummaryRef()?.nativeElement.focus());
        return;
      }
      const colsSql = fields.map((f) => f.name).join(', ');
      const valsSql = fields
        .map((f) => this.formatSqlValue(values[f.name] ?? '', f.type))
        .join(', ');
      this.clearValidationState();
      this.submitWrite.emit(`INSERT INTO ${table} (${colsSql}) VALUES (${valsSql})`);
      return;
    }

    if (op === 'UPDATE') {
      const col = this.updateColumn().trim();
      const val = this.updateValue().trim();
      const where = this.whereClause().trim();
      const spec = fields.find((f) => f.name === col);
      const missing: string[] = [];
      const nextErrors: Record<string, string> = {};

      if (!col) {
        missing.push('updateColumn');
        nextErrors['updateColumn'] = 'Target column is required';
      }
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
        this.validationError.set(Object.values(nextErrors).join('; ') + '.');
        queueMicrotask(() => this.errorSummaryRef()?.nativeElement.focus());
        return;
      }

      this.clearValidationState();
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
      queueMicrotask(() => this.errorSummaryRef()?.nativeElement.focus());
      return;
    }
    this.clearValidationState();
    this.submitWrite.emit(`DELETE FROM ${table} WHERE ${where}`);
  }

  private clearValidationState(): void {
    this.validationError.set(null);
    this.missingFields.set([]);
    this.fieldErrors.set({});
  }

  private applyInsertValidation(
    table: string,
    fields: TableFieldSpec[],
    values: Record<string, string>,
    trackPromptedFields: boolean
  ): boolean {
    const flaggedFields: string[] = [];
    const missingNames: string[] = [];
    const invalidMsgs: string[] = [];
    const nextErrors: Record<string, string> = {};

    for (const f of fields) {
      const val = String(values[f.name] ?? '').trim();
      const err = this.validateFieldValue(f, val);
      if (err) {
        flaggedFields.push(f.name);
        nextErrors[f.name] = err;
        if (f.required && !val) {
          missingNames.push(f.name);
        } else {
          invalidMsgs.push(err);
        }
      }
    }

    this.fieldErrors.set(nextErrors);
    if (flaggedFields.length === 0) {
      this.missingFields.set([]);
      this.validationError.set(null);
      return true;
    }

    this.missingFields.set(flaggedFields);
    if (trackPromptedFields) {
      this.promptedFieldNames.set(flaggedFields);
    }
    const parts: string[] = [];
    if (missingNames.length > 0) {
      parts.push(`Missing required input values: ${missingNames.join(', ')}`);
    }
    if (invalidMsgs.length > 0) {
      parts.push(invalidMsgs.join('; '));
    }
    this.validationError.set(
      `Incomplete or invalid input for ${table}. ${parts.join('. ')}.`
    );
    return false;
  }
}
