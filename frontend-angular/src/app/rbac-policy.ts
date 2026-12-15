import { RoleType, WriteOp } from './models';

export const ERP_TABLES = [
  'sales_orders',
  'purchase_orders',
  'vendors',
  'inventory_items',
] as const;

export type ErpTableName = (typeof ERP_TABLES)[number];

export interface RolePolicySpec {
  allowedTables: readonly ErpTableName[];
  restrictedColumns: readonly string[];
  writeTables: readonly ErpTableName[];
  writeOps: readonly WriteOp[];
  tableNotes: Partial<Record<ErpTableName, string>>;
}

export interface TableAccessRow {
  table: ErpTableName;
  allowed: boolean;
  canWrite: boolean;
  writeOps: string;
  note: string;
  tooltip: string;
}

export const ROLE_POLICY: Record<RoleType, RolePolicySpec> = {
  ADMIN: {
    allowedTables: ['sales_orders', 'purchase_orders', 'vendors', 'inventory_items'],
    restrictedColumns: [],
    writeTables: ['sales_orders', 'purchase_orders', 'vendors', 'inventory_items'],
    writeOps: ['INSERT', 'UPDATE', 'DELETE'],
    tableNotes: {},
  },
  SALES: {
    allowedTables: ['sales_orders', 'inventory_items'],
    restrictedColumns: ['purchase_orders.*', 'vendors.*', 'inventory_items.unit_cost'],
    writeTables: ['sales_orders'],
    writeOps: ['INSERT', 'UPDATE'],
    tableNotes: { inventory_items: 'no cost' },
  },
  PURCHASE: {
    allowedTables: ['purchase_orders', 'vendors', 'inventory_items'],
    restrictedColumns: ['sales_orders.*', 'inventory_items.unit_price'],
    writeTables: ['purchase_orders', 'vendors'],
    writeOps: ['INSERT', 'UPDATE'],
    tableNotes: { inventory_items: 'no price' },
  },
  VIEWER: {
    allowedTables: ['inventory_items'],
    restrictedColumns: [
      'sales_orders.*',
      'purchase_orders.*',
      'vendors.*',
      'inventory_items.unit_cost',
      'inventory_items.unit_price',
    ],
    writeTables: [],
    writeOps: [],
    tableNotes: { inventory_items: 'qty only' },
  },
};

export function getAllowedTablesForRole(role: RoleType): readonly ErpTableName[] {
  return ROLE_POLICY[role]?.allowedTables ?? ['inventory_items'];
}

export function getRestrictedColumnsForRole(role: RoleType): readonly string[] {
  return ROLE_POLICY[role]?.restrictedColumns ?? [];
}

export function getWriteTablesForRole(role: RoleType): readonly string[] {
  return ROLE_POLICY[role]?.writeTables ?? [];
}

export function getWriteOpsForRole(role: RoleType): readonly WriteOp[] {
  return ROLE_POLICY[role]?.writeOps ?? [];
}

export function getTableMatrixForRole(role: RoleType): TableAccessRow[] {
  const policy = ROLE_POLICY[role];
  const writeOpsLabel = policy.writeOps.map((op) => op[0]).join('/');
  const writeOpsFull = policy.writeOps.join(', ');

  return ERP_TABLES.map((table) => {
    const allowed = policy.allowedTables.includes(table);
    const canWrite = policy.writeTables.includes(table);
    const note = policy.tableNotes[table] ?? '';
    let tooltip = 'No access for this role';
    if (allowed && canWrite) {
      tooltip =
        table === 'inventory_items'
          ? `All columns · Read + Write (${writeOpsFull})`
          : `Read + Write (${writeOpsFull})`;
    } else if (allowed) {
      if (role === 'SALES') {
        tooltip = 'Read only (unit_cost restricted)';
      } else if (role === 'PURCHASE') {
        tooltip = 'Read only (unit_price restricted)';
      } else if (role === 'VIEWER') {
        tooltip = 'Read only (unit_cost & unit_price restricted)';
      } else {
        tooltip = 'Read-only';
      }
    }
    return {
      table,
      allowed,
      canWrite,
      writeOps: canWrite ? writeOpsLabel : '',
      note,
      tooltip,
    };
  });
}
