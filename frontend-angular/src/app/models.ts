export type RoleType = 'ADMIN' | 'SALES' | 'PURCHASE' | 'VIEWER';
export type TenantId = 'tenant_alpha' | 'tenant_beta';

export interface UserPrincipal {
  user_id: number;
  username: string;
  full_name: string;
  tenant_id: TenantId;
  tenant_name: string;
  role: RoleType;
}

export interface TokenResponse {
  access_token: string;
  token_type: string;
  expires_in: number;
  user: UserPrincipal;
}

export interface ExecutionTrace {
  tenant_id: string;
  tenant_name: string;
  role: string;
  allowed_tables: string[];
  restricted_columns: string[];
  planner_mode: string;
  tool_name: string | null;
  validated_sql: string | null;
  row_count: number;
  latency_ms: number;
  spoof_ignored: boolean;
  decision: 'ALLOWED' | 'DENIED';
  denial_reason?: string | null;
}

export interface CopilotQueryResponse {
  summary: string;
  columns: string[];
  rows: Record<string, unknown>[];
  trace: ExecutionTrace;
}

export interface SamplePrompt {
  label: string;
  domain: string;
  question: string;
  expected_outcome: string;
}

export interface AuditLogRow {
  id: number;
  username: string;
  tenant_id: string;
  role: string;
  question: string;
  decision: 'ALLOWED' | 'DENIED';
  denial_reason: string | null;
  planner_mode: string;
  tool_name: string | null;
  executed_sql: string | null;
  row_count: number;
  latency_ms: number;
  created_at: string;
}

export interface DemoAccount {
  username: string;
  tenantLabel: string;
  role: RoleType;
}

export interface HealthStatus {
  status: string;
  db_mode: string;
  llm_mode: string;
}

export type WriteOp = 'INSERT' | 'UPDATE' | 'DELETE';

export interface SqlWriteResponse {
  operation: string;
  target_table: string;
  affected_rows: number;
  validated_sql: string;
  trace: ExecutionTrace;
}

export interface WriteParseResponse {
  table: string;
  operation: WriteOp;
  values: Record<string, string>;
  matches?: Record<string, unknown>[];
  where_clause?: string;
  update_column?: string;
  update_value?: string;
}

export type WritePrefillRequest = WriteParseResponse;

export function isSecurityTestSample(sample: SamplePrompt): boolean {
  return sample.domain.toLowerCase().includes('test');
}

export function formatCellText(row: Record<string, unknown>, col: string): string {
  const val = row[col];
  return val === null || val === undefined ? '—' : String(val);
}
