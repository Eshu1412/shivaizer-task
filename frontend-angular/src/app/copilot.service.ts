import { HttpClient, HttpHeaders } from '@angular/common/http';
import { Injectable, inject } from '@angular/core';
import { Observable } from 'rxjs';
import {
  AuditLogRow,
  CopilotQueryResponse,
  HealthStatus,
  SamplePrompt,
  SqlWriteResponse,
  TenantId,
  TokenResponse,
  UserPrincipal,
} from './models';

export interface WriteParseResponse {
  table: string;
  operation: 'INSERT' | 'UPDATE' | 'DELETE';
  values: Record<string, string>;
  matches?: Record<string, unknown>[];
  where_clause?: string;
  update_column?: string;
  update_value?: string;
}

@Injectable({ providedIn: 'root' })
export class CopilotService {
  private readonly http = inject(HttpClient);
  private readonly baseUrl = '/api';

  health(): Observable<HealthStatus> {
    return this.http.get<HealthStatus>(`${this.baseUrl}/health`);
  }

  login(username: string, password: string): Observable<TokenResponse> {
    return this.http.post<TokenResponse>(`${this.baseUrl}/auth/login`, { username, password });
  }

  me(token: string): Observable<UserPrincipal> {
    return this.http.get<UserPrincipal>(`${this.baseUrl}/auth/me`, {
      headers: this.authHeaders(token),
    });
  }

  getSamples(token: string): Observable<SamplePrompt[]> {
    return this.http.get<SamplePrompt[]>(`${this.baseUrl}/copilot/samples`, {
      headers: this.authHeaders(token),
    });
  }

  query(
    token: string,
    question: string,
    simulateSpoofTenant?: TenantId | null
  ): Observable<CopilotQueryResponse> {
    let headers = this.authHeaders(token);
    const body: Record<string, unknown> = { question };
    if (simulateSpoofTenant) {
      headers = headers.set('X-Tenant-ID', simulateSpoofTenant);
      body['tenant_id'] = simulateSpoofTenant;
    }
    return this.http.post<CopilotQueryResponse>(`${this.baseUrl}/copilot/query`, body, {
      headers,
    });
  }

  getAuditLogs(token: string): Observable<AuditLogRow[]> {
    return this.http.get<AuditLogRow[]>(`${this.baseUrl}/copilot/audit-logs`, {
      headers: this.authHeaders(token),
    });
  }

  writeSql(
    token: string,
    sql: string,
    simulateSpoofTenant?: TenantId | null
  ): Observable<SqlWriteResponse> {
    let headers = this.authHeaders(token);
    const body: Record<string, unknown> = { sql };
    if (simulateSpoofTenant) {
      headers = headers.set('X-Tenant-ID', simulateSpoofTenant);
      body['tenant_id'] = simulateSpoofTenant;
    }
    return this.http.post<SqlWriteResponse>(`${this.baseUrl}/copilot/write`, body, {
      headers,
    });
  }

  parseWrite(token: string, question: string): Observable<WriteParseResponse> {
    return this.http.post<WriteParseResponse>(
      `${this.baseUrl}/copilot/parse-write`,
      { question },
      { headers: this.authHeaders(token) }
    );
  }

  private authHeaders(token: string): HttpHeaders {
    return new HttpHeaders({ Authorization: `Bearer ${token}` });
  }
}
