import { CommonModule } from '@angular/common';
import { Component, HostListener, computed, input, output } from '@angular/core';
import { SamplePrompt, UserPrincipal } from '../../models';

interface TableAccessRow {
  table: string;
  allowed: boolean;
  canWrite: boolean;
  writeOps: string;
  note: string;
  tooltip: string;
}

@Component({
  selector: 'app-workspace-sidebar',
  standalone: true,
  imports: [CommonModule],
  templateUrl: './workspace-sidebar.component.html',
  styleUrl: './workspace-sidebar.component.css',
})
export class WorkspaceSidebarComponent {
  readonly user = input.required<UserPrincipal>();
  readonly samples = input.required<SamplePrompt[]>();
  readonly activeQuestion = input<string>('');
  readonly mobileOpen = input.required<boolean>();

  readonly selectPrompt = output<SamplePrompt>();
  readonly closeMobile = output<void>();

  @HostListener('window:keydown.escape')
  onEscapeKey(): void {
    if (this.mobileOpen()) {
      this.closeMobile.emit();
    }
  }

  readonly tableMatrix = computed<TableAccessRow[]>(() => {
    const role = this.user().role;
    return [
      {
        table: 'sales_orders',
        allowed: role === 'ADMIN' || role === 'SALES',
        canWrite: role === 'ADMIN' || role === 'SALES',
        writeOps: role === 'ADMIN' ? 'I/U/D' : 'I/U',
        note: '',
        tooltip:
          role === 'ADMIN'
            ? 'Read + Write (INSERT, UPDATE, DELETE)'
            : role === 'SALES'
              ? 'Read + Write (INSERT, UPDATE)'
              : 'No access for this role',
      },
      {
        table: 'purchase_orders',
        allowed: role === 'ADMIN' || role === 'PURCHASE',
        canWrite: role === 'ADMIN' || role === 'PURCHASE',
        writeOps: role === 'ADMIN' ? 'I/U/D' : 'I/U',
        note: '',
        tooltip:
          role === 'ADMIN'
            ? 'Read + Write (INSERT, UPDATE, DELETE)'
            : role === 'PURCHASE'
              ? 'Read + Write (INSERT, UPDATE)'
              : 'No access for this role',
      },
      {
        table: 'vendors',
        allowed: role === 'ADMIN' || role === 'PURCHASE',
        canWrite: role === 'ADMIN' || role === 'PURCHASE',
        writeOps: role === 'ADMIN' ? 'I/U/D' : 'I/U',
        note: '',
        tooltip:
          role === 'ADMIN'
            ? 'Read + Write (INSERT, UPDATE, DELETE)'
            : role === 'PURCHASE'
              ? 'Read + Write (INSERT, UPDATE)'
              : 'No access for this role',
      },
      {
        table: 'inventory_items',
        allowed: true,
        canWrite: role === 'ADMIN',
        writeOps: role === 'ADMIN' ? 'I/U/D' : '',
        note:
          role === 'ADMIN'
            ? ''
            : role === 'SALES'
              ? 'no cost'
              : role === 'PURCHASE'
                ? 'no price'
                : 'qty only',
        tooltip:
          role === 'ADMIN'
            ? 'All columns · Read + Write (INSERT, UPDATE, DELETE)'
            : role === 'SALES'
              ? 'Read only (unit_cost restricted)'
              : role === 'PURCHASE'
                ? 'Read only (unit_price restricted)'
                : 'Read only (unit_cost & unit_price restricted)',
      },
    ];
  });

  readonly standardPrompts = computed(() =>
    this.samples().filter((s) => !s.domain.toLowerCase().includes('test'))
  );

  readonly securityPrompts = computed(() =>
    this.samples().filter((s) => s.domain.toLowerCase().includes('test'))
  );
}
