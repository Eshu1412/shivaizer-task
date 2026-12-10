import { CommonModule } from '@angular/common';
import { Component, HostListener, computed, input, output } from '@angular/core';
import { SamplePrompt, UserPrincipal } from '../../models';

interface TableAccessRow {
  table: string;
  allowed: boolean;
  note: string;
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
        note: role === 'ADMIN' || role === 'SALES' ? 'read' : 'locked',
      },
      {
        table: 'purchase_orders',
        allowed: role === 'ADMIN' || role === 'PURCHASE',
        note: role === 'ADMIN' || role === 'PURCHASE' ? 'read' : 'locked',
      },
      {
        table: 'vendors',
        allowed: role === 'ADMIN' || role === 'PURCHASE',
        note: role === 'ADMIN' || role === 'PURCHASE' ? 'read' : 'locked',
      },
      {
        table: 'inventory_items',
        allowed: true,
        note:
          role === 'ADMIN'
            ? 'all cols'
            : role === 'SALES'
              ? 'no cost'
              : role === 'PURCHASE'
                ? 'no price'
                : 'qty only',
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
