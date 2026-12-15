import { Component, HostListener, computed, input, output } from '@angular/core';
import { SamplePrompt, UserPrincipal, isSecurityTestSample } from '../../models';
import { TableAccessRow, getTableMatrixForRole } from '../../rbac-policy';

@Component({
  selector: 'app-workspace-sidebar',
  standalone: true,
  imports: [],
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

  readonly tableMatrix = computed<TableAccessRow[]>(() =>
    getTableMatrixForRole(this.user().role)
  );

  readonly standardPrompts = computed(() =>
    this.samples().filter((s) => !isSecurityTestSample(s))
  );

  readonly securityPrompts = computed(() =>
    this.samples().filter((s) => isSecurityTestSample(s))
  );
}
