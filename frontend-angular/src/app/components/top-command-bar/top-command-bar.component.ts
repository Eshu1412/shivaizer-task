import { CommonModule } from '@angular/common';
import { Component, input, output } from '@angular/core';
import { HealthStatus, UserPrincipal } from '../../models';

@Component({
  selector: 'app-top-command-bar',
  standalone: true,
  imports: [CommonModule],
  templateUrl: './top-command-bar.component.html',
  styleUrl: './top-command-bar.component.css',
})
export class TopCommandBarComponent {
  readonly user = input.required<UserPrincipal>();
  readonly health = input<HealthStatus | null>(null);
  readonly darkMode = input.required<boolean>();
  readonly sidebarOpen = input<boolean>(false);

  readonly toggleSidebar = output<void>();
  readonly toggleTheme = output<void>();
  readonly signOut = output<void>();
}
