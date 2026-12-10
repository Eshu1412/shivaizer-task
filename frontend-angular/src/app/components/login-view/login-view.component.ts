import { CommonModule } from '@angular/common';
import { Component, ElementRef, input, output, signal, viewChild } from '@angular/core';
import { FormsModule } from '@angular/forms';
import { DemoAccount } from '../../models';
import { BentoShowcaseComponent } from './bento-showcase.component';
import { MethodologyFooterComponent } from './methodology-footer.component';

@Component({
  selector: 'app-login-view',
  standalone: true,
  imports: [CommonModule, FormsModule, BentoShowcaseComponent, MethodologyFooterComponent],
  templateUrl: './login-view.component.html',
  styleUrl: './login-view.component.css',
})
export class LoginViewComponent {
  readonly darkMode = input.required<boolean>();
  readonly loading = input.required<boolean>();
  readonly error = input<string | null>(null);
  readonly demoAccounts = input.required<DemoAccount[]>();

  readonly toggleTheme = output<void>();
  readonly clearError = output<void>();
  readonly loginSubmit = output<{ username: string; password: string }>();

  private readonly usernameInput = viewChild<ElementRef<HTMLInputElement>>('usernameInput');

  username = '';
  password = '';
  readonly showPassword = signal(false);
  readonly demoOpen = signal(true);
  readonly activePreviewTab = signal<'ast' | 'jwt' | 'rbac'>('ast');

  selectDemo(acct: DemoAccount): void {
    this.username = acct.username;
    this.password = 'Shivaizer@2026';
    this.clearError.emit();
  }

  quickLaunchDemo(): void {
    this.username = 'alpha_admin';
    this.password = 'Shivaizer@2026';
    this.onSubmit();
  }

  focusConsole(): void {
    const el = this.usernameInput()?.nativeElement;
    if (el) {
      el.scrollIntoView({ behavior: 'smooth', block: 'center' });
      el.focus();
    }
  }

  onSubmit(): void {
    this.loginSubmit.emit({ username: this.username, password: this.password });
  }
}
