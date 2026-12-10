import { CommonModule } from '@angular/common';
import { Component, input, output } from '@angular/core';

@Component({
  selector: 'app-denial-callout',
  standalone: true,
  imports: [CommonModule],
  templateUrl: './denial-callout.component.html',
  styleUrl: './denial-callout.component.css',
})
export class DenialCalloutComponent {
  readonly status = input.required<number>();
  readonly message = input.required<string>();
  readonly recover = output<void>();

  statusBadge(): string {
    const code = this.status();
    return code === 0 ? 'OFFLINE' : `HTTP ${code}`;
  }

  headingText(): string {
    switch (this.status()) {
      case 0:
        return 'Backend API Unreachable';
      case 401:
        return 'Session Expired or Unauthorized';
      case 403:
        return 'Blocked by Backend Security Policy';
      default:
        return 'Query Request Error';
    }
  }
}
