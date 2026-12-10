import { CommonModule } from '@angular/common';
import { Component, computed, input } from '@angular/core';
import { CopilotQueryResponse, UserPrincipal } from '../../models';

@Component({
  selector: 'app-telemetry-strip',
  standalone: true,
  imports: [CommonModule],
  templateUrl: './telemetry-strip.component.html',
  styleUrl: './telemetry-strip.component.css',
})
export class TelemetryStripComponent {
  readonly user = input.required<UserPrincipal>();
  readonly result = input<CopilotQueryResponse | null>(null);
  readonly errorStatus = input<number | null>(null);

  readonly allowedDomainCount = computed(() => {
    switch (this.user().role) {
      case 'ADMIN':
        return 4;
      case 'PURCHASE':
        return 3;
      case 'SALES':
        return 2;
      default:
        return 1;
    }
  });
}
