import { Component, computed, input } from '@angular/core';
import { CopilotQueryResponse, UserPrincipal } from '../../models';
import { getAllowedTablesForRole } from '../../rbac-policy';

@Component({
  selector: 'app-telemetry-strip',
  standalone: true,
  imports: [],
  templateUrl: './telemetry-strip.component.html',
  styleUrl: './telemetry-strip.component.css',
})
export class TelemetryStripComponent {
  readonly user = input.required<UserPrincipal>();
  readonly result = input<CopilotQueryResponse | null>(null);
  readonly errorStatus = input<number | null>(null);

  readonly allowedDomainCount = computed(
    () => getAllowedTablesForRole(this.user().role).length
  );
}
