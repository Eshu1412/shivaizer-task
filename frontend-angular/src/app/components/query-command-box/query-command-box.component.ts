import { CommonModule } from '@angular/common';
import {
  Component,
  ElementRef,
  HostListener,
  input,
  model,
  output,
  viewChild,
} from '@angular/core';
import { FormsModule } from '@angular/forms';
import { RoleType } from '../../models';

@Component({
  selector: 'app-query-command-box',
  standalone: true,
  imports: [CommonModule, FormsModule],
  templateUrl: './query-command-box.component.html',
  styleUrl: './query-command-box.component.css',
})
export class QueryCommandBoxComponent {
  readonly role = input.required<RoleType>();
  readonly loading = input.required<boolean>();
  readonly history = input<string[]>([]);

  readonly question = model<string>('');
  readonly simulateSpoof = model<boolean>(false);

  readonly runQuery = output<void>();
  readonly clearSelection = output<void>();

  private readonly inputRef = viewChild<ElementRef<HTMLInputElement>>('queryInput');
  private historyIdx = -1;

  @HostListener('window:keydown', ['$event'])
  handleGlobalShortcut(event: KeyboardEvent): void {
    const target = event.target as HTMLElement | null;
    const isTyping =
      target &&
      (target.tagName === 'INPUT' || target.tagName === 'TEXTAREA' || target.isContentEditable);

    if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === 'k') {
      event.preventDefault();
      this.focusInput();
    } else if (!isTyping && event.key === '/') {
      event.preventDefault();
      this.focusInput();
    } else if (event.key === 'Escape') {
      this.clearSelection.emit();
      this.inputRef()?.nativeElement.blur();
    }
  }

  onInputKeydown(event: KeyboardEvent): void {
    const items = this.history();
    if (items.length === 0) return;

    if (event.key === 'ArrowUp') {
      event.preventDefault();
      this.historyIdx = Math.min(this.historyIdx + 1, items.length - 1);
      this.question.set(items[this.historyIdx]);
    } else if (event.key === 'ArrowDown') {
      event.preventDefault();
      this.historyIdx = Math.max(this.historyIdx - 1, -1);
      this.question.set(this.historyIdx === -1 ? '' : items[this.historyIdx]);
    }
  }

  onSubmit(): void {
    if (!this.question().trim() || this.loading()) return;
    this.historyIdx = -1;
    this.runQuery.emit();
  }

  focusInput(): void {
    this.inputRef()?.nativeElement.focus();
  }
}
