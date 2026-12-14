
# Design System: Shivaizer ERP Copilot (Obsidian & Lime Flat Opaque UI)

## Aesthetic Direction
- **Style:** Flat high-contrast `'Obsidian & Lime'` operations console (`#000000` viewport, `#0a0a0a` obsidian canvas, `#0c0c0c` flat full-bleed shell, `#121212` / `#171717` / `#111111` opaque hairline surfaces, zero glassmorphism blur shadows), with optional `[data-theme='light']` polarity (`#efefef` shell, `#ffffff` cards).
- **Accents:** Primary Neon Lime (`#ccff00` / `#d8ff3b` hover), Secondary Emerald (`#10b981`), Status Deny (`#ff5c72`).
- **Atmosphere & Containers:** `60x60px` hairline background grid (`.obsidian-grid-bg`), subtle `1px` surface hairlines (`rgba(255, 255, 255, 0.1)` dark / `rgba(0, 0, 0, 0.14)` light), compact radii (`0.375rem`–`0.75rem`), and thin (`6px`) theme-aware custom scrollbars with lime hover highlights.

## Typography
- **Display & Body:** `'Space Grotesk'` (weights `300`–`700`, display tracking `-0.06em`, body weight `400`, antialiased rendering)
- **Technical Metadata, SKUs, SQL, Status Tags, Role Badges:** `'JetBrains Mono'` (uppercase, tracked out `0.2em` on status tags, `tabular-nums` for numeric/telemetry values)

## Motion & Accessibility
- **Keyframes & Micro-interactions:** `--ease-standard: cubic-bezier(0.4, 0, 0.2, 1)` (`--dur-press: 100ms`, `--dur-fast: 160ms`, `--dur-base: 220ms`), interactive pill hover scale (`scale(1.03)` / press `0.98`), `enterRow`, `enterInspector`, `enterCallout`, and `shimmerPulse` transitions.
- **Semantics & Reduced Motion:** Skip link, `aria-sort` headers, `aria-selected` tabs, `aria-invalid` inline form validation feedback, `aria-live="polite"` error/denial callouts, `aria-busy` skeleton loader, `2px` `#ccff00` focus-visible outline, and `@media (prefers-reduced-motion: reduce)` honored.
