
# Design System: Shivaizer ERP Copilot (Obsidian & Lime Glassmorphism)

## Aesthetic Direction
- **Style:** Futuristic `'Obsidian & Lime'` glassmorphism design system — dark-mode-first (`#000000` viewport, `#0a0a0a` obsidian base, `#0c0c0c` floating shell), high contrast, `16px` blurred transparency (`rgba(255, 255, 255, 0.03)`), tech-industrial typography, bento-grid structure, and `2rem–2.5rem` hardware-like container radii.
- **Accents:** Primary Neon Lime (`#ccff00`), Secondary Emerald Glow (`#10b981`).
- **Atmosphere:** `60x60px` linear-gradient grid pattern, `15%` opacity inline SVG noise overlay, and `120px` blurred `'glow-sphere'` radial gradients.
- **Footer:** `#000000` Obsidian footer with `SUPER` watermark, `#ccff00` slide-up white hover CTA, and 3-column links/copyright.

## Typography
- **Display & Body:** `'Space Grotesk'` (weights `300`–`700`, display tracking `-0.06em`, body weight `400`, zero system font fallbacks)
- **Technical Metadata, SKUs, SQL, Status Tags:** `'JetBrains Mono'` (uppercase, tracked out `0.2em` on status tags, `tabular-nums` for numeric cells)

## Motion & Accessibility
- **Floating Elements:** `@keyframes float` (`6s infinite ease-in-out`, `-10px` vertical travel)
- **Transitions:** `cubic-bezier(0.4, 0, 0.2, 1)` (`180ms–240ms`), Neon Pulse Button `scale(1.05)` hover with `0 0 30px rgba(204, 255, 0, 0.3)`
- **Semantics & Reduced Motion:** Skip link, `aria-sort` headers, `aria-selected` tabs, `aria-live="polite"` error callouts, `aria-busy` skeleton loader, `2px` `#ccff00` focus-visible outline, and `@media (prefers-reduced-motion: reduce)` honored.
