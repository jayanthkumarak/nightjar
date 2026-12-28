# Nightjar Cockpit Unified UI Design Specification & Audit

Status: Specification ready for implementation (do not edit `internal/cockpit/ui/index.html` until Sensor & Toolchain Auto-Updater backend/UI wiring finishes merging)
Target file: `internal/cockpit/ui/index.html` (single-file, zero-build, embedded via `//go:embed ui/index.html` in `internal/cockpit/server.go`)
Audit baseline: `internal/cockpit/ui/index.html` (1,183 lines, inspected Dec 27, 2026)

## Executive Summary

Nightjar's local security Cockpit uses a single zero-build HTML/CSS/JS file with no bundler, external fonts, or CDN dependencies. This specification synthesizes six official design systems into **one conflict-free, mathematically strict design language** built on **Apple Human Interface Guidelines (HIG)** as the usability, hierarchy, and accessibility foundation, and audits every line of the current `index.html` against it.

Key decisions locked in this specification:

- **One spacing scale (zero conflicts):** Strict **4px base unit** with an **8px major structural rhythm** (`0, 4, 8, 12, 16, 20, 24, 32, 40, 48, 64px`). All off-4px values (`2, 3, 5, 6, 7, 9, 10, 11, 13, 14, 18, 22px`) are banned from spacing properties (`1px`/`2px` remain valid strictly for CSS borders, outlines, and focus rings).
- **One grid + breakpoint system:** **Ant Design's 24-column grid** (`repeat(24, minmax(0, 1fr))`) paired with **Material 3's five canonical breakpoints** (`compact <600px`, `medium 600–839px`, `expanded 840–1199px`, `large 1200–1599px`, `extra-large >=1600px`).
- **One productive type scale:** **6 even pixel steps** expressed in `rem` (`12, 14, 16, 20, 24, 28px`) with 4px-aligned line-heights (`16, 20, 24, 28, 32, 32px`), native system fonts only, and mandatory `font-variant-numeric: tabular-nums lining-nums` on every metric, badge count, timestamp, cost, percentage, version, and hash.
- **One verified color & contrast system:** Dual dark/light semantic tokens respecting `prefers-color-scheme` with manual override; **every** text token meets WCAG 2.2 AA (`>=4.5:1`, with primary/secondary text exceeding `7:1` AAA on all surfaces), every interactive control border meets `>=3.0:1` (WCAG 1.4.11), and every focus ring meets `>=3.0:1` with a `2px` perimeter (WCAG 2.4.13).
- **Zero-defect baseline audit findings:** Current `index.html` contains **83 off-4px spacing declarations** (53 in `<style>`, 30 inline), **17 distinct `font-size` values**, **7 `border-radius` values**, **59 inline `style=` attributes**, **0 `:focus-visible` rules**, **0 `prefers-reduced-motion` rules**, **0 `aria-*` attributes**, **0 `tabular-nums` declarations**, **0 `<h1>` elements**, **1 undefined CSS class (`.badge.warn`)**, **2 `window.alert()` dialogs**, **1 breakpoint (`920px`)**, and **multiple WCAG contrast failures** in both dark and light modes (worst: light `--amber` at **2.52:1** on tinted surfaces).

---

## Source Design System Synthesis

Each upstream system contributes a distinct responsibility. Conflicting rules (for example, Fluent's `2/6/10px` icon offsets, Atlassian's `2/6px` sub-multiples, Carbon's 16-column grid, or competing breakpoint thresholds) are explicitly resolved in favor of a single authoritative rule.

| Design System | Adopted Rules | Explicitly Rejected / Resolved Conflicts | Primary Documentation |
| --- | --- | --- | --- |
| **Apple HIG** (Foundation) | Reading-order visual hierarchy; progressive disclosure; base vs. elevated Dark Mode layering; native system fonts (SF Pro / SF Mono fallback stack); `monospacedDigit()` tabular numerals; never conveying status with color alone; Full Keyboard Access & standard shortcuts; Reduce Motion & Increase Contrast respect | Avoids translucent Liquid Glass chrome in zero-build local security console (prefers opaque layered surfaces for maximum contrast and deterministic rendering); replaces Apple's 17pt iOS default with desktop-density 14px productive body | [Layout](https://developer.apple.com/design/human-interface-guidelines/layout), [Typography](https://developer.apple.com/design/human-interface-guidelines/typography), [Accessibility](https://developer.apple.com/design/human-interface-guidelines/accessibility), [Dark Mode](https://developer.apple.com/design/human-interface-guidelines/dark-mode), [Color](https://developer.apple.com/design/human-interface-guidelines/color), [Keyboards](https://developer.apple.com/design/human-interface-guidelines/keyboards), [Tab bars](https://developer.apple.com/design/human-interface-guidelines/tab-bars), [Focus and selection](https://developer.apple.com/design/human-interface-guidelines/focus-and-selection) |
| **Microsoft Fluent 2** | **4px base spacing unit** for micro-rhythm (`4, 8, 12, 16, 20, 24, 32, 40, 48px`); two-layer **global -> semantic alias token** naming; sentence-case button/control labels; shadow elevation tokens restricted strictly to overlays, popovers, and sticky bars; 4.5:1 text / 3:1 large text baseline | Rejects `2px`, `6px`, and `10px` icon-padding exceptions and Fluent's 6-tier breakpoint table (`320/480/640/1024/1366/1920`) and 12-column grid in favor of strict 4px + Material 3 breakpoints + Ant Design 24-column grid | [Layout](https://fluent2.microsoft.design/layout), [Design tokens](https://fluent2.microsoft.design/design-tokens), [Typography](https://fluent2.microsoft.design/typography), [Elevation](https://fluent2.microsoft.design/elevation) |
| **Ant Design** | **24-column dashboard grid** (`span 1–24`) for complex multi-card telemetry layouts (max 4 content boxes per row); fixed gutters matching `16 + 8n` px (`16px` standard, `24px` extra-large); `1440px` reference board framing; "Natural / Certain / Meaningful" restraint for enterprise tools | Rejects Ant's 7 Bootstrap-derived breakpoints (`576/768/992/1200/1600/1920`) in favor of Material 3's 5 breakpoints | [Grid](https://ant.design/components/grid), [Layout](https://ant.design/docs/spec/layout), [Design Values](https://ant.design/docs/spec/values) |
| **Google Material 3** | **Five canonical adaptive breakpoints** (renamed from window size classes in May 2026): `compact <600px`, `medium 600–839px`, `expanded 840–1199px`, `large 1200–1599px`, `extra-large >=1600px`; canonical **list-detail** 1-pane -> 2-pane transition rules for the Triage Queue; gap-based contained lists over noisy dividers | Rejects mobile-first bottom navigation bar for Nightjar's desktop-first local security cockpit (retains top sticky tab bar that scrolls horizontally cleanly at compact widths) | [Layout overview](https://m3.material.io/foundations/layout), [Breakpoints](https://m3.material.io/foundations/layout/breakpoints), [Scaffold panes](https://m3.material.io/foundations/layout/scaffold/panes), [List-detail layout](https://m3.material.io/foundations/layout/canonical-examples/list-detail), [Grids & spacing](https://m3.material.io/foundations/layout/grids-spacing/grids), [Android Window Size Classes](https://developer.android.com/develop/ui/views/layout/use-window-size-classes) |
| **Atlassian Design System** | **8px structural whitespace rhythm** & proximity grouping; `rem`-based typography tokens anchored to `16px` root; strict semantic `<h1>`–`<h4>` heading discipline (one `<h1>` per page, no skipped levels); **border width tokens** (`1px` default, `2px` selected/focused); **elevation surface pairing** (sunken/default/raised/overlay + z-index stack); fixed-wide centered grid concept | Rejects `2px` (`space.025`), `6px` (`space.075`), 12-column grid, and `1768px` breakpoint | [Spacing](https://atlassian.design/foundations/spacing/), [Grid](https://atlassian.design/foundations/grid/), [Typography](https://atlassian.design/foundations/typography/), [Border](https://atlassian.design/foundations/border/), [Elevation](https://atlassian.design/foundations/elevation/) |
| **IBM Carbon** | Productive-density **type set** (`12px` utility/code, `14px` body/buttons, `16–28px` fixed headings — never oversized expressive marketing type inside cards); neutral-first **layering model** (dark surfaces step lighter as depth rises; light surfaces alternate clean canvas vs. crisp white); explicit interaction state tokens (`-hover`, `-active`, `-selected`, `-focus`, `-disabled`); 16px fixed padding key lines; consistent **Stack** gap delegation (components do not own external margins) | Rejects `$spacing-01` (`2px`), Carbon's 16-column 2x Grid breakpoints (`672/1056/1312/1584`), and sharp `0px` radii (adopts restrained `4/8/12px` radii fitting Apple HIG desktop craft) | [Spacing](https://carbondesignsystem.com/elements/spacing/overview/), [2x Grid](https://carbondesignsystem.com/elements/2x-grid/overview/), [Color](https://carbondesignsystem.com/elements/color/overview/), [Typography](https://carbondesignsystem.com/elements/typography/type-sets/), [Button](https://carbondesignsystem.com/components/button/style/) |
| **W3C WCAG 2.2** (Accessibility Floor) | SC 1.4.3 Contrast Minimum (`4.5:1` body / `3:1` large); SC 1.4.6 Enhanced (`7:1` target for primary & secondary text); SC 1.4.11 Non-text Contrast (`3:1` UI borders, icons, focus); SC 2.4.7 Focus Visible; SC 2.4.11 Focus Not Obscured (sticky headers accounted for with `scroll-margin-top`); SC 2.4.13 Focus Appearance (`>=2px` perimeter, `>=3:1` state delta); SC 2.5.8 Target Size Minimum (`24×24px`) & SC 2.5.5 Enhanced (`44×44px` on touch/compact) | Desktop control floor locked at `36px` height (`44px` on compact `<600px` and `pointer: coarse`); compact chip/citation badges minimum `24px` interactive height | [WCAG 2.2](https://www.w3.org/TR/WCAG22/), [Quick Reference](https://www.w3.org/WAI/WCAG22/quickref/) |

---

## Unified Mathematical Rules

### Spacing Scale (Strict 4px Base, 8px Structural Rhythm)

Every `padding`, `margin`, `gap`, `inset`, and layout offset MUST reference a `--space-*` token. Every token is an exact multiple of `4px` (`0.25rem`).

| Token | Pixels | REM | Tier | Allowed Usage |
| --- | ---: | ---: | --- | --- |
| `--space-0` | `0px` | `0` | Reset | Resets, zeroed edges |
| `--space-1` | `4px` | `0.25rem` | Micro (Fluent 4px) | Badge vertical padding, tight icon-to-label gap, label-to-input gap, stacked micro-meta gap |
| `--space-2` | `8px` | `0.5rem` | Base (Atlassian/Carbon 8px) | Inline chip/button group gap, badge horizontal padding, compact row gap, bar-track top margin |
| `--space-3` | `12px` | `0.75rem` | Component (4px step) | Alert card internal padding (vertical), list item gaps inside panes, compact input horizontal padding |
| `--space-4` | `16px` | `1rem` | Structural (8px) | Standard card padding (mobile & dense), **standard 24-col grid gutter**, outer page margin (compact/medium), section-to-controls gap |
| `--space-5` | `20px` | `1.25rem` | Component (4px step) | Desktop button horizontal padding (optional), inspector card padding where 16px feels tight and 24px too airy |
| `--space-6` | `24px` | `1.5rem` | Structural (8px) | Standard desktop card padding (`>=840px`), major section vertical separation, outer page margin (expanded/large), extra-large grid gutter |
| `--space-8` | `32px` | `2rem` | Layout (8px) | Outer page margin (extra-large), empty-state vertical padding, bottom scroll breathing room |
| `--space-10` | `40px` | `2.5rem` | Layout (8px) | Compact touch header/bar heights, major empty-state padding |
| `--space-12` | `48px` | `3rem` | Layout (8px) | Header/topbar target height on desktop, tab bar height (`44–48px`) |
| `--space-16` | `64px` | `4rem` | Layout (8px) | Bottom page clearance, full-panel empty/error vertical padding |

Banned off-4px values for spacing: `1px, 2px, 3px, 5px, 6px, 7px, 9px, 10px, 11px, 13px, 14px, 15px, 18px, 22px, 26px, 30px`. Note: `1px` and `2px` remain valid strictly for `border-width`, `outline-width`, and `box-shadow` rings (matching [Atlassian Border tokens](https://atlassian.design/foundations/border/)); `min-height: 36px` and `44px` are **control sizing tokens**, not spacing tokens.

### Border Radius Scale (4 Strict Tokens)

| Token | Value | Usage |
| --- | --- | --- |
| `--radius-sm` | `4px` | Inline code, `[REDACTED:*]` chips, keyboard `<kbd>` hints, inner progress bar caps |
| `--radius-md` | `8px` | Buttons, inputs, selects, textareas, nested boxes (`.lens-card`, `.triage-box`, `.tl-item`, `.agent-card`, `.intent-box`), inner alert/investigation results |
| `--radius-lg` | `12px` | Top-level `.card`, `.alert-item`, `.inspector-banner`, `.suite-card`, drawers, modals, toast banners |
| `--radius-full` | `9999px` | Status pills, filter chips, tab count pills, progress bars, status dots (`border-radius: var(--radius-full)` replaces both `999px` and `50%`) |

### Elevation, Layering & Z-Index Stack

- **Dark Mode (Apple HIG + Carbon Gray 100 logic):** Higher depth uses **lighter** opaque neutral surfaces plus subtle `1px` structural borders — never heavy drop shadows on flat cards.
  - Level 0 `--bg-canvas` (`#0b0d11`): Viewport backdrop behind main content.
  - Level 1 `--surface-default` (`#12151c`): Topbar, nav bar, top-level cards, alert queue items.
  - Level 2 `--surface-raised` (`#181c26`): Nested panels inside cards (`.triage-box`, `.lens-card`, `.tl-item`, `.agent-card`, form inputs, secondary buttons).
  - Level 3 `--surface-overlay` (`#202634`): Sticky/floating banners, popovers, mobile inspector drawer, global toast notifications (paired with `--shadow-overlay`).
- **Light Mode (Carbon Gray 10 / White alternation):**
  - Level 0 `--bg-canvas` (`#f4f6f9`): Cool neutral backdrop.
  - Level 1 `--surface-default` (`#ffffff`): Crisp white topbar, nav bar, and top-level cards.
  - Level 2 `--surface-raised` (`#f0f3f7`): Nested boxes and inputs inside white cards.
  - Level 3 `--surface-overlay` (`#ffffff`): Drawers, modals, and toasts paired with `--shadow-overlay`.
- **Z-index tokens (adapted from [Atlassian Elevation](https://atlassian.design/foundations/elevation/)):**
  - `--z-base: 0`
  - `--z-sticky: 20` (tab nav bar)
  - `--z-header: 30` (global status topbar)
  - `--z-drawer: 40` (compact alert detail drawer)
  - `--z-backdrop: 50` (modal/drawer scrim)
  - `--z-modal: 60` (confirmation dialogs)
  - `--z-toast: 80` (non-blocking `role="alert"` / `role="status"` notifications)

### Typography Scale (6 Productive Steps + Tabular Numerals)

Anchor root font size at `html { font-size: 100%; }` (`16px` browser default so user zoom / Dynamic Type scales cleanly, per [Atlassian Typography](https://atlassian.design/foundations/typography/) and [Apple HIG Dynamic Type](https://developer.apple.com/design/human-interface-guidelines/typography)). Default body text is `0.875rem` (`14px`) matching [Carbon productive type](https://carbondesignsystem.com/elements/typography/type-sets/) and [Fluent 2 Web Body 1](https://fluent2.microsoft.design/typography).

| Token | Size | Line-Height | Weight(s) | Tracking | Role |
| --- | --- | --- | --- | --- | --- |
| `--text-xs` | `0.75rem` (12px) | `1rem` (16px) | 400, 500, 600 | `0.02em` (uppercase labels: `0.05em`) | Badges, pills, table headers, timestamps, helper text, micro monospace metadata, empty sub-captions |
| `--text-sm` | `0.875rem` (14px) | `1.25rem` (20px) | 400, 500, 600 | `0` | **Default body**, tabs, buttons, form controls, table cells, alert reasons, narrative copy, descriptions |
| `--text-md` | `1rem` (16px) | `1.5rem` (24px) | 600, 700 | `-0.01em` | Brand title (`<h1>`), card/section headings (`<h2>`), inspector alert reason heading |
| `--text-lg` | `1.25rem` (20px) | `1.75rem` (28px) | 600, 700 | `-0.015em` | Panel primary title (optional), large modal title, compact KPI figure |
| `--text-xl` | `1.5rem` (24px) | `2rem` (32px) | 700 | `-0.02em` | **Primary KPI metric value** (paired with `tabular-nums`) |
| `--text-2xl` | `1.75rem` (28px) | `2rem` (32px) | 700 | `-0.025em` | Extra-large summary metric / hero status figure (used sparingly) |

Mandatory rules:
- **Zero text below `12px` (`0.75rem`).**
- **Weights restricted to `400`, `500`, `600`, `700`** (no thin/light weights, per [Apple HIG Typography](https://developer.apple.com/design/human-interface-guidelines/typography)).
- **Sentence case** on buttons, headings, form labels, and descriptions (reserve uppercase strictly for short `<=3` word column/KPI labels and short status codes like `ACTIVE`, `PASS`, `FAIL`, `BLOCK`, per [Fluent 2 Typography](https://fluent2.microsoft.design/typography)).
- **Tabular numerals:** Every `.kpi-val`, `.tab-count`, `.pill`, `.badge`, `.kv-v`, `.tl-meta`, version tag, SHA-256 prefix, spend value, duration (`ms`), percentage, and numeric `<td>` MUST apply `font-variant-numeric: tabular-nums lining-nums;`.
- **Line length:** Readable prose blocks (investigate answer, triage narrative, empty state guidance) capped at `max-width: 72ch`.

### 24-Column Grid & Material 3 Breakpoints

Combines [Material 3's five canonical breakpoints](https://m3.material.io/foundations/layout/breakpoints) with [Ant Design's 24-column raster](https://ant.design/components/grid) (`grid-template-columns: repeat(24, minmax(0, 1fr))`) and [Carbon's fixed-margin key lines](https://carbondesignsystem.com/elements/2x-grid/overview/).

| Material 3 Breakpoint | Width Range | Outer Margin (`--page-pad`) | Grid Gutter (`--grid-gutter`) | Container Max | KPI Strip (4 cards) | Triage List-Detail | 2-Up Cards (Modes / Audit) | Agent Grid (12 cards) | Navigation Behavior |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| **Compact** | `< 600px` | `16px` (`--space-4`) | `16px` (`--space-4`) | Fluid (`100%`) | 1 col (`span 24`) | **1 pane** (List OR Inspector drawer with explicit Back button) | 1 col (`span 24`) | 1 col (`span 24`) | Horizontal scroll-snap tab bar (`overflow-x: auto`, no wrap), `44px` tap targets |
| **Medium** | `600–839px` | `16px` (`--space-4`) | `16px` (`--space-4`) | Fluid (`100%`) | 2 cols (`span 12`) | **1 pane** stacked (`span 24` list above inspector, or toggleable drawer) | 1 col (`span 24`) | 2 cols (`span 12`) | Single-row horizontal scroll tab bar, `40–44px` targets |
| **Expanded** | `840–1199px` | `24px` (`--space-6`) | `16px` (`--space-4`) | Fluid (`100%`) | 2 cols (`span 12`) | **2 panes** (`span 10` list / `span 14` inspector) | 2 cols (`span 12`) | 3 cols (`span 8`) | Full single-row tab bar + inline SSE badge |
| **Large** | `1200–1599px` | `24px` (`--space-6`) | `16px` (`--space-4`) | `1440px` | 4 cols (`span 6`) | **2 panes** (`span 9` list / `span 15` inspector) | 2 cols (`span 12`) | 4 cols (`span 6`) | Full single-row tab bar + inline SSE badge |
| **Extra-large** | `>= 1600px` | `32px` (`--space-8`) | `24px` (`--space-6`) | `1600px` | 4 cols (`span 6`) | **2 panes** (`span 8` list / `span 16` inspector, or optional 3-pane support with `span 7` / `span 11` / `span 6` threat intel rail) | 2 cols (`span 12`) | 4 cols (`span 6`) | Full single-row tab bar + inline SSE badge |

Note on Ant Design rule: never place more than **4 horizontal boxes** in a single content row (`span 6` minimum card span on desktop), except compact tabular columns.

---

## Verified `:root` CSS Custom Property Token Set

Every color below has been mathematically verified against the WCAG 2.x relative luminance formula (`(L1 + 0.05) / (L2 + 0.05)`) across `--bg-canvas`, `--surface-default`, `--surface-raised`, `--surface-hover`, `--surface-selected`, and alpha-composited soft badge tints.

### Contrast Verification Summary (Mathematically Computed)

| Token Pair | Dark Mode Ratio | Light Mode Ratio | WCAG Status |
| --- | ---: | ---: | --- |
| `--text-primary` on canvas / default / raised / hover / selected | 17.60 / 16.53 / 15.41 / 13.69 / 13.63 | 16.49 / 17.85 / 16.04 / 14.64 / 15.56 | **AAA** (`>=7:1`) |
| `--text-secondary` on canvas / default / raised / hover / selected | 10.70 / 10.05 / 9.37 / 8.33 / 8.29 | 8.27 / 8.95 / 8.04 / 7.34 / 7.80 | **AAA** (`>=7:1`) |
| `--text-tertiary` on canvas / default / raised / hover / selected | 6.76 / 6.35 / 5.92 / 5.26 / 5.24 | 5.44 / 5.90 / 5.30 / 4.84 / 5.14 | **AA+** (`>=4.5:1` everywhere) |
| `--border-control` on canvas / default / raised / hover / selected | 4.18 / 3.92 / 3.66 / 3.25 / 3.24 | 4.32 / 4.68 / 4.20 / 3.84 / 4.08 | **AA 1.4.11** (`>=3.0:1` everywhere) |
| `--focus-ring` on canvas / default / raised / hover / selected | 11.66 / 10.95 / 10.22 / 9.07 / 9.04 | 5.48 / 5.93 / 5.33 / 4.87 / 5.17 | **AA 1.4.11 / 2.4.13** (`>=3.0:1`) |
| `--on-accent` on `--accent` (hover) | 8.78 (11.28) | 5.93 (7.56) | **AAA / AA+** |
| `--on-danger` on `--danger-solid` (hover) | 6.47 (8.31) | 6.47 (8.31) | **AA+** (`>=4.5:1`) |
| `--accent-text` on `--accent-soft` over default / raised | 8.58 / 7.88 | 6.34 / 5.74 | **AAA / AA+** |
| `--success-text` on `--success-soft` over default / raised | 9.24 / 8.49 | 6.48 / 5.87 | **AAA / AA+** |
| `--warning-text` on `--warning-soft` over default / raised | 9.53 / 8.75 | 6.02 / 5.44 | **AAA / AA+** |
| `--danger-text` on `--danger-soft` over default / raised | 7.93 / 7.33 | 6.78 / 6.12 | **AAA / AA+** |
| `--purple-text` on `--purple-soft` over default / raised | 8.35 / 7.68 | 7.37 / 6.66 | **AAA / AA+** |
| Semantic icon/bar `--accent`, `--success`, `--warning`, `--danger` on default | 8.53 / 9.50 / 10.94 / 6.60 | 5.93 / 5.48 / 5.02 / 6.47 | **AA+ 1.4.11** (`>=3.0:1`) |

### Copy-Paste-Ready `:root` CSS Token Block

```css
:root {
  color-scheme: dark;

  /* ── Spacing (Strict 4px base / 8px structural rhythm) ── */
  --space-0: 0;
  --space-1: 0.25rem;   /* 4px  — micro / Fluent step */
  --space-2: 0.5rem;    /* 8px  — base structural unit */
  --space-3: 0.75rem;   /* 12px — compact component step */
  --space-4: 1rem;      /* 16px — standard structural / gutter */
  --space-5: 1.25rem;   /* 20px — airy component step */
  --space-6: 1.5rem;    /* 24px — desktop card / section gap */
  --space-8: 2rem;      /* 32px — layout margin / empty padding */
  --space-10: 2.5rem;   /* 40px — bar/empty height step */
  --space-12: 3rem;     /* 48px — desktop header / large rhythm */
  --space-16: 4rem;     /* 64px — bottom clearance */

  /* ── Control sizing (non-spacing target floors) ── */
  --control-h-sm: 32px; /* compact inline controls only where spacing permits */
  --control-h-md: 36px; /* desktop default button/input/select */
  --control-h-lg: 44px; /* touch / compact breakpoint / primary CTAs */

  /* ── Radius (4 strict tokens) ── */
  --radius-sm: 4px;
  --radius-md: 8px;
  --radius-lg: 12px;
  --radius-full: 9999px;

  /* ── Typography (rem anchored to 16px root) ── */
  --font-sans: -apple-system, BlinkMacSystemFont, "SF Pro Text", "Segoe UI", Roboto, system-ui, sans-serif;
  --font-mono: ui-monospace, "SF Mono", "Cascadia Mono", Menlo, Consolas, monospace;

  --text-xs: 0.75rem;     /* 12px */
  --text-sm: 0.875rem;    /* 14px */
  --text-md: 1rem;        /* 16px */
  --text-lg: 1.25rem;     /* 20px */
  --text-xl: 1.5rem;      /* 24px */
  --text-2xl: 1.75rem;    /* 28px */

  --lh-xs: 1rem;          /* 16px */
  --lh-sm: 1.25rem;       /* 20px */
  --lh-md: 1.5rem;        /* 24px */
  --lh-lg: 1.75rem;       /* 28px */
  --lh-xl: 2rem;          /* 32px */
  --lh-2xl: 2rem;         /* 32px */

  --fw-regular: 400;
  --fw-medium: 500;
  --fw-semibold: 600;
  --fw-bold: 700;

  /* ── Layout Grid (24-col Ant Design + Material 3 breakpoints) ── */
  --page-max: 1440px;
  --page-pad: var(--space-4);      /* 16px compact/medium */
  --grid-gutter: var(--space-4);   /* 16px compact–large */
  --grid-cols: 24;
  --sticky-offset: 104px;          /* updated via JS ResizeObserver or CSS calc */

  /* ── Motion ── */
  --ease-standard: cubic-bezier(0.2, 0, 0, 1);
  --dur-fast: 120ms;
  --dur-base: 180ms;

  /* ── Z-index stack ── */
  --z-base: 0;
  --z-sticky: 20;
  --z-header: 30;
  --z-drawer: 40;
  --z-backdrop: 50;
  --z-modal: 60;
  --z-toast: 80;

  /* ── Surfaces (Dark Default — Carbon layering + Apple HIG elevation) ── */
  --bg-canvas: #0b0d11;
  --surface-default: #12151c;
  --surface-raised: #181c26;
  --surface-hover: #202634;
  --surface-active: #272f40;
  --surface-selected: #1b2738;
  --surface-overlay: #202634;
  --scrim: rgba(0, 0, 0, 0.62);

  /* ── Borders ── */
  --border-width: 1px;
  --border-width-strong: 2px;
  --border-subtle: #283040;    /* decorative dividers & card frames */
  --border-control: #68758c;   /* >= 3:1 interactive inputs/buttons (WCAG 1.4.11) */
  --border-selected: #38bdf8;  /* active tab / selected row accent */

  /* ── Text Hierarchy ── */
  --text-primary: #f0f4f8;     /* 13.63–17.60:1 AAA */
  --text-secondary: #b6c1d3;   /* 8.29–10.70:1 AAA */
  --text-tertiary: #8d99ae;    /* 5.24–6.76:1 AA+ */
  --text-disabled: #68758c;

  /* ── Focus Ring (WCAG 2.2 SC 2.4.13) ── */
  --focus-ring: #7dd3fc;       /* 9.04–11.66:1 */
  --focus-inset: #0b0d11;

  /* ── Semantic Accent & Status ── */
  --accent: #38bdf8;
  --accent-hover: #7dd3fc;
  --accent-text: #7dd3fc;
  --accent-soft: rgba(56, 189, 248, 0.14);
  --accent-border: rgba(56, 189, 248, 0.48);
  --on-accent: #05131c;        /* 8.78:1 on #38bdf8 */

  --success: #34d399;
  --success-text: #6ee7b7;
  --success-soft: rgba(52, 211, 153, 0.14);
  --success-border: rgba(52, 211, 153, 0.48);

  --warning: #fbbf24;
  --warning-text: #fcd34d;
  --warning-soft: rgba(251, 191, 36, 0.14);
  --warning-border: rgba(251, 191, 36, 0.48);

  --danger: #f87171;
  --danger-solid: #b91c1c;
  --danger-solid-hover: #991b1b;
  --danger-text: #fca5a5;
  --danger-soft: rgba(248, 113, 113, 0.14);
  --danger-border: rgba(248, 113, 113, 0.48);
  --on-danger: #ffffff;        /* 6.47:1 on #b91c1c */

  --purple: #c084fc;
  --purple-text: #d8b4fe;
  --purple-soft: rgba(192, 132, 252, 0.14);
  --purple-border: rgba(192, 132, 252, 0.48);

  /* ── Elevation Shadows (overlays/sticky ONLY) ── */
  --shadow-sticky: 0 2px 8px rgba(0, 0, 0, 0.45);
  --shadow-overlay: 0 8px 24px rgba(0, 0, 0, 0.56), 0 0 0 1px var(--border-subtle);
}

[data-theme="light"] {
  color-scheme: light;

  --bg-canvas: #f4f6f9;
  --surface-default: #ffffff;
  --surface-raised: #f0f3f7;
  --surface-hover: #e4e9f1;
  --surface-active: #d6dde8;
  --surface-selected: #e0f2fe;
  --surface-overlay: #ffffff;
  --scrim: rgba(15, 23, 42, 0.45);

  --border-subtle: #d8e0eb;
  --border-control: #67758a;   /* 3.84–4.68:1 WCAG 1.4.11 */
  --border-selected: #0369a1;

  --text-primary: #0f172a;     /* 14.64–17.85:1 AAA */
  --text-secondary: #3e4a5e;   /* 7.34–8.95:1 AAA */
  --text-tertiary: #596579;    /* 4.84–5.90:1 AA+ */
  --text-disabled: #67758a;

  --focus-ring: #0369a1;       /* 4.87–5.93:1 */
  --focus-inset: #ffffff;

  --accent: #0369a1;
  --accent-hover: #075985;
  --accent-text: #075985;
  --accent-soft: rgba(3, 105, 161, 0.12);
  --accent-border: rgba(3, 105, 161, 0.42);
  --on-accent: #ffffff;        /* 5.93:1 on #0369a1 */

  --success: #047857;
  --success-text: #065f46;
  --success-soft: rgba(4, 120, 87, 0.12);
  --success-border: rgba(4, 120, 87, 0.42);

  --warning: #b45309;
  --warning-text: #92400e;
  --warning-soft: rgba(180, 83, 9, 0.12);
  --warning-border: rgba(180, 83, 9, 0.42);

  --danger: #b91c1c;
  --danger-solid: #b91c1c;
  --danger-solid-hover: #991b1b;
  --danger-text: #991b1b;
  --danger-soft: rgba(185, 28, 28, 0.12);
  --danger-border: rgba(185, 28, 28, 0.42);
  --on-danger: #ffffff;

  --purple: #6d28d9;
  --purple-text: #5b21b6;
  --purple-soft: rgba(109, 40, 217, 0.12);
  --purple-border: rgba(109, 40, 217, 0.42);

  --shadow-sticky: 0 2px 8px rgba(15, 23, 42, 0.08);
  --shadow-overlay: 0 8px 24px rgba(15, 23, 42, 0.16), 0 0 0 1px var(--border-subtle);
}

/* ── Global Accessibility & Base Reset ── */
*, *::before, *::after { box-sizing: border-box; }
html { font-size: 100%; }
body {
  margin: 0;
  background: var(--bg-canvas);
  color: var(--text-primary);
  font-family: var(--font-sans);
  font-size: var(--text-sm);
  line-height: var(--lh-sm);
  -webkit-font-smoothing: antialiased;
}
:focus-visible {
  outline: 2px solid var(--focus-ring);
  outline-offset: 2px;
}
:focus:not(:focus-visible) { outline: none; }
[id] { scroll-margin-top: var(--sticky-offset); }

.skip-link {
  position: absolute; left: var(--space-4); top: -100px; z-index: var(--z-toast);
  background: var(--accent); color: var(--on-accent);
  padding: var(--space-2) var(--space-4); border-radius: var(--radius-md);
  font-weight: var(--fw-semibold); text-decoration: none;
}
.skip-link:focus { top: var(--space-2); }

.sr-only {
  position: absolute; width: 1px; height: 1px; padding: 0; margin: -1px;
  overflow: hidden; clip: rect(0, 0, 0, 0); white-space: nowrap; border: 0;
}
.num, .mono-num { font-variant-numeric: tabular-nums lining-nums; }

@media (prefers-reduced-motion: reduce) {
  *, *::before, *::after {
    animation-duration: 0.01ms !important;
    animation-iteration-count: 1 !important;
    transition-duration: 0.01ms !important;
    scroll-behavior: auto !important;
  }
}

/* ── Material 3 Breakpoint Tokens ── */
/* Compact: <600px (base mobile-first defaults above) */
@media (min-width: 600px) { /* Medium: 600–839px */
  :root { --page-pad: var(--space-4); --grid-gutter: var(--space-4); }
}
@media (min-width: 840px) { /* Expanded: 840–1199px */
  :root { --page-pad: var(--space-6); --grid-gutter: var(--space-4); }
}
@media (min-width: 1200px) { /* Large: 1200–1599px */
  :root { --page-pad: var(--space-6); --grid-gutter: var(--space-4); --page-max: 1440px; }
}
@media (min-width: 1600px) { /* Extra-large: >=1600px */
  :root { --page-pad: var(--space-8); --grid-gutter: var(--space-6); --page-max: 1600px; }
}

/* Touch / coarse pointer enhancement */
@media (pointer: coarse) {
  :root { --control-h-md: 44px; --control-h-sm: 36px; }
}
```

### Legacy-to-Unified Token Aliasing Note

During refactoring, avoid leaving two overlapping token namespaces. Delete `--bg`, `--surface`, `--surface-2`, `--border`, `--border-strong`, `--text`, `--text-2`, `--text-3`, `--green`, `--amber`, `--red`, `--radius`, and `--radius-sm` once selectors are migrated to the canonical tokens above.

---

## Component Specification

Every component follows Carbon's rule that **child components do not own external margins** — parent `.stack` / `.row` / `.grid-24` containers control separation via `gap`.

### 1. Header & Navigation Tabs

- **Landmarks:** Add `<a href="#main-content" class="skip-link">Skip to main content</a>` before `<header>`. Mark `<header class="topbar" aria-label="Security posture status">`, `<nav class="nav-wrap" aria-label="Primary sections">`, and `<main id="main-content" tabindex="-1">`.
- **Single `<h1>`:** Change `.brand` text container to `<h1 class="brand">Nightjar</h1>` styled at `--text-md` (`16px`/`24px`, `fw-bold`, `-0.01em`). Do not put a competing `<h1>` inside tab panels; tab panel section titles remain `<h2>`.
- **Topbar layout:** Sticky at `top: 0; z-index: var(--z-header)`, opaque `--surface-default`, `border-bottom: 1px solid var(--border-subtle)`, `padding: var(--space-3) var(--page-pad)`, `min-height: 56px`, `gap: var(--space-3)`. Left group = brand dot/shape + `<h1>Nightjar</h1>` + posture pill + posture reason (`--text-tertiary` -> `--text-secondary` for high scannability, truncated cleanly with `min-width: 0` on compact). Right group = status metric pills (`Agents`, `Integrity`, `Guardian spend`, `Purple`) + Theme toggle button (`type="button"`, `aria-label="Switch to light theme"` / `"Switch to dark theme"`).
  - Compact (`<600px`): status metric pills fold into a single horizontal scrolling row or secondary wrap with `gap: var(--space-2)` so the brand and theme button stay pinned above the fold.
- **Posture indicator (non-color redundancy):** Replace plain 9px circle with distinct shapes or inline SVG 10px/12px icons:
  - `calm` = solid circle (`--success`) + text `Calm`
  - `watch` = triangle (`--warning`) + text `Watch`
  - `action_needed` = diamond/octagon (`--danger`) + text `Action Needed`
- **Navigation Tab Bar (ARIA Tabs Pattern):**
  - Sticky directly beneath topbar (`position: sticky; top: var(--topbar-h, 56px); z-index: var(--z-sticky)`) or group topbar + nav inside one `<div class="app-chrome">` sticky wrapper so sticky offsets NEVER collide or obscure focus (WCAG 2.2 SC 2.4.11 Focus Not Obscured).
  - `<div class="tabs" role="tablist" aria-label="Cockpit views">` containing `<button role="tab" type="button" id="tab-triage" aria-selected="true" aria-controls="panel-triage" tabindex="0">` (inactive tabs get `aria-selected="false" tabindex="-1"`).
  - Keyboard interaction: `ArrowLeft`/`ArrowRight` moves focus & activates tab (or moves focus with Enter/Space), `Home`/`End` jumps first/last.
  - Each `<section class="panel" role="tabpanel" id="panel-triage" aria-labelledby="tab-triage" tabindex="0">` (`hidden` attribute on inactive panels, NOT only `display: none`).
  - Tab sizing: `min-height: 44px`, `padding: 0 var(--space-4)`, `gap: var(--space-2)`, `font-size: var(--text-sm)`, `font-weight: var(--fw-semibold)`. Selected indicator = `border-bottom: 2px solid var(--border-selected)` + `--text-primary` text (inset focus outline so bottom tab bar never clips `:focus-visible`).
  - Tab count badge: `--text-xs`, `.num` (`tabular-nums`), `padding: 0 var(--space-2)`, `min-height: 20px`, `border-radius: var(--radius-full)`.
  - Compact (`<600px`) / Medium (`600–839px`): `flex-wrap: nowrap; overflow-x: auto; scrollbar-width: none;` so tabs stay a crisp single horizontal rail (per [Apple HIG Tab bars](https://developer.apple.com/design/human-interface-guidelines/tab-bars)).

### 2. KPI Metric Strip

- **Grid:** Uses `.grid-24` (`gap: var(--grid-gutter)`), `margin-bottom: var(--space-6)`.
  - Compact: `grid-column: span 24` (1-up).
  - Medium & Expanded: `span 12` (2-up).
  - Large & Extra-large: `span 6` (4-up, matching Ant Design max-4-per-row rule).
- **Card anatomy:**
  - Container: `.card`, `--surface-default`, `1px solid var(--border-subtle)`, `border-radius: var(--radius-lg)`, `padding: var(--space-4)` (compact) / `var(--space-5)` (desktop `>=840px`), `display: flex; flex-direction: column; gap: var(--space-1)`.
  - Label (`.kpi-label`): `--text-xs`, `fw-semibold`, uppercase, `letter-spacing: 0.05em`, `--text-tertiary`.
  - Value (`.kpi-val`): `--text-xl` (`24px`/`32px`), `fw-bold`, `--font-sans` or `--font-mono` with **mandatory `font-variant-numeric: tabular-nums lining-nums`**, color `--text-primary` (semantic `--danger-text` / `--success-text` strictly when paired with explicit word/badge, never color alone).
  - Subtitle (`.kpi-sub`): `--text-xs`, `--text-secondary`, `tabular-nums`.

### 3. Filter / Control Bar

- Container: `.feed-header` uses `display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: var(--space-2) var(--space-4); margin-bottom: var(--space-3);`.
- Filter chip group: `<div class="filter-row" role="group" aria-label="Filter alerts">`.
- Each `.chip-btn`: `<button type="button" class="chip-btn" aria-pressed="true|false">`.
  - Sizing: `min-height: var(--control-h-md)` (`36px` desktop, `44px` on coarse/compact), `padding: 0 var(--space-3)`, `border-radius: var(--radius-full)`, `font-size: var(--text-xs)`, `fw-semibold`, `border: 1px solid var(--border-control)`.
  - Active state: `background: var(--accent-soft); color: var(--accent-text); border-color: var(--accent); border-width: 1px; box-shadow: inset 0 0 0 1px var(--accent);` (2px visual indicator matching Atlassian selected state without shifting layout).
  - Optional future toolbar slot: align search/filter input (`min-height: 36px`, `max-width: 280px`) to left and sort/refresh action to right on the same 24-col band.

### 4. Alert Queue List / Table & Detail Drawer / Panel

- **Canonical layout (Material 3 List-Detail + Ant Design 24-col):**
  - **Expanded (`840–1199px`):** `span 10` queue / `span 14` inspector.
  - **Large (`1200–1599px`):** `span 9` queue / `span 15` inspector.
  - **Extra-large (`>=1600px`):** `span 8` queue / `span 16` inspector.
  - **Medium (`600–839px`):** `span 24` stacked queue above inspector (scrolls cleanly).
  - **Compact (`<600px`):** Single-pane master-detail: selecting an alert reveals the inspector as a full-viewport slide-over drawer (`z-index: var(--z-drawer)`, opaque `--surface-default`) with a sticky `<- Back to Queue` button (`min-height: 44px`, restores focus to the triggering alert item on close and responds to `Escape`).
- **Semantic Alert Queue items (currently non-accessible `<div>`s):**
  - Wrap queue in `<div role="region" aria-label="Alert queue">` with `<ul class="alert-list" role="list">` containing `<li><button type="button" class="alert-item ..." aria-current="true|false">`. Using real `<button>` guarantees Tab focus, Enter/Space activation, and screen reader announcements natively.
  - Item styling: `padding: var(--space-3) var(--space-4)`, `border-radius: var(--radius-lg)`, `border: 1px solid var(--border-subtle)`, `border-left: 4px solid var(--border-control)` (severity stripe: `--danger` critical, `--warning` high, `--accent` medium, `--success` low), `gap: var(--space-2)`.
  - Selected state: `background: var(--surface-selected); border-color: var(--border-selected); border-left-width: 4px;` — visually distinct from hover (`--surface-hover`) AND keyboard `:focus-visible` (`2px solid var(--focus-ring)` outer ring with `2px` offset).
  - Dismissed (`false_positive`) state: use muted `--surface-raised` + strikethrough or explicit `DISMISSED` badge rather than only `opacity: 0.58` (which degrades text contrast below 4.5:1!).
- **Data tables (Gate Decisions, Tamper Audit Log, Indicators):**
  - Wrap every `<table>` in `<div class="table-wrap" tabindex="0" role="region" aria-label="...">` with `overflow-x: auto; border: 1px solid var(--border-subtle); border-radius: var(--radius-md);`.
  - Include `<caption class="sr-only">...</caption>` and `<th scope="col">`.
  - Header row: `--surface-raised`, `--text-xs`, `fw-semibold`, uppercase, `letter-spacing: 0.05em`, `--text-tertiary`, `padding: var(--space-2) var(--space-3)`, `border-bottom: 1px solid var(--border-subtle)`.
  - Body cell: `padding: var(--space-3)`, `min-height: 44px`, `--text-sm`, `--text-primary`, `border-bottom: 1px solid var(--border-subtle)`, `.num` on numeric columns (right-aligned for counts/probs/durations, left-aligned for text/IDs per [Fluent 2 Alignment](https://fluent2.microsoft.design/typography)).
  - Remove bottom border on `tbody tr:last-child td`.
- **Detail Inspector Panel:**
  - Vertical stack `gap: var(--space-4)`.
  - Disagreement banner (`.inspector-banner`): `padding: var(--space-3) var(--space-4)`, `border-radius: var(--radius-lg)`, `background: var(--danger-soft)`, `border: 1px solid var(--danger-border)`, `color: var(--danger-text)`, `role="alert"`. (Zero hardcoded `rgba(248,113,113,0.35)`!)
  - Guardian lens progress bars: `.bar-track` carries `role="progressbar" aria-label="<lens name>" aria-valuemin="0" aria-valuemax="100" aria-valuenow="<pct>"`; height `8px` (`--space-2`), `border-radius: var(--radius-full)`, `background: var(--border-subtle)` with contrasting `1px` border or high-contrast fill (`>=3:1`).
  - Redacted Timeline: `max-height: 360px` (`overflow-y: auto`), `.tl-item` padding `var(--space-3)`, `gap: var(--space-2)`, `.redacted-tok` uses `--warning-soft` + `--warning-text` + `padding: 0 var(--space-1)` + `--radius-sm`.
  - Sticky feedback / disposition bar sits cleanly below lens scores with `gap: var(--space-2)` and `padding-top: var(--space-4)`.

### 5. Gate & Threat Intel Cards

- **4 Modes Overview Grid:** `.grid-24` where each mode card occupies `span 24` (compact/medium) / `span 12` (expanded/large/extra-large). Uniform card padding `var(--space-6)` on desktop (`var(--space-4)` compact), `gap: var(--space-4)`.
  - Header row: `<h3>` title (`--text-md`, `fw-semibold`) + semantic status badge (`ACTIVE`, `CALIBRATED`, `ALL SESSIONS`, `HUMAN APPROVED`).
  - Key-value rows (`.kv`): `padding: var(--space-2) 0`, `gap: var(--space-4)`, `border-bottom: 1px solid var(--border-subtle)`; `.kv-k` = `--text-secondary`, `.kv-v` = `--font-mono`, `fw-semibold`, `.num`, `text-align: right`.
- **Mode 1 Pre-Action Gate Sandbox & Gate Decisions Split:** `.grid-24`, `span 12` / `span 12` on `>=840px` (`span 24` stacked below).
  - Form grid uses `gap: var(--space-3)`; paired row uses `span 12` / `span 12` inside nested 24-col or `grid-template-columns: 1fr 1fr` collapsing to `1fr` at `<840px`.
  - Inline action result box (`#gateResult`) has `aria-live="polite" aria-atomic="true"`, uses `--surface-raised` + `1px solid var(--border-subtle)` + `border-left: 4px solid <semantic token>` + `padding: var(--space-3) var(--space-4)` + `border-radius: var(--radius-md)`.
- **Threat Intel / Web-Grounded Investigation Card (Perplexity Agent API inside Inspector):**
  - Replace hardcoded inline `style="margin-top:10px;padding:11px 12px;border-radius:8px;..."` with `.intel-result` class (`margin-top: var(--space-3); padding: var(--space-4); border-radius: var(--radius-md); background: var(--surface-raised); border: 1px solid var(--border-subtle);`).
  - Fix undefined `.badge.warn` class used on `key needed` state (`--warning-soft` + `--warning-text`).
  - Status text `#invStatus` carries `role="status" aria-live="polite"`.
  - Citation links (`<a class="badge accent" target="_blank" rel="noopener noreferrer">`): ensure `min-height: 24px` (WCAG 2.2 SC 2.5.8!), `padding: var(--space-1) var(--space-2)`, subtle underline on hover, visible `:focus-visible` ring, and `gap: var(--space-2)` between links.
  - Answer prose capped at `max-width: 72ch`, `--text-sm` (`14px`/`20px`), `white-space: pre-wrap`.

### 6. Agents & Integrity Cards (Including Sensor & Toolchain Auto-Updater Card)

- **Broad AI Agent Coverage Card:** Top card spanning `span 24` of `.grid-24`.
  - Inner `.agent-grid` uses 24-col responsive spans (Compact: `span 24`, Medium: `span 12`, Expanded: `span 8`, Large/Extra-large: `span 6` -> neat rows of 4 cards × 3 rows for the 12 built-in families — zero orphan cards!).
  - Each `.agent-card`: `--surface-raised`, `1px solid var(--border-subtle)`, `border-radius: var(--radius-md)`, `padding: var(--space-3) var(--space-4)`, `gap: var(--space-1)`. Installed cards use `border-color: var(--success-border)` + `border-left: 4px solid var(--success)` + `ACTIVE` badge (never border color alone).
- **Sensor & Toolchain Auto-Updater Card (Numbat + Gleaner) — New Specification**
  - Placed in **Tab 3 (Agents & Integrity)** as a dedicated full-width card (`span 24`) directly below the 12-family Agent Coverage card and above the 2-column Audit/Privacy row (since updater re-baselines `TamperMonitor` hooks and shares integrity provenance with `internal/updater.Report`).
  - **Card Header:**
    - Left: `<h2>Sensor &amp; Toolchain Auto-Updater</h2>` (`--text-md`, `fw-semibold`) + subtitle `--text-xs --text-secondary`: `"Fail-closed SHA-256 verified updates for Numbat & Gleaner with atomic replacement, .prev rollback, and hook re-baselining."`
    - Right toolbar (`gap: var(--space-2)`): Mode pill (`MODE: OFF | CHECK | AUTO`), Check interval pill (`tabular-nums`, e.g., `6h`), `Check Now` (secondary button), and `Apply Updates` (primary button, disabled with `aria-disabled="true"` when `updates_available === 0`, or shows count `Apply Updates (2)`).
  - **Two-Tool Comparison Grid (`.grid-24`, `gap: var(--grid-gutter)`):**
    - Two equal `.updater-tool-card` boxes (`span 24` compact/medium, `span 12` expanded/large/extra-large), styled on `--surface-raised`, `border: 1px solid var(--border-subtle)`, `border-radius: var(--radius-md)`, `padding: var(--space-4)`.
    - **Tool 1: Numbat** (`perplexityai/numbat`, channel `github_release`) and **Tool 2: Gleaner** (`perplexityai/gleaner`, channel `github_release` or `cargo_locked_commit`).
    - Required slots per tool card:
      1. Top row: Tool display name + repo link/mono label + semantic status badge mapped strictly from `ToolStatus.status`:
         - `up_to_date` -> `.badge.ok` (`UP TO DATE`) + checkmark icon
         - `update_available` -> `.badge.accent` (`UPDATE AVAILABLE`) + arrow-up icon
         - `not_installed` -> `.badge.warn` (`NOT INSTALLED`) + minus/circle icon
         - `error` -> `.badge.crit` (`CHECK ERROR`) + alert icon
      2. Structured `.kv` telemetry rows (`font-variant-numeric: tabular-nums`):
         - Channel (`github_release` / `cargo_locked_commit`)
         - Installed version (`installed_version` or `Not installed`)
         - Latest verified (`latest_version`)
         - Digest / Pinned SHA (`latest_sha256` truncated to 12 chars with full value in `title` + Copy button `min-height: 24px`)
         - Last checked (`checked_at`, formatted consistently with `fmtTime`)
      3. Optional inline notes/error callout (`.updater-callout`, `padding: var(--space-2) var(--space-3)`, `--radius-sm`, semantic soft bg + text).
      4. Card footer actions (`gap: var(--space-2)`): per-tool `Update Numbat` / `Update Gleaner` (secondary/primary) and `Rollback (.prev)` (ghost destructive button, shown only when backup exists, requires inline confirmation step before firing).
  - **Policy & Audit Trail Strip (inside card footer, separated by `border-top: 1px solid var(--border-subtle); padding-top: var(--space-4)`):**
    - Inline metadata strip showing `Install Dir`, `Refresh Numbat Hooks` (`ON` / `OFF` badge), and `Last Check`.
    - Compact `<details>` progressive-disclosure disclosure (Apple HIG progressive disclosure) for **Recent Update Audit History** (`Report.history[]` inside `.table-wrap` table: Time, Tool, From -> To, Result badge, Verification SHA/Method).
  - **States & ARIA:** Live status region (`role="status" aria-live="polite"`) announces `"Checking GitHub Releases..."`, `"Verified SHA-256 digest and updated Numbat to vX.Y.Z"`, or error messages without `window.alert()`. Set `aria-busy="true"` on the card while checking/applying and disable action buttons consistently during in-flight operations.

### 7. Audit & Purple-Team Cards

- **Tab 3 Lower Row (`.grid-24`, `span 12` / `span 12` on `>=840px`):**
  - **Tamper & Blind-Spot Audit Log:** Header + concise description + `.table-wrap` table (`Kind`, `Target`, `Detail`). Zero tamper events uses `.empty` state with check-circle icon and concise reassuring message.
  - **Local Novelty Baselines & Privacy Guardrails:** `.kv` summary list (Redaction status, IgnorePaths, ZDR Batch guard) separated by `margin-bottom: var(--space-4)` from `.table-wrap` indicator table (`Type`, `Observed Indicator`, `Hits` right-aligned `.num`).
- **Tab 4 Purple-Team Proof:**
  - Single full-width `.card` (`span 24`) with header row + `Run All 5 Suites Now` primary CTA (`min-height: 36px` desktop / `44px` compact, `aria-busy` spinner state when running).
  - Result summary bar: overall verdict pill (`ALL 5 SUITES PASSED` / `FAILURES DETECTED`) + `Last verified` timestamp (`.num`).
  - `.suite-list`: `display: flex; flex-direction: column; gap: var(--space-3); margin-top: var(--space-4);`.
  - `.suite-card`: `--surface-raised`, `1px solid var(--border-subtle)`, `border-left: 4px solid var(--success)` (or `var(--danger)` for `.fail`), `border-radius: var(--radius-md)`, `padding: var(--space-3) var(--space-4)`, right-aligned duration badge (`.num`, e.g., `12ms`) + `PASS` / `FAIL` badge (never border color alone).

### 8. Buttons

Rename misleading `.icon-btn` class to `.btn` (semantic variant classes below; retain `.icon-btn` only if temporarily migrating JS, then delete). All buttons enforce `type="button"` (unless form submit), `min-height: var(--control-h-md)` (`36px` desktop, `44px` compact/touch), `padding: 0 var(--space-4)`, `border-radius: var(--radius-md)`, `font-size: var(--text-sm)`, `font-weight: var(--fw-semibold)`, `display: inline-flex; align-items: center; justify-content: center; gap: var(--space-2); white-space: nowrap; cursor: pointer;`.

| Variant | Class | Rest Style | Hover / Active | Use Cases |
| --- | --- | --- | --- | --- |
| **Primary** | `.btn.btn-primary` | `bg: var(--accent)`, `color: var(--on-accent)`, `border: 1px solid transparent` | `bg: var(--accent-hover)` (no CSS `filter: brightness()` hacks!) | One dominant action per region: `Run Mode 1 Gate`, `Investigate`, `Run All 5 Suites Now`, `Apply Updates` |
| **Secondary** | `.btn.btn-secondary` | `bg: var(--surface-raised)`, `color: var(--text-primary)`, `border: 1px solid var(--border-control)` | `bg: var(--surface-hover)` / `bg: var(--surface-active)` | `Load Safe Example`, `Add IgnorePath`, `Check Now`, Theme toggle |
| **Destructive (Solid / Soft)** | `.btn.btn-danger` (soft) / `.btn.btn-danger-solid` (irreversible) | Soft: `bg: var(--danger-soft)`, `color: var(--danger-text)`, `border: 1px solid var(--danger-border)`. Solid: `bg: var(--danger-solid)`, `color: var(--on-danger)` | Soft hover: strengthen border to `var(--danger)`. Solid hover: `var(--danger-solid-hover)` | `Confirm True Positive`, Demo attack injection, `Rollback (.prev)` (soft -> confirm solid) |
| **Success (Semantic Confirm)** | `.btn.btn-success` | `bg: var(--success-soft)`, `color: var(--success-text)`, `border: 1px solid var(--success-border)` | Hover: border to `var(--success)` | `Dismiss False Positive`, benign demo injection |
| **Ghost** | `.btn.btn-ghost` | `bg: transparent`, `color: var(--text-secondary)`, `border: 1px solid transparent` | Hover: `bg: var(--surface-hover)`, `color: var(--text-primary)` | Inline utility actions: `Copy SHA`, `Dismiss toast`, `Back to Queue` |
| **Disabled** | `:disabled` / `[aria-disabled="true"]` | `opacity: 0.55`, `cursor: not-allowed`, no hover shift (WCAG exempts inactive controls) | None | In-flight API calls, zero pending updates |

### 9. Badges & Pills

- **Semantic distinction:**
  - `.pill`: Top-level global status indicators (Posture, Agents, Integrity, Guardian spend, Purple, Mode badge). Fully rounded (`--radius-full`), `padding: var(--space-1) var(--space-3)`, `min-height: 24px`, `font-size: var(--text-xs)`, `fw-semibold`, `.num`, `gap: var(--space-1)`.
  - `.badge`: Compact inline tags inside cards, alerts, tables, and timelines (Severity, Verdict, Locked floor, Agent family, Rule ID, MCP server, Citation link). Rounded rectangle (`--radius-sm` `4px` or `--radius-md` `6`? **Strict 4px `--radius-sm`!**), `padding: var(--space-1) var(--space-2)`, `min-height: 24px`, `font-size: var(--text-xs)`, `fw-semibold`, `--font-mono`, `.num`.
- **Required modifier set (fixing missing `.badge.warn`!):**
  - Default (neutral): `bg: var(--surface-raised)`, `border: 1px solid var(--border-subtle)`, `color: var(--text-secondary)`
  - `.accent` / `.info`: `bg: var(--accent-soft)`, `border: 1px solid var(--accent-border)`, `color: var(--accent-text)`
  - `.ok` / `.calm`: `bg: var(--success-soft)`, `border: 1px solid var(--success-border)`, `color: var(--success-text)`
  - `.warn` / `.watch` / `.high`: `bg: var(--warning-soft)`, `border: 1px solid var(--warning-border)`, `color: var(--warning-text)`
  - `.crit` / `.danger`: `bg: var(--danger-soft)`, `border: 1px solid var(--danger-border)`, `color: var(--danger-text)`
  - `.purple`: `bg: var(--purple-soft)`, `border: 1px solid var(--purple-border)`, `color: var(--purple-text)`
- Every interactive badge (e.g., citation `<a>` links) gains `:hover` border darkening and `:focus-visible` outline.

### 10. Inputs, Selects, Textareas & Checkboxes

- `<label for="...">` always explicitly bound, styled `--text-xs`, `fw-semibold`, `--text-secondary`, `margin-bottom: var(--space-1)`.
- `.field input, .field select, .field textarea, .input`:
  - `width: 100%`, `min-height: var(--control-h-md)` (`36px` desktop, `44px` compact/coarse).
  - `background: var(--surface-raised)`, `color: var(--text-primary)`, `border: 1px solid var(--border-control)` (guarantees `>=3.24:1` dark / `>=3.84:1` light WCAG 1.4.11!).
  - `border-radius: var(--radius-md)`, `padding: var(--space-2) var(--space-3)`, `font-size: var(--text-sm)` (`14px` — note on iOS compact `<600px`, bump to `16px` / `1rem` to prevent auto-zoom on focus!).
  - Placeholder color: `var(--text-tertiary)` (`>=4.84:1` contrast, never unreadable gray).
  - Focus: `:focus-visible { outline: 2px solid var(--focus-ring); outline-offset: 2px; border-color: var(--focus-ring); }`.
  - Invalid: `[aria-invalid="true"] { border-color: var(--danger); }` paired with an inline `.field-error` (`--text-xs`, `--danger-text`, `role="alert"`).
  - Textarea: `--font-mono`, `min-height: 96px`, `line-height: var(--lh-sm)`, `resize: vertical`.
- Checkboxes (`#gateWebGround`): Wrap in `<label class="checkbox-label">` with `min-height: 36px` (`44px` compact), `display: inline-flex; align-items: center; gap: var(--space-2); cursor: pointer;` and `input[type="checkbox"] { width: 18px; height: 18px; accent-color: var(--accent); margin: 0; }`.

### 11. Empty, Loading & Error States

- **Empty state (`.state-empty`):** Centered block inside card or pane, `padding: var(--space-8) var(--space-4)`, `display: flex; flex-direction: column; align-items: center; gap: var(--space-2); text-align: center;`, muted icon (`24px`, `--text-tertiary`), concise title (`--text-sm`, `fw-semibold`, `--text-primary`), helper line (`--text-xs`, `--text-secondary`, `max-width: 44ch`), optional recovery CTA (e.g., `"Clear filter"` button when filter yields 0 alerts).
- **Loading state (`.state-loading` / skeleton):**
  - Container carries `aria-busy="true"` and visually hidden `"Loading..."` label in a `role="status"` region.
  - Use calm horizontal `.skeleton` bars (`height: 16px` / `24px`, `border-radius: var(--radius-sm)`, `background: var(--surface-raised)`) with subtle pulse **disabled automatically under `prefers-reduced-motion: reduce`**.
  - On buttons triggering network calls: keep label width stable (`aria-busy="true"`, concise verb e.g. `"Checking..."` / `"Running..."`), disable until completion.
- **Error state (`.state-error` + Global Toast):**
  - **Ban `window.alert()`.** Replace both `alert()` calls with a persistent, dismissible top-right/inline toast banner (`.toast`, `role="alert"`, `--danger-soft`, `1px solid var(--danger-border)`, `--danger-text`, `z-index: var(--z-toast)`, explicit close button `type="button"` — never auto-dismiss errors per [Apple HIG Cognitive Accessibility](https://developer.apple.com/design/human-interface-guidelines/accessibility)).
  - Panel fetch errors (Modes, Agents, Purple, Updater) render `.state-error` with explicit cause and a `Retry` secondary button calling the loader again.

### 12. SSE Live Connection Status

- Container: `<div class="sse-badge" role="status" aria-live="polite" aria-atomic="true">`.
- Three distinct states (color + icon shape + concise text):
  1. **Connected:** filled circle (`--success`) + `"Live SSE · Connected"` (optional subtle tooltip showing `127.0.0.1` loopback).
  2. **Reconnecting:** hollow/half ring or triangle (`--warning`) + `"SSE · Reconnecting..."` (do NOT flash rapidly; gentle opacity pulse disabled under reduced motion).
  3. **Disconnected / Error (e.g., sustained retry):** square/x icon (`--danger`) + `"SSE · Offline"` + inline ghost `Reconnect` button.
- Styling: `--text-xs`, `--text-secondary` (upgrades from failing `--text-3`), `padding: var(--space-1) 0`, `gap: var(--space-2)`, `white-space: nowrap`.

### 13. Demo Live-Injection Ribbon

- `.demo-bar`: `padding: var(--space-2) var(--page-pad)`, `gap: var(--space-2)`, `background: var(--surface-raised)`, `border-bottom: 1px solid var(--border-subtle)`.
- `#demoToast`: `role="status" aria-live="polite"`, `--text-xs`, `--success-text` (or `--danger-text` when `Error:` occurs — currently always green even on error!).

---

## Line-by-Line Audit of Current `internal/cockpit/ui/index.html`

Audited strictly against this unified specification. Line references correspond to the current 1,183-line file.

### A. Quantitative Summary of Violations

| Category | Measured Count | Spec Limit | Severity |
| --- | ---: | ---: | --- |
| Off-4px spacing declarations in `<style>` (L8–268) | **53** | 0 | High |
| Off-4px spacing declarations inline in HTML/JS (L270–1183) | **30** | 0 | High |
| Unique `font-size` values across file | **17** (`11, 11.2, 11.5, 11.6, 11.8, 12, 12.2, 12.3, 12.4, 12.5, 12.6, 12.8, 13, 13.5, 14, 15, 22px`) | 6 (`12, 14, 16, 20, 24, 28px`) | High |
| Unique `border-radius` values | **7** (`4, 5, 6, 8, 10, 999px, 50%`) | 4 (`4, 8, 12, 9999px`) | Medium |
| Inline `style=` attributes | **59** across 58 lines | 0 (except dynamic data widths like `width:${pct}%`) | High |
| Hardcoded color literals outside `:root`/light | **2** (L91 `#05131c`, L185 `rgba(248,113,113,0.35)`) | 0 | Medium |
| Undefined CSS classes used in markup/JS | **1** (L792 `.badge.warn`) | 0 | High |
| `:focus` / `:focus-visible` rules | **0** | All interactive controls | Critical |
| `@media (prefers-reduced-motion: reduce)` | **0** | Required | High |
| `aria-*` attributes | **0** | Tabs, live regions, progressbars, pressed states, labels | Critical |
| `role=` attributes | **1** (`role="tablist"` L297 — incomplete without `tab`/`tabpanel`) | Complete WAI-ARIA landmarks & widgets | Critical |
| `<h1>` elements | **0** | Exactly 1 | High |
| `tabular-nums` declarations | **0** | Required on all numeric UI | Medium |
| Responsive `@media` breakpoints | **1** (`max-width: 920px`, L263) | 5 Material 3 breakpoints | High |
| `window.alert()` calls | **2** (L895, L1124) | 0 | High |

### B. Verified WCAG 2.2 Contrast Failures in Current File

Measured using exact sRGB relative luminance (`alpha`-composited over actual card backgrounds):

#### Dark Theme (Current `:root`, L9–33)

- **`--text-3` (`#6f7b91`):** **4.28:1** on `--surface` (`#12151c`), **3.99:1** on `--surface-2` (`#181c26`), **3.67:1** on `--surface-hover` (`#1e2330`). **FAILS AA 4.5:1 on every card and raised surface** (passes barely at 4.55:1 only on `--bg`). Affects KPI labels (L139), table headers (L252), SSE badge (L124), alert timestamps (L644), session IDs (L827), empty states (L261), timeline timestamps (L747), and API helper copy (L790, L804).
- **`--border` (`#252b39`) & `--border-strong` (`#343d52`):** **1.20–1.79:1** across all surfaces. **FAILS WCAG 2.2 SC 1.4.11 (3:1)** on inputs, selects, textareas, `.icon-btn`, and `.chip-btn` boundaries.

#### Light Theme (Current `[data-theme="light"]`, L34–54)

- **`--text-3` (`#768399`):** **3.83:1** on `#fff`, **3.58:1** on `#f6f7f9`, **3.42:1** on `#f0f2f6`, **3.21:1** on `#e7ebf2`. **FAILS AA 4.5:1 everywhere.**
- **`--amber` (`#d97706`):** **3.19:1** on `#fff`, **2.97:1** on `#f6f7f9`, **2.80:1** on `--amber-soft`/`#fff`, **2.52:1** on `--amber-soft`/`#f0f2f6`. **FAILS even 3:1 large-text / non-text contrast** on Watch/High/Redacted badges!
- **`--green` (`#059669`):** **3.77:1** on `#fff`, **3.34:1** on `--green-soft`/`#fff`, **3.00:1** on `--green-soft`/`#f0f2f6`. **FAILS AA 4.5:1 everywhere.**
- **`--accent` (`#0284c7`):** **4.10:1** on `#fff`, **3.82:1** on `#f6f7f9`, **3.61:1** on `--accent-soft`/`#fff`, **3.24:1** on `--accent-soft`/`#f0f2f6`. **FAILS AA 4.5:1 everywhere.**
- **`--red` (`#dc2626`):** **4.31:1** on `#f0f2f6`, **4.14:1** on `--red-soft`/`#fff`, **3.71:1** on `--red-soft`/`#f0f2f6`. **FAILS AA 4.5:1 on tinted banners and badges.**
- **`--purple` (`#7c3aed`):** **4.41:1** on `--purple-soft`/`#f0f2f6`. **Marginally FAILS AA 4.5:1.**
- **`.icon-btn.primary` hardcoded `#05131c` (L91):** `#05131c` on light `#0284c7` is only **4.59:1** (barely AA) and `#ffffff` on `#0284c7` fails at **4.10:1**. Must replace with theme token `--on-accent` paired with darkened light `--accent: #0369a1` (**5.93:1**).
- **`--border` / `--border-strong` (`#dde2eb` / `#c4cddb`):** **1.09–1.60:1**. **FAILS WCAG 2.2 SC 1.4.11 (3:1).**

### C. Complete Off-Grid Spacing Audit

**All 53 off-4px declarations in `<style>` (lines 8–268):**
- L63 `.topbar`: `padding: 10px 20px` -> `var(--space-3) var(--page-pad)`
- L73 `.pill`: `gap: 6px` -> `var(--space-1)`
- L74 `.pill`: `padding: 3px 9px` -> `var(--space-1) var(--space-3)`
- L87 `.icon-btn`: `padding: 5px 10px` -> `0 var(--space-4)` with `min-height: var(--control-h-md)`
- L114 `.tab`: `padding: 10px 14px` -> `0 var(--space-4)` with `min-height: 44px`
- L115 `.tab`: `gap: 7px` -> `var(--space-2)`
- L120 `.tab-count`: `padding: 1px 6px` -> `0 var(--space-2)` with `min-height: 20px`
- L124 `.sse-badge`: `gap: 6px; padding: 6px 0` -> `var(--space-2)`; `var(--space-1) 0`
- L129 `.main`: `padding: 18px 20px 36px` -> `var(--space-6) var(--page-pad) var(--space-12)`
- L137 `.card`: `padding: 14px 16px` -> `var(--space-4)` compact / `var(--space-6)` desktop
- L141 `.kpi-sub`: `margin-top: 3px` -> `gap: var(--space-1)` on parent
- L145 `.feed-header`: `margin-bottom: 10px` -> `var(--space-3)`
- L147 `.filter-row`: `gap: 5px` -> `var(--space-2)`
- L150 `.chip-btn`: `padding: 3px 9px` -> `0 var(--space-3)` with `min-height: var(--control-h-md)`
- L154 `.alert-list`: `gap: 9px` -> `var(--space-3)`
- L157 `.alert-item`: `padding: 12px 13px` -> `var(--space-3) var(--space-4)`
- L167 `.alert-row-top`: `gap: 6px; margin-bottom: 5px` -> `var(--space-2)`; `var(--space-1)`
- L168 `.alert-reason`: `margin: 4px 0 7px` -> `var(--space-1) 0 var(--space-2)`
- L169 `.badges`: `gap: 5px` -> `var(--space-2)`
- L171 `.badge`: `padding: 2px 7px` -> `var(--space-1) var(--space-2)`
- L182 `.inspector`: `gap: 14px` -> `var(--space-4)`
- L184 `.inspector-banner`: `padding: 11px 14px` -> `var(--space-3) var(--space-4)`
- L189 `.intent-box`: `padding: 9px 12px` -> `var(--space-3) var(--space-4)`
- L191 `.lens-grid`: `gap: 9px` -> `var(--space-3)`
- L192 `.lens-card`: `padding: 9px 11px` -> `var(--space-3)`
- L194 `.bar-track`: `margin-top: 6px` -> `var(--space-2)`
- L203 `.triage-box h4`: `margin: 0 0 6px; gap: 6px` -> `0 0 var(--space-2)`; `var(--space-2)`
- L204 `.triage-box p`: `margin: 0 0 7px` -> `0 0 var(--space-2)`
- L207 `.feedback-bar`: `gap: 7px` -> `var(--space-2)`
- L210 `.feedback-input`: `padding: 6px 10px` -> `var(--space-2) var(--space-3)`
- L214 `.timeline`: `gap: 7px` -> `var(--space-2)`
- L217 `.tl-item`: `padding: 8px 11px` -> `var(--space-3)`
- L219 `.tl-head`: `margin-bottom: 3px` -> `var(--space-1)`
- L222 `.redacted-tok`: `padding: 0 5px` -> `0 var(--space-1)`
- L227 `.two-grid`: `gap: 14px` -> `var(--grid-gutter)`
- L228 `.mode-card h3`: `margin: 0 0 6px` -> `0 0 var(--space-2)`
- L229 `.kv`: `padding: 5px 0; gap: 14px` -> `var(--space-2) 0`; `var(--space-4)`
- L234 `.gate-form`: `gap: 9px; margin-top: 10px` -> `var(--space-3)`; `var(--space-3)`
- L235 `.gate-row`: `gap: 9px` -> `var(--space-3)`
- L239 `.field input/select/textarea`: `padding: 7px 10px` -> `var(--space-2) var(--space-3)`
- L244 `.agent-grid`: `gap: 10px; margin-top: 10px` -> `var(--space-3)`; `var(--space-3)`
- L245 `.agent-card`: `padding: 10px 12px` -> `var(--space-3) var(--space-4)`
- L251 `th, td`: `padding: 7px 9px` -> `var(--space-2) var(--space-3)` (`td`: `var(--space-3)`)
- L254 `.suite-list`: `gap: 10px` -> `var(--space-3)`
- L257 `.suite-card`: `padding: 11px 14px` -> `var(--space-3) var(--space-4)`
- L266 `@media (max-width: 920px)`: `padding-left/right: 14px` -> driven by `--page-pad` token (`16px` compact/medium, `24px` expanded/large, `32px` extra-large).

**All 30 off-4px inline declarations (lines 292–1105):**
- L292 `gap:6px`, L335 `margin-top:14px`, L370 `gap:6px`, L373 `gap:6px`, L394 `margin:3px 0 0`, L400 `margin-top:14px`, L403 `margin:3px 0 6px`, L408 `margin-bottom:10px`, L420 `margin:3px 0 0`, L424 `margin-top:10px`, L639 `gap:5px`, L696 `margin-top:3px`, L718 `margin-bottom:9px`, L740 `gap:5px`, L765 `margin-top:10px; padding:11px 12px`, L766 `gap:6px; margin-bottom:7px`, L775 `margin-top:9px`, L776 `margin-bottom:5px`, L777 `gap:6px`, L790 `margin-top:2px`, L804 `margin-top:6px`, L819 `gap:6px`, L835 `margin-top:14px`, L841 `gap:5px`, L1002 `margin-top:6px`, L1004 `margin-left:6px`, L1103 `margin-top:2px`, L1105 `gap:6px`.
- **Action:** Replace all 59 inline `style=` attributes with reusable semantic utility/component classes (`.stack`, `.row`, `.mt-3`, `.mt-4`, `.card-subtitle`, `.intel-result`, `.alert-badges-row`, `.suite-meta`, etc.).

### D. Page-by-Page & Component-by-Component Audit

#### Global Chrome (Topbar L272–288, Demo Bar L290–294, Nav Tabs L296–307)
- **Accessibility:** No skip link; `<div class="brand">` has no `<h1>` (zero `<h1>`s on page); `.topbar` and `<nav>` lack `aria-label`; `#themeBtn` has no `aria-label` or `prefers-color-scheme`/`localStorage` support; `.tabs` declares `role="tablist"` without `role="tab"`, `id`, `aria-selected`, `aria-controls`, roving `tabindex`, or arrow-key navigation; `.sse-badge` lacks `role="status" aria-live="polite"`; `#demoToast` lacks `role="status" aria-live="polite"`.
- **Visual/Contrast:** `#postureReason` (L279) uses inline `12.4px`; `.sse-badge` uses `--text-3` (**3.99–4.28:1** dark, **3.21–3.83:1** light); `.brand-dot` and `.sse-dot` convey status via color only; `.demo-toast` (L104) stays `--green` even when showing `"Error: ..."` (L605)!
- **Targets & Sticky Overlap:** `.icon-btn` renders at ~30px height (below 36px/44px target); `.topbar` and `.nav-wrap` are two independent `position: sticky` elements (`top: 0` on `.topbar` only, so `.nav-wrap` scrolls away instead of staying unified or collides if both stick without dynamic offset).
- **Keyboard Bug (L1170–1177):** `if (e.key === "r") refreshCore();` intercepts `Cmd+R` / `Ctrl+R` and ignores `contentEditable`. Guard with `if (e.metaKey || e.ctrlKey || e.altKey || e.target.isContentEditable) return;`.

#### Tab 1: Triage Queue (`#panel-triage`, L311–330 & JS L547–901)
- **KPI Strip (L312, L551–572):** Uses `repeat(auto-fit, minmax(190px, 1fr))` instead of 24-col grid (can produce awkward 3+1 orphan row between 600–830px); `.kpi-val` is `22px` without `tabular-nums`; inline `style="color:..."` mixes red/green with raw integer without icon/text qualifier; `.kpi-label` fails dark/light contrast via `--text-3`.
- **Filter Row (L317–322):** `.chip-btn` renders at ~**25.25px** tall (barely over 24px AA minimum, far under 36px desktop / 44px touch); lacks `role="group" aria-label="Filter alerts"` and `aria-pressed`.
- **Alert Queue (L324, L620–655):** `<div class="alert-item ...">` is **not keyboard-accessible** (no `<button>`, no `tabindex`, no Enter/Space, no `aria-current`); `.alert-item.dismissed` uses `opacity: 0.58` degrading contrast below AA; timestamps/scores use `--text-3` without `tabular-nums`; L639 inline `gap:5px`; `12.8px`, `11.5px`, `11px` violate type scale.
- **Inspector Pane (L326–328, L672–901):**
  - `.inspector-banner` (L185) hardcodes `rgba(248,113,113,0.35)` (doesn't adapt to light theme) and lacks `role="alert"`.
  - `.intent-box` (L695) uses inline `11px` text (`--text-3`/accent); `.lens-head` uses `11.8px` without `tabular-nums`; `.bar-track` (L681) has **no `role="progressbar"` or `aria-valuenow`**.
  - `.triage-box` (L705) uses `<h4>` directly under `<h3>` (L718) — okay structurally *only* when `<h2>` exists above (`<h2>` L826 is fine, keep inspector card titles `<h3>` and sub-cards `<h4>`, fixing Tab 2/3/4 too).
  - **Threat Intel / Web-Grounded Investigation (L764–812):**
    - **BUG (L792):** references undefined CSS class `.badge.warn` when `apiCfg` is false (renders as plain neutral gray instead of warning badge!).
    - Inline `style` box on L765 uses off-scale `border-radius: 8px; padding: 11px 12px; margin-top: 10px` (also `12.3px` on L807, `12.6px` on L773, `11.8px` on L790/804, `11px` on L776).
    - Citation links `<a class="badge accent">` (L778) render at ~**22.5px height** — **FAILS WCAG 2.2 SC 2.5.8 (24×24px minimum target size)!**
    - `#invStatus` lacks `role="status" aria-live="polite"`.
    - `invQuestion` `<input>` (L801) and `invEffort` `<select>` (L796) lack `<label>` / `aria-label`!
  - **Feedback Bar (L835–840):** `#fbNote` input lacks `<label>` / `aria-label`; L895 uses **`window.alert()`** on error!
  - **Timeline (L727–756):** Missing `tabular-nums` on timestamps; `11px` and `11.6px` below `12px` floor.
  - **Responsive failure (`600–920px` and `<600px`):** Only collapses `.split` at `920px` — between `921–1020px`, `430px` list squeezes inspector down to ~`440px`! No compact drawer + Back button.

#### Tab 2: 4 Modes & Gate (`#panel-modes`, L333–386 & JS L903–1015)
- **Layout:** `.two-grid` uses `minmax(320px, 1fr)` (causes horizontal overflow under `348px` wide viewports) instead of `.grid-24` (`span 24` / `span 12`).
- **Heading Hierarchy:** `<h3>` in `modesGrid` (L925–947) has no preceding `<h2>` inside `#panel-modes` (skips from global chrome to `<h3>`). Add visually subtle or `sr-only` `<h2>Protection Modes Overview</h2>`.
- **Form Accessibility & Targets:** `#gateWebGround` checkbox (L371) renders at ~13px inside an ~18.6px label (**FAILS WCAG 2.2 SC 2.5.8 24×24px target**). Inputs/selects lack `36px`/`44px` height, `>=3:1` control borders, and `:focus-visible` rings. `#gateResult` (L378) lacks `aria-live="polite"`.
- **Table (L957–970):** Gate Decisions table lacks `.table-wrap` (`overflow-x: auto`), `<caption>`, and `<th scope="col">`; numeric probability column lacks `.num` and right alignment.
- **Error State (L908):** Fetch error renders plain `.empty` text with no `.state-error` styling or `Retry` button.

#### Tab 3: Agents & Integrity (`#panel-agents`, L389–412 & JS L1017–1075)
- **Agent Grid (L398, L1030–1039):** Uses `minmax(225px, 1fr)` instead of `.grid-24` (`span 24` / `span 12` / `span 8` / `span 6`), causing ragged orphan rows (e.g., 5+5+2 or 3+3+3+3 unpredictably depending on pixel width). Installed status uses green border only plus `ACTIVE` badge (good badge, strengthen left bar to 4px).
- **Missing Auto-Updater Slot:** No Sensor & Toolchain Auto-Updater card yet (being wired by `/root` against `internal/updater.Report`). Reserve full-width `span 24` directly between the Agent Coverage card and the 2-column Audit/Privacy row using the exact specification in Section 6 above.
- **Tables (L1043–1052, L1064–1073):** Both Tamper Audit Log and Indicators tables lack `.table-wrap` (`overflow-x: auto` — long indicator values & paths break mobile layout!), `<caption>`, `<th scope="col">`, and `.num` right-alignment on `Hits`.
- **Error State (L1022):** Plain `.empty` message without `.state-error` or `Retry`.

#### Tab 4: Purple-Team Proof (`#panel-purple`, L415–426 & JS L1077–1129)
- **CTA & Feedback:** `#runPurpleBtn` (L422) lacks `aria-busy` and minimum height (`36px`/`44px`); L1124 uses **`window.alert()`** on run failure instead of inline `.toast` (`role="alert"`).
- **Suite Cards (L1099–1110):** Uses `3px` border-left (off-4px; snap to `4px`), `11px`/`12.4px` inline font sizes, missing `tabular-nums` on `${su.duration_ms}ms`, and uses plain `.empty` on fetch error (L1082).

---

## Step-by-Step Refactoring Plan for `/root`

Apply in this exact order once the `internal/updater` backend & UI wiring lands in `index.html`:

1. **Replace `<style>` tokens & base reset (L8–57):** Drop in the verified `:root` + `[data-theme="light"]` token block, `html { font-size: 100%; }`, `:focus-visible`, `.skip-link`, `.sr-only`, `.num`, `prefers-reduced-motion`, and Material 3 `@media (min-width: 600px|840px|1200px|1600px)` + `@media (pointer: coarse)` blocks. Remove old duplicate tokens after updating class rules.
2. **Add `.grid-24` & `.span-*` layout utilities:**
   ```css
   .grid-24 { display: grid; grid-template-columns: repeat(24, minmax(0, 1fr)); gap: var(--grid-gutter); }
   .col-24 { grid-column: span 24; min-width: 0; }
   .kpi-item { grid-column: span 24; }
   .half { grid-column: span 24; }
   .triage-list-col, .triage-detail-col { grid-column: span 24; min-width: 0; }
   .agent-item { grid-column: span 24; }
   @media (min-width: 600px) {
     .kpi-item, .agent-item { grid-column: span 12; }
   }
   @media (min-width: 840px) {
     .half { grid-column: span 12; }
     .agent-item { grid-column: span 8; }
     .triage-list-col { grid-column: span 10; }
     .triage-detail-col { grid-column: span 14; }
   }
   @media (min-width: 1200px) {
     .kpi-item, .agent-item { grid-column: span 6; }
     .triage-list-col { grid-column: span 9; }
     .triage-detail-col { grid-column: span 15; }
   }
   @media (min-width: 1600px) {
     .triage-list-col { grid-column: span 8; }
     .triage-detail-col { grid-column: span 16; }
   }
   ```
3. **Unify sticky chrome & semantic HTML landmarks:** Add `.skip-link`, wrap `.topbar` + `.demo-bar` + `.nav-wrap` in `<div class="app-chrome">` (single sticky container updating `--sticky-offset`), promote `Nightjar` to `<h1 class="brand">`, add `aria-label` to `<header>`/`<nav>`, wire complete `role="tab"` + `role="tabpanel"` + `aria-selected` + `aria-controls` + `aria-labelledby` + roving `tabindex` + `ArrowLeft`/`ArrowRight`/`Home`/`End` handlers, add `hidden` toggling in `setTab()`, and add `<h2>` section header (visible or `.sr-only`) to `#panel-modes`.
4. **Upgrade buttons, badges, pills, inputs & missing `.badge.warn`:** Standardize `.btn` variants (replacing `.icon-btn` and `filter: brightness()`), add `.badge.warn` (fixing L792), enforce `min-height: var(--control-h-md)` (`36px` desktop / `44px` compact & coarse), `min-height: 24px` on clickable citation badges, `>=3:1` `--border-control` on all form controls, `16px` input font-size below `600px`, and `checkbox-label` target sizing (`min-height: 36px`).
5. **Refactor Triage Queue & Compact Drawer:** Convert `<div class="alert-item">` to `<button type="button" class="alert-item">` inside `<ul>/<li>`, replace `opacity: 0.58` on `.dismissed` with muted surface + `DISMISSED` badge, add `role="progressbar"` + `aria-valuenow` to Guardian lenses, add `aria-label` to `#invEffort`, `#invQuestion`, and `#fbNote`, add compact `<600px` slide-over drawer with `Back to Queue` button + `Escape` handling, and strip all 59 inline `style=` attributes into classes.
6. **Style Sensor & Toolchain Auto-Updater Card (Tab 3):** Render inside `.card.col-24` using `.grid-24` (`span 12` Numbat / `span 12` Gleaner on `>=840px`), semantic status badges (`up_to_date` / `update_available` / `not_installed` / `error`), `.num` version/SHA rows, copy-SHA ghost button, `<details>` disclosure for `history[]` table inside `.table-wrap`, and `role="status"` live region.
7. **Wrap all tables & replace `window.alert()`:** Wrap Gate History, Tamper Audit, Indicators, and Updater History tables in `<div class="table-wrap" tabindex="0" role="region" aria-label="...">` with `<caption class="sr-only">` and `<th scope="col">`. Add `#toastRegion` (`role="alert"`, dismissible, zero auto-dismiss on errors) replacing L895 & L1124 `alert()` calls; add `.state-error` + `Retry` button to `loadModes`/`loadAgents`/`loadPurple`/updater catch blocks.
8. **Fix theme init, SSE live state & keybinding guard:** Read `localStorage.getItem("nightjar-theme")` falling back to `window.matchMedia("(prefers-color-scheme: light)")`, persist toggles, update `#themeBtn` `aria-label`, add `role="status" aria-live="polite"` + shape icon to `.sse-badge` and `#demoToast` (switching `#demoToast` to `--danger-text` on error!), and guard `keydown` L1170 with `if (e.metaKey || e.ctrlKey || e.altKey || e.target.isContentEditable) return;`.
9. **Verification checklist before closing:**
   - Zero matches for off-4px spacing regex across `<style>` and inline styles (except `1px`/`2px` borders/outlines).
   - Zero `font-size` values outside `var(--text-xs|--text-sm|--text-md|--text-lg|--text-xl|--text-2xl)`.
   - Zero `window.alert(` calls; zero undefined CSS classes (`.badge.warn` resolves).
   - Test keyboard-only flow (Skip link -> Tab bar Arrow keys -> Filter chips -> Alert `<button>` -> Compact drawer Back/`Escape` -> Form controls -> Toast close) and verify visible `2px` focus ring everywhere.
   - Visually inspect Dark + Light modes at `375px` (compact), `768px` (medium), `1024px` (expanded), `1440px` (large), and `1920px` (extra-large) plus `200%` browser zoom with zero horizontal overflow or clipped labels.
