# ThreatChronicle design system

**Status:** Implemented in the React local application  
**Updated:** 15 December 2026 (Premium frontend milestone)

## Design principles

The full-stack refinement uses compact, type-led page introductions. The briefing retains its fieldplate. Investigation artwork varies by case category, and news retains a distinct editorial lead. The Explorer puts search before its overview and collapses the charts by default on narrow screens. The timeline now leads with date-basis controls and history entries, with coverage after the chronology. The graph gives evidence and expansion controls room below a wider interactive diagram.

ThreatChronicle uses an editorial research layout: clear evidence hierarchy, compact source metadata, readable long-form case files, and restrained motion. The interface borrows no product-specific templates. It is not a threat-monitoring console and does not invent telemetry or analysis.

## Brand and design tokens

The canonical tokens are defined in `apps/web/src/styles/site.css`.

`apps/web/src/styles/research.css` extends those tokens with a publication palette and layout rules. The fieldplate uses a deep green surface, paper and copper. Light mode retains pale paper, dark green text and an adjusted copper accent. Dark mode keeps graphite panels and brighter teal focus and status colors. The main layouts use aligned rules, asymmetric columns, a compact metadata scale and larger Source Serif 4 headings. IBM Plex Mono is reserved for technical identifiers and dates.

- `ResearchHeader` provides the editorial masthead. `CoverArt` and the fieldplate are decorative and carry no evidence. News and investigation grids give the lead more space. The briefing limits its case and CVE previews and links to the full archives.
- `RecordContext` supplies a bounded published-case search and CVE input for the research workspaces. Form labels, source states, errors and retries reuse the existing primitives. The Explorer uses Radix Dialog for advanced filters and retains the keyboard-accessible result table and list.
- The optional research destinations live in the masthead menu and command palette. The palette searches CVEs, published cases and news across the existing archive endpoints. Saved Research uses the previous browser storage and keeps the existing URL alias.
- The chart canvas has an accessible description and nearby exact counts or buttons. The Threat DNA diagram provides native keyboard-selectable nodes and a scrollable viewport, with no continuously animated graph simulation.

See [the integration matrix](FRONTEND_BACKEND_INTEGRATION.md), [artwork provenance](GRAPHICAL_ASSET_PROVENANCE.md) and [milestone results](PREMIUM_FRONTEND.md).

| Token | Value |
|---|---|
| Obsidian background | `#101418` |
| Graphite surface | `#161E22` |
| Editorial ivory (primary text) | `#F5F4EF` |
| Intelligence teal (accent) | `#53D6BE` |
| Secondary text | `#B2BEC2` |
| Border | `#36434A` |
| Slate | `#65758B` |
| Critical severity | `#F87171` |
| Warning | `#D97706` |

The Premium UI Phase 1 values above are the canonical dark theme. The light theme keeps the same semantic variables with adjusted contrast (`--bg`, `--panel`, `--ink`, `--soft`, `--line`, `--accent`, `--link`, and severity text colors). Components consume semantic variables rather than embedding theme colors.

Typography uses locally bundled open-license fonts:

- Interface and body: Inter Variable, 16px base.
- Editorial headings and article text: Source Serif 4 Variable; article copy is 18px with generous leading.
- CVE identifiers, metadata, and labels: IBM Plex Mono.

Spacing uses `--space-1` through `--space-8` (0.25rem to 4.5rem) with responsive section spacing. The main content width is 1280px with a responsive gutter; `PageContainer` adds optional wide (1440px) and narrow (820px) reading widths. Borders use deliberately small radii (2px, 4px, 5px, and a 6px card radius); `--shadow-menu` and `--shadow-card` are reserved for overlays and elevated editorial cards. The primary navigation switches to a compact menu at 1280px so the five readable labels do not wrap or clip; other tablet and mobile layout breakpoints are 900px and 740px.

The public primary navigation is Home, Vulnerabilities, Cyberattacks, Cybersecurity News, Chronicle AI, and Saved Research. Data Sources and Methodology remain secondary footer links. Search, Ctrl+K/Cmd+K, and theme switching stay in the header at compact widths.

Motion tokens are `--motion-fast: 120ms`, `--motion-standard: 180ms`, and `--ease-standard`. Reusable Motion presets live in `apps/web/src/lib/motion.ts`: fade-in, staggered entrances, hover lift, navigation indicator transitions, expandable panel variants, and skeleton fades. Presets collapse to zero duration when `useReducedMotion` reports a preference, and the CSS layer also reduces native transitions and shimmers. Motion for React is used for route changes, palette/dialog entry, card entrances, navigation state, expandable evidence, reading progress, and button press feedback. Transform and opacity are preferred. Decorative effects are bounded rather than ambient: the homepage spotlight plays once on mount and the editorial card glow follows the pointer only while hovered or focused, and both are removed under `prefers-reduced-motion`.

## Styling and components

Tailwind CSS v4 is imported by the site stylesheet and is used selectively for layout utilities and reusable component classes. The custom stylesheet remains responsible for semantic theme tokens, editorial typography, page composition, responsive rules, focus states, and chart/dialog details. Tailwind is not used to replace working specialized CSS.

### Daily Briefing homepage

- The freshness band, compact serif heading and search lead into a 60/40 editorial layout. The investigation and related case files occupy the lead column. Publisher headlines and the CVE watch occupy the rail. Below 861px the columns stack in reading order, with jump links available next to search.
- The typographic lead cover uses the published investigation title, category and documented occurrence. Its gradient and line pattern are decorative. The page fetches evidence for the lead from its published detail endpoint and shares the case page’s IndexedDB bookmark collection.
- News publication dates and archive retrieval dates have distinct labels. Items last retrieved more than 24 hours ago are marked archived. The vulnerability watch uses the shared card and preserves the CVSS, EPSS and local CISA KEV fields.
- `IntelligenceSummary` displays four API-backed counts. Its values enter with a staggered opacity and lift transition on data arrival or change, with separate loading and unavailable text. The Bento grid gives the first category in each record group a wider card and uses the existing card links.
- The heading and Spotlight play once on mount. Loaded cards and Bento cells reuse the shared entrance preset. The investigation keeps the existing pointer glow and hover lift. Reduced motion removes these transitions while keeping the final values and all controls present.

`apps/web/src/components/ui.tsx` provides ThreatChronicle-styled foundations:

- `PageContainer` limits content width with responsive gutters.
- `SectionHeading` standardises section kickers, serif headings and trailing actions.
- `EditorialCard` renders attributed headlines and investigations with a row or card treatment.
- `ArticleCard` renders news and saved-article headlines with publisher, publication date, categories and an optional trailing action; missing publishers or dates stay labelled unavailable.
- `VulnerabilityCard` renders a vulnerability summary from the record only (identifier, severity, description excerpt, CVSS, EPSS, local KEV membership, published/modified dates).
- `SeverityBadge`, `SourceStatus` and `CategoryCard` present severity, freshness and taxonomy without inventing values.
- `LoadingSkeleton`, `EmptyState` and `ErrorState` standardise loading, empty and failure presentation. `LoadingSkeleton` renders the shadcn/ui `Skeleton` primitive (`apps/web/src/components/ui/skeleton.tsx`), styled from the shared tokens and announced through one polite status.
- `Button` uses class-variance-authority and Radix Slot for variants and `asChild`, and adds reduced-motion-aware hover/tap feedback through Motion when rendered as a native button.
- `AnimatedDetails` and `ReadingProgress` use Motion while respecting reduced motion. `ReadingProgress` delegates to `ScrollProgress`, which keeps the existing `role="progressbar"` contract.
- `cn` composes conditional classes with clsx and resolves Tailwind conflicts with tailwind-merge.
- `Loading`, `Failure`, `Heading`, `Badge` and `Freshness` remain as compatibility aliases over the new foundations.
- The global command palette uses cmdk with Radix Dialog; its dialog title and search field have distinct accessible names.

`apps/web/src/components/Tooltip.tsx` wraps Radix Tooltip for supplementary control labels. Triggers keep their own accessible names and focus rings; tooltips never carry unique information. `apps/web/src/components/DropdownMenu.tsx` wraps Radix DropdownMenu as `NavigationMenu`, the labelled secondary-destination menu in the masthead.

`apps/web/src/components/Spotlight.tsx` is an adaptation of the free Aceternity UI Spotlight component: an inert SVG gradient that plays once behind the homepage introduction. The card glow uses the same free card-hover technique through Motion values. No Aceternity Pro component or asset is used; the free components are offered for any React project under the terms published on `ui.aceternity.com`, while Aceternity Pro is governed by its separate licence. Radix packages are MIT-licensed. All additions are client-side; no paid service, account, key or metered API is involved.

`apps/web/src/components/BentoGrid.tsx`, `BlurFade.tsx`, `ScrollProgress.tsx`, `TextEffect.tsx` and `TextShimmer.tsx` adapt five free components without importing their default styles or colours: the Aceternity UI Bento Grid arranges the real homepage category cards; the Magic UI Blur Fade reveals the real `/categories` cards on entry; the Magic UI Scroll Progress drives the reading-mode bar from `useScroll` and bypasses its spring under reduced motion; the Motion Primitives Text Effect reveals the homepage heading per word while exposing one accessible name; and the Magic UI Text Shimmer marks the pending loading label and a genuine `syncing` status. Magic UI and Motion Primitives are MIT-licensed; the Aceternity components are the free versions and no Pro asset, account or paid service is used. The heading, shimmer and entrance effects render as plain content under `prefers-reduced-motion`.

- `apps/web/src/components/ResponsiveNavigation.tsx` owns the masthead, primary links, global search trigger, theme switch, secondary-destination menu and compact menu. Active destinations use `aria-current` plus an animated accent indicator. These are customized primitives, not an unmodified shadcn/ui theme or generated site template.
- The theme is applied by the same-origin `theme.js` before first paint. `main.tsx` keeps `meta[name="theme-color"]` in sync.

## Data visualizations

Apache ECharts is dynamically loaded through small React wrappers. Vite separates the selected ECharts runtime from zrender; chart modules are not included in the initial entry file. Only bar/line chart types, Canvas rendering, grid, tooltip, legend, and ARIA components are registered.

Charts may only consume validated API responses:

- The homepage trend and severity distribution use `/api/overview`.
- Annual local archive, CVSS, EPSS, and KEV counts use the same coverage response.
- Severity bars navigate to the corresponding working Explorer filter.

Every chart has a textual description and the coverage chart has an exact-count table alternative. Empty trend data produces an honest unavailable state. The annual chart orders years chronologically while the exact-count table retains API order; zero and unavailable are not conflated.

## Accessibility and responsive behavior

- The shell provides a skip link, semantic landmarks, breadcrumb, focus-visible outlines, and an accessible compact-navigation button with `aria-expanded` and `aria-controls`. Active route links are visually distinguished and marked with `aria-current`. The compact menu closes on route selection, on Escape (returning focus to its toggle) and after navigation.
- Header controls (search, theme switch, secondary menu, compact menu) have accessible names and supplementary Radix tooltips. The secondary-destination menu is a labelled Radix menu: arrow keys move between items, Escape closes it and returns focus to its trigger.
- Ctrl+K / Cmd+K opens the palette. Search is debounced, starts only for an open palette and at least two characters, uses cancellable/cached TanStack Query requests, and returns real API records.
- The palette's search input, result list, and close control have accessible names and keyboard behavior from cmdk/Radix.
- Chart descriptions and parallel data text are available to assistive technology; the chart itself is not the only representation of coverage.
- Mobile navigation and charts are verified at a 390px viewport; the masthead is additionally verified at 1176px, 360px and 320px with no-horizontal-overflow assertions. The fixture suite asserts that the secondary menu is keyboard-dismissable, that a tooltip appears on hover, that the Home heading keeps its accessible name while its per-word reveal is hidden under reduced motion, that the Bento grid exposes six real category cards, that the Blur Fade settles at full opacity, and that `prefers-reduced-motion` disables the spotlight animation and card glow. E2E screenshots cover desktop/mobile views. Reduced-motion behavior is implemented but has not received a dedicated assistive-technology audit.

## Data presentation constraints

The UI labels local archive counts as local coverage, not global vulnerability totals. Missing CVSS or EPSS is shown as unavailable. Source records, dates, and references remain attributed. The browser-local library is disclosed as local storage; it does not imply cloud synchronization. Published incident investigations and metadata-only news are separate. Optional AI research is not a primary-navigation destination, remains disabled by default, and has not produced a verified live model response.
