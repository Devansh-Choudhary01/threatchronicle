# Premium frontend milestone

This report records the earlier frontend baseline. The subsequent archive contracts, conversation workspace, dossiers and visual refinements are in the [full-stack completion report](FULL_STACK_COMPLETION.md).

## Implementation checklist

- [x] A. Audit routes, existing capabilities and API contracts.
- [x] B. Attempt all three Figma frames and document reference access.
- [x] C. Establish shared design foundations and illustration.
- [x] D. Unify shell, navigation and search destinations.
- [x] E. Refine Home, Explorer and CVE details.
- [x] F. Refine publication archive, case files and news.
- [x] G. Add Chronicle AI workspace and refine Saved Research.
- [x] H. Implement evidence graph, timeline and PDF Studio.
- [x] I. Review responsive layouts and screenshots.
- [x] J. Run build, unit and isolated browser verification.

The connected Figma session opened, but every supplied frame returned the Starter plan call limit for editable context and screenshots. No edits were made. The Phase 2A homepage screenshots already in the repository are historical comparisons. The CSS and SVG implementation uses original artwork.

## Art direction

- Nautilus informed the ordering of research totals, severity distribution and rows. The Explorer uses independent archive-wide aggregates paired with paged results. [Nautilus](https://nautilus-radar.com/)
- Zac Ioannidis informed the publication hierarchy and the relationship between a large cover and short metadata lines. [Selected Works](https://portfolio.izac.us/)
- Swiss editorial grids informed the asymmetric columns, visual rules and use of whitespace. [Swiss Style](https://www.aboutswitzerland.eda.admin.ch/en/swiss-style-forever-the-story-of-a-graphic-design-tradition)
- MAESTRO informed the record selection, question and source arrangement. Chronicle AI uses the current fixed-task API and exposes the classification returned by the service. [MAESTRO screenshots](https://murtaza-nasir.github.io/maestro/screenshots/)
- OpenCTI informed graph selection and keeping provenance close to the selected node. The local graph has one published case as its scope. [OpenCTI graphs](https://filigran.io/docs/opencti/use/analyze/graphs/)
- Awwwards' published date-selection example informed the combination of chronology and a visible date filter. [Awwwards timeline example](https://assets.awwwards.com/assets/books/Brain-Food-AI-Driven-Design-vol3.pdf#page=11)
- ENISA's threat landscape publication informed the report hierarchy and integration of references with analysis. [ENISA Threat Landscape 2025](https://www.enisa.europa.eu/publications/enisa-threat-landscape-2025)

The current conversation provided Figma links and reference names. The references above are public materials located by those names. No separate reference attachments were available to inspect.

## Implemented routes

| Surface | Working behavior |
| --- | --- |
| Briefing | Featured case artwork, documented occurrence date, archive counts, source freshness, bounded headlines and CVE watch, linked category grid and tools |
| Vulnerability Explorer and CVE detail | Archive-wide severity/publication charts, EPSS coverage, accessible filter drawer, paging and sorting, URL state, stored CVE assessments, citations, legacy export and Studio links |
| Investigation archive and case | Illustrated lead, category/occurrence/year/sector filters, published-only detail, evidence and chronology, case navigation, save, export and relationship entry points |
| News | Illustrated lead, attributed publisher links and retrieval times, search, publisher/category/year filters, sorting, paging and browser-local saving |
| Chronicle AI | Load a record, run a supported contextual task, see response classification and citations, copy or export response, clear the workspace answer and open Studio |
| Threat DNA | Published case/CVE relationship graph, zoom/reset and scroll panning, filter by review state, search CVEs, select a node and inspect its documented claim and source case |
| Time Machine | Annual CVE chart and count table, occurrence chronology, year/category/start-date filters, paged milestones and links to source-backed case details |
| PDF Intelligence Studio | Vulnerability/incident context, section selection, evidence dossier/brief presets, HTML content preview, PDF export and factual CVSS/EPSS diagrams when available |
| Saved Research | Existing IndexedDB snapshots, search and sorting, existing tabs, removal and collection export, local persistence disclosures |

The shell reuses ResponsiveNavigation, NavigationMenu, CommandPalette, Tooltip, Button, SourceStatus and the existing motion presets. The new reusable pieces are ResearchHeader, CoverArt, ResearchLinks and RecordContext. [Design system](DESIGN_SYSTEM.md) · [Graphical asset provenance](GRAPHICAL_ASSET_PROVENANCE.md)

The only server change registers four exact SPA entry routes so deep links and reloads reach React. All data continues to use the existing same-origin read and contextual research endpoints. [Backend integration backlog](FRONTEND_BACKEND_INTEGRATION.md)

## Screenshot index

Desktop captures use dark mode at 1440px. Mobile captures use light mode at 390px. The viewports use an isolated archive snapshot and show the dates and coverage returned by that snapshot.

| Route | Desktop | Mobile |
| --- | --- | --- |
| Briefing | [Desktop](screenshots/premium-master/home-1440-dark.png) | [Mobile](screenshots/premium-master/home-390-light.png) |
| Vulnerability Explorer | [Desktop](screenshots/premium-master/explorer-1440-dark.png) | [Mobile](screenshots/premium-master/explorer-390-light.png) |
| CVE case | [Desktop](screenshots/premium-master/vulnerability-1440-dark.png) | [Mobile](screenshots/premium-master/vulnerability-390-light.png) |
| Investigations | [Desktop](screenshots/premium-master/investigations-1440-dark.png) | [Mobile](screenshots/premium-master/investigations-390-light.png) |
| Published case | [Desktop](screenshots/premium-master/investigation-1440-dark.png) | [Mobile](screenshots/premium-master/investigation-390-light.png) |
| News | [Desktop](screenshots/premium-master/news-1440-dark.png) | [Mobile](screenshots/premium-master/news-390-light.png) |
| Chronicle AI | [Desktop](screenshots/premium-master/chronicle-ai-1440-dark.png) | [Mobile](screenshots/premium-master/chronicle-ai-390-light.png) |
| Threat DNA | [Desktop](screenshots/premium-master/threat-dna-1440-dark.png) | [Mobile](screenshots/premium-master/threat-dna-390-light.png) |
| Time Machine | [Desktop](screenshots/premium-master/time-machine-1440-dark.png) | [Mobile](screenshots/premium-master/time-machine-390-light.png) |
| PDF Intelligence Studio | [Desktop](screenshots/premium-master/studio-1440-dark.png) | [Mobile](screenshots/premium-master/studio-390-light.png) |
| Saved Research | [Desktop](screenshots/premium-master/saved-research-1440-dark.png) | [Mobile](screenshots/premium-master/saved-research-390-light.png) |
| Categories | [Desktop](screenshots/premium-master/categories-1440-dark.png) | [Mobile](screenshots/premium-master/categories-390-light.png) |
| Data Sources | [Desktop](screenshots/premium-master/sources-1440-dark.png) | [Mobile](screenshots/premium-master/sources-390-light.png) |
| Methodology | [Desktop](screenshots/premium-master/methodology-1440-dark.png) | [Mobile](screenshots/premium-master/methodology-390-light.png) |

## Performance and limits

The final Vite build keeps the command palette on first use, ECharts on the analytics routes, and the PDF renderer behind export actions. The entry module is 25.39 kB with a shared 610.78 kB browser chunk and a 109.72 kB data/API chunk (all minified before compression). ECharts remains split at 365.76 and 175.92 kB. The PDF renderer remains a 1,295.01 kB lazy chunk. Vite still warns about the two chunks over 500 kB and the dependency's Zod annotations. No warning threshold or dependency pin was changed. Archive category aggregation occasionally exceeded a five-second browser assertion on the isolated copy. The UI displays its pending state, and server-side category performance remains an integration backlog item.

The design comparison used the checked-in Phase 2A captures and the public material above. The refresh preserves the briefing structure while replacing the earlier cover and shortening the mobile case, news and CVE lists. Browser review caught and corrected narrow news filters, non-wrapping saved-research tabs, form contrast, and graph sizing. Pixel comparison to the supplied Figma frames remains unavailable.

Live model inference, a hosted deployment, and live feed refresh were outside these checks. The Chronicle AI workspace uses fixed actions and independently scoped answers. Threat DNA uses links stored in one published case. Time Machine exposes the current year and lower-date filters. PDF Studio reports use one record at a time. [Backend integration backlog](FRONTEND_BACKEND_INTEGRATION.md)

## Verification

| Check | Result |
| --- | --- |
| TypeScript and Vite production build | Passed. Existing dependency-annotation and large-chunk warnings remain. |
| Frontend unit tests | 16 passed |
| Python regression suite | 81 passed using test storage |
| Playwright fixture suite | 10 passed on the final build |
| Playwright copied-archive suite | 11 passed during integration. The two milestone tests passed again on the final build after visual refinement. |
| Responsive coverage | 14 routes in dark and light at 320, 390, 768, 1024, 1280 and 1440px. Verified route rendering and horizontal fit. Captured 28 viewport screenshots. |
| Interaction coverage | Keyboard search and menus, focus return from the filter drawer, URL filters, sorting and news pagination, local bookmarking and export, chart display and provenance, graph selection and zoom, contextual response classification and citations, timeline filtering, PDF generation and original PDF exports. The new studio download had a PDF file signature. |
| Live services | Source-backed fallback exercised through the existing research endpoint on an isolated SQLite copy. Live inference, live upstream refresh, deployment and a formal accessibility audit were outside verification. |

Browser verification ran in Chromium with isolated fixtures and a SQLite backup copy of the archive, with source synchronization disabled. No test records were written to the live archive.
