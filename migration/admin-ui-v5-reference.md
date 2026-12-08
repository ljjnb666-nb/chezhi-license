# V5 layout reference integration

Scope: presentation only. User's uploaded V5 HTML is the reference, not a live
application. Do not embed fixture HTML/JSON, demo records, fake credentials
or fake release status in the production application.

- Shared workspace shell for offline import and verification; same sidebar,
  same content width, same three-step flow, same two-column layout and real
  signing protocol. No demo load button in production.
- Overview defaults to business summary, trend data on a second tab.
  Backups separate business snapshot and CSV export.
- Server defaults to overview, with actual device/service/network/external/
  diagnostics/backup views. Keep "全部" as optional aggregate inspection.
- Keep card recovery immediately visible for the authorized owner, with
  remaining actions in the existing disclosure. Preserve CSRF and confirmations.
- Real member and client release controls are retained, including warnings
  and one-time credentials. No fictitious data or weakened authorization.
- Production omits redundant topbar; development retains its environment
  indicator. Responsive desktop/mobile layout and progressive enhancement.

Still required: CI, screenshot-by-screenshot comparison against the supplied
reference, especially release forms, member table and data-rich adaptive
lists; user visual approval before merge; no production deployment.

Second integration: crop and embed the supplied blue wordmark as a 128x73 WebP (no external request), preserve aspect ratio, allow only data: images in the admin page CSP, align member controls and channel-specific release forms, and verify the shared offline layout and each secondary tab in Chromium. The optional all-panels fallback remains; production business data and authorization fields are unchanged.

Third integration: rechecked the supplied V5 file's card action bar and responsive grid. Use anchored, native disclosure menus with unchanged row height, retain full wrapping of long order references, and keep authorized offline-signing navigation consistent across special server-rendered views and error responses. Browser tests assert menu visibility, clickability, viewport fit and unchanged row height at all eight existing widths. No permission changes.

Narrow-screen correction: CI found a horizontal overflow in the compact four-track card row at 320px. Preserve the reference layout at wider sizes; at <=560px use two explicit columns with a full-width action row. Keep floating disclosure menus and long-reference wrapping. Add geometry diagnostics without logging any business field values; retain all existing no-overflow and action tests and additionally check owner reveal-action bar bounds.

Root cause confirmed by local Chromium 144 using the index template extracted from the 966bac2 PR merge CI Android build (matching Git blob 9f8c5cacd8f3f2f38221672de8bb6b8d82be84ca) and synthetic rendered card markup: opening the disclosure removes panel clipping, exposing the exact-order banner's unwrapped 80-character reference. At 320px, document width was 728px when open. The fix wraps that specific banner with explicit flex sizing, not global overflow clipping. Local synthetic geometry matrix passed 16 cases (8 widths, with/without reveal action), including menu clickability and constant row height. Real server/browser regression still required in CI. Add direct assertions for full exact-order text and bounds before, during and after opening the menu.

User accepted the V5 visual preview including user-service pages. Freeze layout; restore production owner-only GET preview routes under /admin-preview/activate and /admin-preview/purchase. No activation form, no credential or device submission, no state mutation, no public gateway changes. The private admin gateway admits only the exact GET paths; the origin independently checks the authenticated owner session. Legacy /activate and /purchase remain blocked at the admin gateway. Deployment requires rebuilding the private admin gateway as well as the origin.

Preview reads only QQ and plan configuration (readView false). Added non-owner denial, production navigation target assertions and four-width live browser link/disabled-form/logo checks. These changes are not yet deployed.
