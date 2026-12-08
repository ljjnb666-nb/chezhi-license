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
