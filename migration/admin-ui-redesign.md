# Admin visual migration — approved local preview

Design reference: maintainer-provided “澈知科技后台_新版界面预览_V5 (2).html”,
whose final CSS layer uses the restrained V6 palette. This change adapts the
existing Go templates rather than embedding the 137 static mock snapshots.

- White compact desktop navigation rail, accessible mobile menu, blue controls,
  flat panels, statistics, settings and operations layouts.
- Keep the existing full-length order reference wrapping and adaptive lists.
  No horizontal-scroll or ellipsis regression is intended.
- Retain the true production/test indicator and every existing authorization,
  CSRF, form field, route and signing workflow.
- Offline issuance remains a separate real server-rendered workflow, with
  matched palette, steps, responsive content/guide layout and right-aligned actions.
- No new frontend runtime, CDN, synthetic metrics, storage or database migration.
- Existing routes and pagination remain authoritative. Member/lease and
  release history pagination are now implemented; the secure card reveal
  dialog remains follow-up work.
  Native per-card disclosure menus and progressive section navigation are
  implemented for operations, release channels, members and account security.
  Section navigation uses fragment links; it is presentation-only, not a
  server-side query or pagination mechanism. All forms remain functional
  without JavaScript; explicit all view is available. Error responses default
  to all view; one-time member credentials remain outside hidden panels.
- PR #31 remains separate; do not add mock plaintext or enable its recovery
  feature here.

Validation: existing regression tests plus browser checks for eleven local
business views across seven viewport widths and the isolated offline import
fixture across five widths. Real server operations and version fixtures,
role-specific and populated-list cases, and deployed-device checks remain
necessary before final UI acceptance.

Additional regression: open the native card disclosure before checking the
existing revoke confirmation and long-reference action visibility; exercise
member/account tabs, preserved input, fragment reload and all view. The
server-operations and version sections still need populated browser fixtures.

## Pagination and navigation regression

Member listings page the authenticated, sorted, bounded 100-member snapshot
on the server; 20 accounts per page including the owner on page one. Existing
member operations preserve their source page; adding a member returns to page
one, keeping any one-time credential visible. Lease history uses a read-only
PostgreSQL query with deterministic issued_at/nonce ordering, 20 rows plus one
lookahead, source filtering, and a bounded offset (10,000 interactive pages).
Concurrent new issuances may shift offset pages; this is not a frozen export.
The exact admin gateway route accepts only the canonical source and page
parameters. No database schema or permission change is needed. Tests exercise
all 101 account positions, invalid and out-of-range arguments, actual SQL
paging with isolated synthetic ledger rows, and the gateway route boundary.
Tab clicks now update synchronously, browser history remains functional, and
operations diagnostic filter submissions return to their diagnostic section.
Both prior browser failures remain covered by the updated tests.

## Release history and overview chart

Version history now pages the immutable revision filenames per channel before
opening and verifying their contents. Each page has 20 slots; corrupt files
remain counted and visibly reported on that page. History links are read-only,
canonical and separately checked at the edge and origin. Existing review and
publish actions retain their exact POST route. The interactive page parameter
is bounded to 10,000; new revisions may shift pages between requests.
The status ring uses real, mutually exclusive dashboard counts with a neutral
empty state and an explicit inconsistency indication. The textual legend is
still authoritative and accessible without JavaScript. Browser checks cover
the empty state and mixed real issued/revoked records. A 43-revision isolated
file fixture checks page boundaries and corrupt-file accounting. Final visual
comparison and populated deployed-server review remain outstanding.

## Final interaction regression candidate

Login palette, keyboard focus, account link, role-specific overview guidance,
trend details disclosure and single expanded card action menu align the real
workspace. The browser regression runs against an isolated HOME/USERPROFILE
with 43 internal and 3 stable draft files; it verifies actual history links
and table rows rather than mock snapshots. It creates isolated real operator
and viewer accounts and checks navigation, permissions, mobile menu, read-only
cards and account views, and progressive no-JavaScript fallback. No real
credentials or production data are used. The visual design is an adaptation,
not a pixel-level comparison with every approved preview snapshot. PostgreSQL
lease browser coverage and production deployment acceptance are separate.

## Populated lease browser acceptance

The existing empty production-template matrix now also exercises populated
lease pages rendered by the actual Go template (20/6 automatic records,
2 manual records), full 80-byte order text, real pagination links, source
selection, refresh, an out-of-range empty page and the 503 error projection
at seven widths including the 1120/1121 responsive boundary. Screenshots
are synthetic, contain no real secrets, and are included in the existing
CI evidence artifact. These are rendered-template browser checks, not a live
PostgreSQL browser session; the separate PostgreSQL HTTP test checks actual
query paging and authorization. Production acceptance remains outstanding.
