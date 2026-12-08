package main

// All renderers of the shared admin workspace use the same narrowly scoped
// policy. The embedded, static brand image needs data:; remote images remain
// forbidden. Only the owner card reveal view may initiate fetch requests.
const adminWorkspaceCSP = "default-src 'none'; style-src 'unsafe-inline'; img-src data:; script-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
const adminWorkspaceRevealCSP = "default-src 'none'; style-src 'unsafe-inline'; img-src data:; script-src 'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
const adminWorkspaceOpsCSP = "default-src 'none'; style-src 'unsafe-inline'; img-src data:; script-src 'self'; manifest-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
