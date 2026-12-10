// Package migration embeds reviewed resources from their canonical paths.
package migration

import _ "embed"

//go:embed card-reveal/schema-candidate.sql
var PostgresV12Recovery string

//go:embed offline-activation/ledger.sql
var PostgresV10 string

//go:embed offline-activation/automatic-actor-candidate.sql
var PostgresV11 string

//go:embed m12-projection/schema.sql
var ProjectionSchema string

//go:embed m12-projection/rebuild.sql
var ProjectionRebuild string

//go:embed m12-projection/overview.sql
var ProjectionOverview string

//go:embed m12-projection/orders.sql
var ProjectionOrders string
