// Package database embeds reviewed resources from their canonical paths.
package database

import _ "embed"

//go:embed postgres_v1.sql
var PostgresV1 string

//go:embed postgres_v2.sql
var PostgresV2 string

//go:embed postgres_v3.sql
var PostgresV3 string

//go:embed postgres_v4.sql
var PostgresV4 string

//go:embed postgres_v5.sql
var PostgresV5 string

//go:embed postgres_v6.sql
var PostgresV6 string

//go:embed postgres_v7.sql
var PostgresV7 string

//go:embed postgres_v8.sql
var PostgresV8 string

//go:embed postgres_v9.sql
var PostgresV9 string

//go:embed postgres_catalog.sql
var PostgresCatalogSQL string

//go:embed postgres_catalog_v4.json
var PostgresCatalogV4 string

//go:embed postgres_catalog_v5.json
var PostgresCatalogV5 string

//go:embed postgres_catalog_v6.json
var PostgresCatalogV6 string

//go:embed postgres_catalog_v7.json
var PostgresCatalogV7 string

//go:embed postgres_catalog_v8.json
var PostgresCatalogV8 string

//go:embed postgres_catalog_v9.json
var PostgresCatalogV9 string

//go:embed postgres_catalog_v10.json
var PostgresCatalogV10 string

//go:embed postgres_catalog_v11.json
var PostgresCatalogV11 string
