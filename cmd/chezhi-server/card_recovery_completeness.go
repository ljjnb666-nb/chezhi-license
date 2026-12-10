package main

import (
	"context"
	"database/sql"
	"errors"
)

// The ordinary backup retains expected IDs but excludes sealed contents.
// Compare the sets in both directions, not only the counts. This detects
// omission or substitution against the trusted issuance inventory; it cannot
// authenticate an ordinary backup whose inventory was itself tampered with.
func verifyCardRecoveryCompleteness(ctx context.Context,tx *sql.Tx)error{
	var ok bool
	err:=tx.QueryRowContext(ctx,`SELECT
		NOT EXISTS (SELECT FROM chezhi_card_recovery.expected e
			LEFT JOIN chezhi_card_recovery.sealed s USING(card_id) WHERE s.card_id IS NULL)
		AND NOT EXISTS (SELECT FROM chezhi_card_recovery.sealed s
			LEFT JOIN chezhi_card_recovery.expected e USING(card_id) WHERE e.card_id IS NULL)`).Scan(&ok)
	if err!=nil||!ok{return errors.New("card recovery ciphertext inventory incomplete or inconsistent")}
	return nil
}
