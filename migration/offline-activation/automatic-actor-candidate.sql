-- Isolated M12.4 rehearsal only. Not registered as a production migration.
-- Keep the same ledger and unique deployment/nonce fence across both actors.
ALTER TABLE chezhi_offline_activation.issuance
    DROP CONSTRAINT issuance_actor_check,
    ADD CONSTRAINT issuance_actor_check CHECK (actor IN ('admin', 'automatic'));
