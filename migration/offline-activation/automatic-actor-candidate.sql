-- V11: extend the existing immutable ledger, preserving all V10 rows,
-- ownership, ACLs, foreign key and deployment/nonce uniqueness.
-- Executed only by db-init under its existing deployment and migration locks.
-- This migration does not enable automatic HTTP issuance.
ALTER TABLE chezhi_offline_activation.issuance
    DROP CONSTRAINT issuance_actor_check,
    ADD CONSTRAINT issuance_actor_check CHECK (actor = ANY (ARRAY['admin'::text, 'automatic'::text])),
    ADD CONSTRAINT issuance_automatic_ttl_check CHECK (actor <> 'automatic'::text OR expires_at - issued_at <= 604800);

-- Bounded indexed budget check under the existing card row lock.
CREATE INDEX issuance_automatic_budget_idx ON chezhi_offline_activation.issuance
    (deployment, card_id, device, revision, issued_at) WHERE actor = 'automatic';

-- Bound recent-history queries without scanning or sorting the whole ledger.
CREATE INDEX issuance_recent_idx ON chezhi_offline_activation.issuance (deployment, issued_at DESC, nonce DESC);
CREATE INDEX issuance_actor_recent_idx ON chezhi_offline_activation.issuance (deployment, actor, issued_at DESC, nonce DESC);
