-- Isolated candidate only; NOT registered in postgresMigrations.
CREATE SCHEMA chezhi_card_recovery;
REVOKE ALL ON SCHEMA chezhi_card_recovery FROM PUBLIC;
-- A deployment has exactly one separately provisioned namespace. The active
-- key identifier is changed only by offline maintenance, never by runtime.
CREATE TABLE chezhi_card_recovery.policy (
    singleton boolean PRIMARY KEY CHECK (singleton),
    namespace bytea NOT NULL UNIQUE CHECK (octet_length(namespace)=32 AND namespace<>decode(repeat('00',32),'hex')),
    active_key_id bytea NOT NULL CHECK (octet_length(active_key_id)=16)
);
CREATE TABLE chezhi_card_recovery.sealed (
    card_id text PRIMARY KEY REFERENCES public.chezhi_cards(id),
    namespace bytea NOT NULL REFERENCES chezhi_card_recovery.policy(namespace),
    key_id bytea NOT NULL CHECK (octet_length(key_id)=16),
    nonce bytea NOT NULL CHECK (octet_length(nonce)=12),
    ciphertext bytea NOT NULL CHECK (octet_length(ciphertext)=45),
    UNIQUE (key_id, nonce)
);
REVOKE ALL ON TABLE chezhi_card_recovery.sealed FROM PUBLIC;
CREATE TABLE chezhi_card_recovery.reveal_audit (
    event_id bytea PRIMARY KEY CHECK (octet_length(event_id)=16),
    card_id text NOT NULL REFERENCES public.chezhi_cards(id),
    actor text NOT NULL CHECK (actor='admin'),
    occurred_at timestamptz NOT NULL DEFAULT clock_timestamp() CHECK (isfinite(occurred_at))
);
REVOKE ALL ON TABLE chezhi_card_recovery.policy, chezhi_card_recovery.reveal_audit FROM PUBLIC;

-- Independent non-secret issuance inventory, retained in ordinary backups.
CREATE TABLE chezhi_card_recovery.expected (
    card_id text PRIMARY KEY REFERENCES public.chezhi_cards(id)
);
REVOKE ALL ON TABLE chezhi_card_recovery.expected FROM PUBLIC;
