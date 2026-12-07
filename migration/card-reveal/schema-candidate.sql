-- Isolated candidate only; NOT registered in postgresMigrations.
CREATE SCHEMA chezhi_card_recovery;
REVOKE ALL ON SCHEMA chezhi_card_recovery FROM PUBLIC;
CREATE TABLE chezhi_card_recovery.sealed (
    card_id text PRIMARY KEY REFERENCES public.chezhi_cards(id),
    namespace bytea NOT NULL CHECK (octet_length(namespace)=32 AND namespace<>decode(repeat('00',32),'hex')),
    key_id bytea NOT NULL CHECK (octet_length(key_id)=16),
    nonce bytea NOT NULL CHECK (octet_length(nonce)=12),
    ciphertext bytea NOT NULL CHECK (octet_length(ciphertext)=45),
    UNIQUE (key_id, nonce)
);
REVOKE ALL ON TABLE chezhi_card_recovery.sealed FROM PUBLIC;
