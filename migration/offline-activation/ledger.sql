-- Development fixture only: not part of the v9 automatic migrations.
-- Production installation, runtime grants, catalog/backup verification and
-- rollback must be reviewed before enabling any offline issuance route.
CREATE SCHEMA chezhi_offline_activation;
REVOKE ALL ON SCHEMA chezhi_offline_activation FROM PUBLIC;
CREATE TABLE chezhi_offline_activation.issuance (
    deployment text NOT NULL CHECK (deployment ~ '^[0-9a-f]{64}$'),
    nonce text NOT NULL CHECK (nonce ~ '^[0-9a-f]{64}$'),
    request_sha256 text NOT NULL CHECK (request_sha256 ~ '^[0-9a-f]{64}$'),
    card_id text NOT NULL REFERENCES public.chezhi_cards(id),
    device text NOT NULL CHECK (device ~ '^[0-9a-f]{64}$'),
    revision bigint NOT NULL CHECK (revision > 0),
    issued_at bigint NOT NULL CHECK (issued_at > 0),
    expires_at bigint NOT NULL,
    grant_sha256 text NOT NULL CHECK (grant_sha256 ~ '^[0-9a-f]{64}$'),
    actor text NOT NULL CHECK (actor = 'admin'),
    PRIMARY KEY (deployment, nonce),
    CHECK (expires_at > issued_at AND expires_at - issued_at <= 604800)
);
REVOKE ALL ON TABLE chezhi_offline_activation.issuance FROM PUBLIC;
