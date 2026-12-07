-- Candidate only: run after isolated schema installation, as schema owner.
-- Do not apply to production. No policy mutation or ciphertext mutation rights.
BEGIN;
GRANT USAGE ON SCHEMA chezhi_card_recovery TO chezhi_runtime;
GRANT SELECT ON chezhi_card_recovery.policy TO chezhi_runtime;
GRANT SELECT, INSERT ON chezhi_card_recovery.sealed, chezhi_card_recovery.expected TO chezhi_runtime;
GRANT INSERT ON chezhi_card_recovery.reveal_audit TO chezhi_runtime;
COMMIT;
