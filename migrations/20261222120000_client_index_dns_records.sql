-- Lookups by client identity run for every DISCOVER; without an index each one
-- reads the whole table. (`leases_v6` already has `idx_v6_client_id`.)
CREATE INDEX IF NOT EXISTS idx_client_id ON leases (client_id, expires_at);

-- The DNS name registered for a leased IPv4 address, so the records can be
-- removed when the lease ends or the address goes to another client.
CREATE TABLE IF NOT EXISTS dns_records(
    ip         BIGINT  NOT NULL PRIMARY KEY,
    name       TEXT    NOT NULL,
    dhcid_type SMALLINT NOT NULL,
    dhcid      BYTEA   NOT NULL,
    forward    BOOLEAN NOT NULL
);
