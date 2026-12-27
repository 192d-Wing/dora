-- No query needs these any more: lookups by address use the primary keys. They go
-- first, because dropping an index takes a stronger lock on the table than
-- creating one: a transaction that asks for the stronger one later can deadlock
-- with a server that is writing a lease.
DROP INDEX IF EXISTS idx_ip_expires;
DROP INDEX IF EXISTS idx_v6_addr_expires;
-- Finding an expired address must not read every live lease of a range. Entries
-- are in order of expiry, so the search ends at the first one still running.
CREATE INDEX IF NOT EXISTS idx_expires_ip ON leases (expires_at, ip);
-- `next_expired` never looks for delegated prefixes.
CREATE INDEX IF NOT EXISTS idx_v6_expires_addr ON leases_v6 (expires_at, addr)
    WHERE prefix_len = 128;
