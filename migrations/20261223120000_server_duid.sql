-- The DHCPv6 server DUID, shared by every server of this database.
--
-- A DUID must stay the same (RFC 8415 §11). Without `server_id` in the config the
-- first server to start stores the one it generated here, and all of them use it.
ALTER TABLE server_state ADD COLUMN server_duid bytea;
