-- One deployment and D1 database per network. Store the SHA-256 digest of
-- the DER-encoded client certificate, in lowercase hex without separators.
CREATE TABLE IF NOT EXISTS clients (
    fingerprint TEXT PRIMARY KEY NOT NULL CHECK (
        length(fingerprint) = 64 AND fingerprint NOT GLOB '*[^a-f0-9]*'
    ),
    role TEXT NOT NULL CHECK (role IN ('node', 'publisher')),
    node_id TEXT,
    active INTEGER NOT NULL DEFAULT 1 CHECK (active IN (0, 1)),
    CHECK ((role = 'publisher' AND node_id IS NULL) OR
           (role = 'node' AND node_id IS NOT NULL AND length(node_id) BETWEEN 1 AND 63
            AND node_id GLOB '[a-zA-Z0-9]*' AND node_id NOT GLOB '*[^a-zA-Z0-9_.-]*'))
) STRICT;
CREATE INDEX IF NOT EXISTS clients_nodes ON clients (node_id, active);

CREATE TABLE IF NOT EXISTS snapshots (
    network TEXT PRIMARY KEY NOT NULL,
    version INTEGER NOT NULL,
    generation INTEGER NOT NULL,
    manifest_hash TEXT NOT NULL,
    lease_issued INTEGER NOT NULL,
    lease_expires INTEGER NOT NULL,
    etag TEXT NOT NULL,
    members TEXT NOT NULL CHECK (json_valid(members) AND json_type(members)='array'),
    body TEXT NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS notices (
    network TEXT NOT NULL,
    generation INTEGER NOT NULL,
    manifest_hash TEXT NOT NULL,
    sender TEXT NOT NULL,
    recipient TEXT NOT NULL,
    id TEXT NOT NULL,
    expires INTEGER NOT NULL,
    body TEXT NOT NULL,
    PRIMARY KEY (network, sender, id)
) STRICT;
CREATE INDEX IF NOT EXISTS notices_queue ON notices (network, recipient, expires);
CREATE INDEX IF NOT EXISTS notices_expiry ON notices (network, expires);
