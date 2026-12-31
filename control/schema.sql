-- One dedicated D1 database per network. Store the SHA-256 digest of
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

-- Deliberately separate from pre-verification data. After migration, publish
-- the independently checked current snapshot again. Never copy legacy rows.
CREATE TABLE IF NOT EXISTS verified_snapshots (
    authority TEXT NOT NULL,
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

-- Retire every node credential, including manual registrations, on actual
-- removal. Compare the old and new member sets inside the successful UPSERT
-- so unrelated, pre-provisioned nodes and rejected publications are harmless.
CREATE TRIGGER IF NOT EXISTS retire_removed_members
AFTER UPDATE OF members ON verified_snapshots
WHEN NEW.authority=OLD.authority AND NEW.network=OLD.network AND NEW.generation>OLD.generation
BEGIN
    UPDATE clients SET active=0 WHERE role='node' AND active=1 AND node_id IN (
        SELECT value FROM json_each(OLD.members)
        EXCEPT SELECT value FROM json_each(NEW.members)
    );
END;

CREATE TABLE IF NOT EXISTS verified_notices (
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
CREATE INDEX IF NOT EXISTS verified_notices_queue ON verified_notices (network, recipient, expires);
CREATE INDEX IF NOT EXISTS verified_notices_expiry ON verified_notices (network, expires);
CREATE INDEX IF NOT EXISTS verified_notices_sender ON verified_notices (network, sender, expires);

-- One row consumes one signed invitation. Only the digest is retained.
-- Keep an approved binding so publication can retire the certificate if
-- either enrolled key changes. A fresh application never modifies clients.
CREATE TABLE IF NOT EXISTS enrollment_requests (
    request_id TEXT PRIMARY KEY NOT NULL,
    network TEXT NOT NULL,
    authority TEXT NOT NULL,
    origin TEXT NOT NULL,
    digest TEXT UNIQUE NOT NULL,
    certificate TEXT NOT NULL,
    node_id TEXT NOT NULL,
    generation INTEGER NOT NULL,
    fingerprint TEXT NOT NULL,
    application TEXT NOT NULL CHECK (json_valid(application)),
    submitted INTEGER NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('pending','approved','rejected')),
    activation TEXT,
    CHECK ((status='approved') = (activation IS NOT NULL))
) STRICT;
CREATE UNIQUE INDEX IF NOT EXISTS enrollment_certificate
    ON enrollment_requests(certificate) WHERE status<>'rejected';
CREATE UNIQUE INDEX IF NOT EXISTS enrollment_node
    ON enrollment_requests(node_id) WHERE status<>'rejected';
CREATE INDEX IF NOT EXISTS enrollment_expiry ON enrollment_requests(status, submitted);
CREATE INDEX IF NOT EXISTS enrollment_status ON enrollment_requests(certificate, submitted);

-- G04. Bind each D1 to exactly one independently verified scope. Leave this
-- table empty for a legacy single-network Worker. Never rebind a live D1.
CREATE TABLE IF NOT EXISTS tenant_identity (
    singleton INTEGER PRIMARY KEY CHECK (singleton=1),
    organization TEXT NOT NULL,
    network TEXT NOT NULL,
    origin TEXT NOT NULL,
    authority TEXT NOT NULL CHECK (length(authority)=64 AND authority NOT GLOB '*[^0-9a-f]*'),
    issuer_ski TEXT NOT NULL CHECK (length(issuer_ski)=40 AND issuer_ski NOT GLOB '*[^0-9a-f]*')
) STRICT;

-- Management-only certificates cannot be used as VPN nodes or publishers.
-- Retired fingerprints stay reserved even after they leave the visible list.
CREATE TABLE IF NOT EXISTS administrators (
    fingerprint TEXT PRIMARY KEY NOT NULL CHECK (
        length(fingerprint)=64 AND fingerprint NOT GLOB '*[^a-f0-9]*'
    ),
    role TEXT NOT NULL CHECK (role IN ('viewer','operator','administrator')),
    active INTEGER NOT NULL DEFAULT 1 CHECK (active IN (0,1))
) STRICT;
CREATE INDEX IF NOT EXISTS administrators_active ON administrators(active, role);
CREATE TRIGGER IF NOT EXISTS separate_management_identity
BEFORE INSERT ON administrators
WHEN EXISTS (SELECT 1 FROM clients WHERE fingerprint=NEW.fingerprint)
  OR EXISTS (SELECT 1 FROM enrollment_requests WHERE certificate=NEW.fingerprint)
BEGIN
    SELECT RAISE(ABORT, 'certificate already assigned');
END;
CREATE TRIGGER IF NOT EXISTS separate_vpn_identity
BEFORE INSERT ON clients
WHEN EXISTS (SELECT 1 FROM administrators WHERE fingerprint=NEW.fingerprint)
BEGIN
    SELECT RAISE(ABORT, 'management certificate reserved');
END;

-- Write an entry in the same D1 batch as each successful management change.
-- This bounded local history is independent of any external audit archive.
CREATE TABLE IF NOT EXISTS management_audit (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    organization TEXT NOT NULL,
    network TEXT NOT NULL,
    authority TEXT NOT NULL,
    created INTEGER NOT NULL,
    actor TEXT NOT NULL,
    role TEXT NOT NULL,
    action TEXT NOT NULL,
    target TEXT NOT NULL
) STRICT;
CREATE TRIGGER IF NOT EXISTS bound_management_audit
AFTER INSERT ON management_audit
BEGIN
    DELETE FROM management_audit WHERE id<=NEW.id-4096;
END;

-- Optional endpoint reports. Preserve only the latest per network and node.
CREATE TABLE IF NOT EXISTS device_receipts (
    network TEXT NOT NULL,
    authority TEXT NOT NULL,
    node_id TEXT NOT NULL,
    certificate TEXT NOT NULL,
    etag TEXT NOT NULL,
    generation INTEGER NOT NULL,
    reported INTEGER NOT NULL,
    lease_expires INTEGER NOT NULL,
    PRIMARY KEY(network,node_id)
) STRICT;
CREATE INDEX IF NOT EXISTS receipt_certificate ON device_receipts(certificate);
CREATE TRIGGER IF NOT EXISTS forget_disabled_receipt
AFTER UPDATE OF active ON clients WHEN OLD.role='node' AND NEW.active=0
BEGIN
    DELETE FROM device_receipts WHERE certificate=OLD.fingerprint;
END;

-- Opt in only with a matching independent MFA_DB_* Worker binding.
-- Either side alone closes management access until the policy is reconciled.
CREATE TABLE IF NOT EXISTS admin_mfa (
    singleton INTEGER PRIMARY KEY CHECK (singleton=1)
) STRICT;

-- G05. While quarantined, bind a verified restore to a fresh random marker.
-- A separate Worker binding holds the expected marker and rollback floors.
CREATE TABLE IF NOT EXISTS recovery_seal (
    singleton INTEGER PRIMARY KEY CHECK (singleton=1),
    seal TEXT NOT NULL CHECK (length(seal)=64 AND seal NOT GLOB '*[^a-f0-9]*')
) STRICT;
