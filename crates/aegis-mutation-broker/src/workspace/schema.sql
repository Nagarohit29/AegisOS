-- Only a trusted broker can issue or revoke a document grant. A revocation
-- increments the revision even when a later grant restores the same rights.
CREATE TABLE workspace_identity (
    singleton INTEGER PRIMARY KEY CHECK(singleton = 1),
    id BLOB NOT NULL CHECK(length(id) = 16)
) STRICT;
INSERT INTO workspace_identity VALUES(1,randomblob(16));
CREATE TABLE grants (
    document TEXT PRIMARY KEY,
    owner TEXT NOT NULL,
    agent TEXT NOT NULL,
    action TEXT NOT NULL CHECK(action IN ('managed_import','managed_edit','managed_restore')),
    revision INTEGER NOT NULL CHECK(revision > 0),
    expires_ms INTEGER NOT NULL CHECK(expires_ms >= 0)
) STRICT;

-- A version is also its operation receipt. Only pending may be cleared.
CREATE TABLE documents (
    id TEXT PRIMARY KEY,
    owner TEXT NOT NULL,
    generation INTEGER NOT NULL CHECK(generation > 0),
    policy INTEGER NOT NULL CHECK(policy > 0),
    FOREIGN KEY (id, generation) REFERENCES versions(document, generation)
        DEFERRABLE INITIALLY DEFERRED
) STRICT;

CREATE TABLE versions (
    document TEXT NOT NULL REFERENCES documents(id),
    generation INTEGER NOT NULL CHECK(generation > 0),
    operation TEXT NOT NULL UNIQUE,
    agent TEXT NOT NULL,
    approval TEXT NOT NULL UNIQUE,
    fingerprint BLOB NOT NULL CHECK(length(fingerprint) = 32),
    review BLOB NOT NULL CHECK(length(review) BETWEEN 1 AND 4096),
    content BLOB NOT NULL CHECK(length(content) <= 1048576),
    pending INTEGER NOT NULL CHECK(pending IN (0, 1)),
    PRIMARY KEY(document, generation)
) STRICT;

CREATE UNIQUE INDEX undelivered ON versions(document) WHERE pending = 1;
CREATE TRIGGER immutable_history BEFORE UPDATE ON versions
WHEN OLD.pending != 1 OR NEW.pending != 0 OR NEW.document != OLD.document
    OR NEW.generation != OLD.generation OR NEW.operation != OLD.operation
    OR NEW.agent != OLD.agent OR NEW.approval != OLD.approval OR NEW.fingerprint != OLD.fingerprint
    OR NEW.content != OLD.content OR NEW.review != OLD.review
BEGIN
    SELECT RAISE(ABORT, 'immutable version');
END;
CREATE TRIGGER retain_history BEFORE DELETE ON versions
BEGIN
    SELECT RAISE(ABORT, 'immutable version');
END;
