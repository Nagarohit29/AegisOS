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
    approval TEXT NOT NULL UNIQUE,
    fingerprint BLOB NOT NULL CHECK(length(fingerprint) = 32),
    content BLOB NOT NULL CHECK(length(content) <= 1048576),
    pending INTEGER NOT NULL CHECK(pending IN (0, 1)),
    PRIMARY KEY(document, generation)
) STRICT;

CREATE UNIQUE INDEX undelivered ON versions(document) WHERE pending = 1;
CREATE TRIGGER immutable_history BEFORE UPDATE ON versions
WHEN OLD.pending != 1 OR NEW.pending != 0 OR NEW.document != OLD.document
    OR NEW.generation != OLD.generation OR NEW.operation != OLD.operation
    OR NEW.approval != OLD.approval OR NEW.fingerprint != OLD.fingerprint
    OR NEW.content != OLD.content
BEGIN
    SELECT RAISE(ABORT, 'immutable version');
END;
CREATE TRIGGER retain_history BEFORE DELETE ON versions
BEGIN
    SELECT RAISE(ABORT, 'immutable version');
END;
