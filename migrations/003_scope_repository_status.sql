-- 003: repository lifecycle status for the authoritative scope row.
--
-- Status is an additional lifecycle flag on top of scope membership; it never
-- removes the row and never changes the Repository URI identity.  Existing
-- rows become ``active`` and no other column is rewritten.

PRAGMA foreign_keys = OFF;

ALTER TABLE scope_repositories
  ADD COLUMN status TEXT NOT NULL DEFAULT 'active'
  CHECK(status IN ('active','inactive'));

PRAGMA foreign_keys = ON;
