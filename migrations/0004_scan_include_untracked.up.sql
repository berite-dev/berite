-- Dogfood fix: a scan of a git work tree sees only tracked files unless the client opts out.
ALTER TABLE scan ADD COLUMN include_untracked boolean NOT NULL DEFAULT false;
