-- WS2 follow-up: let the built-in reviewer agent seed.
--
-- The reviewer agent (db.go builtin catalog) seeds with role='reviewer', but
-- agents_role_ck only knew the pre-WS2 roles. Fresh databases hit the CHECK
-- during Open's builtin seed and fail closed. Re-create the constraint with
-- 'reviewer' included; schema.sql carries the same definition for fresh
-- installs, this migration repairs databases created before the fix.

ALTER TABLE agents DROP CONSTRAINT IF EXISTS agents_role_ck;
ALTER TABLE agents ADD CONSTRAINT agents_role_ck
    CHECK (role IN ('goals','main','planner','worker','assistant','reviewer'));
