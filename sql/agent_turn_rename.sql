-- SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
-- SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
-- SPDX-FileCopyrightText: Copyright Contributors to the Sentin8:Flow
-- SPDX-License-Identifier: Apache-2.0
--
-- Rename `caller_credential_ref` to `caller_credential`.
--
-- Migration 2 introduced the column under one name while `WorkflowRecord`
-- reads it under another, which would have failed at the first `agent_turn`
-- step with a missing-column error. The runner skips already-recorded
-- versions, so the fix is a new version rather than an edit to 2.
--
-- The type and meaning are unchanged: a `secrets://` reference to the
-- caller's credential, never a token.
ALTER TABLE flow.workflows
    RENAME COLUMN caller_credential_ref TO caller_credential;

COMMENT ON COLUMN flow.workflows.caller_credential IS
    'secrets:// reference to the caller''s credential, used by agent_turn so '
    'the sub-agent runs under the caller''s authority. Never a raw token.';
