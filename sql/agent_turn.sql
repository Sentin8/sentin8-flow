-- SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
-- SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
-- SPDX-FileCopyrightText: Copyright Contributors to the Sentin8:Flow
-- SPDX-License-Identifier: Apache-2.0
--
-- Agent composition (flow DESIGN.md §4.1): who a workflow runs for, and the
-- credential an `agent_turn` step uses.
--
-- An `agent_turn` step runs a sub-agent turn under the WORKFLOW CALLER's own
-- authority, never flow's. Flow therefore needs the caller's credential at
-- step time. It does NOT mint or broker one: a service-side broker able to
-- name any user would be impersonation-by-machine, and this platform gates
-- impersonation behind a human (actor tokens require a reason, are capped,
-- and are audited). The caller's credential is a reference into
-- Sentin8:Secrets under the CALLER's own ownership, so flow can read it for
-- the duration of the step and nothing else can be done with it.
--
-- `caller_credential_ref` holds a `secrets://` reference, never a token: the
-- platform stores credentials by reference, and a bearer in a table row would
-- outlive its purpose and be readable by anyone with table access.
ALTER TABLE flow.workflows ADD COLUMN IF NOT EXISTS caller_sub TEXT;
ALTER TABLE flow.workflows ADD COLUMN IF NOT EXISTS caller_credential_ref TEXT;

COMMENT ON COLUMN flow.workflows.caller_sub IS
    'Subject (user) the workflow runs for. Recorded for attribution and used '
    'as the owner of any agent records the workflow creates.';
COMMENT ON COLUMN flow.workflows.caller_credential_ref IS
    'secrets:// reference to the caller''s credential, used by agent_turn so '
    'the sub-agent runs under the caller''s authority. Never a raw token.';

CREATE INDEX IF NOT EXISTS idx_flow_workflows_caller
    ON flow.workflows (env_id, caller_sub)
    WHERE caller_sub IS NOT NULL;
