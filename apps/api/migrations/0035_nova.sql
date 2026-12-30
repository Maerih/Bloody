-- NOVA, the agent SCIAT runs in Kivuli, helping with incidents here.
--
-- Off for every client until an administrator allows it: what NOVA reads goes to the AI provider
-- behind it. Names of people and devices are replaced before an incident leaves (nova-case.ts).
ALTER TABLE organizations ADD COLUMN nova_allowed boolean NOT NULL DEFAULT false;

-- What someone asked NOVA about an incident, and what it wrote. A suggestion is text until a person
-- asks for it; then it is an ordinary response action that waits for approval.
CREATE TABLE nova_notes (
  id               uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id        uuid NOT NULL,
  organization_id  uuid NOT NULL,
  incident_id      uuid NOT NULL,
  -- asked: not sent yet | reading: NOVA has it | answered | failed
  state            text NOT NULL CHECK (state IN ('asked', 'reading', 'answered', 'failed')),
  -- The person who pressed the button here, or who had NOVA write it in Kivuli.
  asked_by         uuid,
  body             text CHECK (length(body) <= 20000),
  suggestions      jsonb NOT NULL DEFAULT '[]'::jsonb,
  -- <connection>:<number in Kivuli>, so that nothing is taken in twice.
  external_ref     text,
  answered_at      timestamptz,
  created_at       timestamptz NOT NULL DEFAULT now(),
  updated_at       timestamptz NOT NULL DEFAULT now(),
  FOREIGN KEY (tenant_id, organization_id) REFERENCES organizations (tenant_id, id) ON DELETE CASCADE,
  FOREIGN KEY (tenant_id, incident_id) REFERENCES incidents (tenant_id, id) ON DELETE CASCADE,
  FOREIGN KEY (tenant_id, asked_by) REFERENCES users (tenant_id, id) ON DELETE SET NULL (asked_by)
);
CREATE INDEX nova_notes_incident ON nova_notes (tenant_id, incident_id, created_at DESC);
CREATE UNIQUE INDEX nova_notes_ref ON nova_notes (tenant_id, external_ref) WHERE external_ref IS NOT NULL;
-- One question at a time about an incident: each one costs money.
CREATE UNIQUE INDEX nova_notes_open ON nova_notes (tenant_id, incident_id) WHERE state IN ('asked', 'reading');
CREATE TRIGGER nova_notes_updated_at BEFORE UPDATE ON nova_notes FOR EACH ROW EXECUTE FUNCTION set_updated_at();

ALTER TABLE nova_notes ENABLE ROW LEVEL SECURITY;
ALTER TABLE nova_notes FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON nova_notes
  USING (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid);
