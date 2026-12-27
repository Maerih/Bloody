-- Signing in with a key instead of an e-mail address and a password.
--
--  passkey  held by a phone or computer that checks a fingerprint, face or PIN itself (WebAuthn)
--  browser  made by the browser and kept inside it, where no page can read it out (Ed25519)
--  written  worked out in the browser from a key printed on paper (Ed25519)
--
-- Only public halves are stored. A passkey is two factors in one touch; the other two always need
-- a code from the person's authenticator app as well.
CREATE TABLE sign_in_keys (
  id               uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id        uuid NOT NULL,
  user_id          uuid NOT NULL,
  kind             text NOT NULL CHECK (kind IN ('passkey', 'browser', 'written')),
  name             text NOT NULL CHECK (length(name) BETWEEN 1 AND 80),
  -- What the key calls itself. Unique across the platform (see auth_lookup below).
  credential_id    text NOT NULL CHECK (length(credential_id) BETWEEN 16 AND 1400),
  -- SPKI DER, base64url.
  public_key       text NOT NULL CHECK (length(public_key) BETWEEN 40 AND 2000),
  -- A key that counts its uses always goes up; one that does not has been copied.
  sign_count       bigint NOT NULL DEFAULT 0,
  synced           boolean NOT NULL DEFAULT false,
  last_used_at     timestamptz,
  last_ip          text,
  created_at       timestamptz NOT NULL DEFAULT now(),
  updated_at       timestamptz NOT NULL DEFAULT now(),
  FOREIGN KEY (tenant_id, user_id) REFERENCES users (tenant_id, id) ON DELETE CASCADE
);
CREATE INDEX sign_in_keys_user ON sign_in_keys (tenant_id, user_id);
CREATE TRIGGER sign_in_keys_updated_at BEFORE UPDATE ON sign_in_keys FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- One-time registration links: opening one lets a browser do a single thing, register a key.
CREATE TABLE sign_in_links (
  id               uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id        uuid NOT NULL,
  user_id          uuid NOT NULL,
  token_hash       text NOT NULL UNIQUE CHECK (token_hash ~ '^[0-9a-f]{64}$'),
  purpose          text NOT NULL CHECK (purpose IN ('invite', 'device')),
  created_by       uuid,
  created_at       timestamptz NOT NULL DEFAULT now(),
  expires_at       timestamptz NOT NULL,
  used_at          timestamptz,
  FOREIGN KEY (tenant_id, user_id) REFERENCES users (tenant_id, id) ON DELETE CASCADE
);
CREATE INDEX sign_in_links_user ON sign_in_links (tenant_id, user_id);

DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['sign_in_keys', 'sign_in_links'] LOOP
    EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
    EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', t);
    EXECUTE format($p$CREATE POLICY tenant_isolation ON %I
      USING (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid)
      WITH CHECK (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid)$p$, t);
  END LOOP;
END $$;

-- Challenges, confirmations and phone codes: notes that are used once and expire within minutes.
-- They exist before anyone is signed in, so they belong to no tenant and hold no customer data.
CREATE TABLE sign_in_notes (
  id               text PRIMARY KEY CHECK (length(id) <= 200),
  note             jsonb NOT NULL,
  expires_at       timestamptz NOT NULL
);
CREATE INDEX sign_in_notes_expiry ON sign_in_notes (expires_at);

-- Codes that get someone in once each when their phone is lost (sha256, single use).
ALTER TABLE mfa_totp ADD COLUMN recovery_codes text[] NOT NULL DEFAULT '{}';

-- Sessions know the key they were opened with and the browser they belong to. A session with a
-- browser_key must be renewed with it every few minutes, so a copied cookie soon stops working.
ALTER TABLE sessions
  ADD COLUMN key_id      uuid REFERENCES sign_in_keys (id) ON DELETE SET NULL,
  ADD COLUMN browser_key text CHECK (length(browser_key) = 43),
  ADD COLUMN renewed_at  timestamptz NOT NULL DEFAULT now(),
  ADD COLUMN setup_only  boolean NOT NULL DEFAULT false;
ALTER TABLE sessions DROP CONSTRAINT IF EXISTS sessions_auth_method_check;
ALTER TABLE sessions ADD CONSTRAINT sessions_auth_method_check CHECK (auth_method IN ('password', 'oidc', 'sandbox', 'key', 'phone', 'link'));

-- Find the tenant of a key or a link before anyone is signed in (digests only, as for e-mails).
ALTER TABLE auth_lookup DROP CONSTRAINT IF EXISTS auth_lookup_kind_check;
ALTER TABLE auth_lookup ADD CONSTRAINT auth_lookup_kind_check CHECK (kind IN ('user_email', 'api_key', 'sign_in_key', 'sign_in_link'));

CREATE OR REPLACE FUNCTION sign_in_auth_lookup_sync() RETURNS trigger
  LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp
AS $$
DECLARE
  lookup_kind text := CASE TG_TABLE_NAME WHEN 'sign_in_keys' THEN 'sign_in_key' ELSE 'sign_in_link' END;
BEGIN
  IF TG_OP = 'DELETE' THEN
    DELETE FROM auth_lookup WHERE kind = lookup_kind AND subject_id = OLD.id;
    RETURN OLD;
  END IF;
  INSERT INTO auth_lookup (lookup_hash, kind, tenant_id, subject_id)
  VALUES (auth_lookup_digest(lookup_kind, CASE TG_TABLE_NAME WHEN 'sign_in_keys' THEN to_jsonb(NEW) ->> 'credential_id' ELSE to_jsonb(NEW) ->> 'token_hash' END),
          lookup_kind, NEW.tenant_id, NEW.id);
  RETURN NEW;
END $$;
CREATE TRIGGER sign_in_keys_auth_lookup AFTER INSERT OR DELETE ON sign_in_keys
  FOR EACH ROW EXECUTE FUNCTION sign_in_auth_lookup_sync();
CREATE TRIGGER sign_in_links_auth_lookup AFTER INSERT OR DELETE ON sign_in_links
  FOR EACH ROW EXECUTE FUNCTION sign_in_auth_lookup_sync();
