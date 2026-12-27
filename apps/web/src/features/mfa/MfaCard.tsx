import { ShieldCheck, ShieldOff } from "lucide-react";
import { useState, type FormEvent } from "react";
import { errorMessage } from "../../api/client";
import { useSession } from "../../app/session";
import { Badge, Button, Card } from "../../components";
import { useMfaChanged, useNewRecoveryCodes, useTurnOffMfa } from "./hooks";
import { CodeInput, MfaSetup, RecoveryCodes } from "./MfaSetup";

/** Preferences card: your authenticator app. `needed` when some of your keys work only with its codes. */
export function MfaCard({ needed = false }: { needed?: boolean }) {
  const { me } = useSession();
  const turnOff = useTurnOffMfa();
  const fresh = useNewRecoveryCodes();
  const changed = useMfaChanged();
  const [confirmingOff, setConfirmingOff] = useState(false);
  const [code, setCode] = useState("");
  const enabled = me.user?.mfaEnabled === true;
  const stays = needed ? "Your browser keys and spare key work only together with its codes, so it stays connected." : me.account.requireMfa && !me.user?.hasPasskey ? "Your account does not accept a password alone, so it stays connected. Changing phones? Ask an administrator to reset it, then connect the new one." : null;

  const submitOff = (e: FormEvent) => {
    e.preventDefault();
    if (code.length !== 6) return;
    turnOff.mutate(code, {
      onSuccess: () => {
        setConfirmingOff(false);
        setCode("");
      },
      onError: () => setCode(""),
    });
  };

  return (
    <Card
      title="Authenticator app"
      info="Gives the 6-digit codes that go with a password, a key kept by a browser, or a spare key on paper."
      actions={enabled ? <Badge tone="success" icon={ShieldCheck}>Connected</Badge> : <Badge>Not connected</Badge>}
    >
      {fresh.data ? (
        <RecoveryCodes
          codes={fresh.data.recoveryCodes}
          onDone={() => {
            fresh.reset();
            changed();
          }}
        />
      ) : enabled ? (
        <div className="space-y-3">
          <p className="text-sm text-fg-muted">
            {stays ?? "Got a new phone? Disconnect the app here, then connect the new one."}
            {me.session?.method === "oidc" ? " You signed in with single sign-on this time, so your identity provider's own checks applied." : ""}
          </p>
          {fresh.error ? (
            <p role="alert" className="text-sm text-sev-critical">
              {errorMessage(fresh.error)}
            </p>
          ) : null}
          {confirmingOff ? (
            <form onSubmit={submitOff} className="flex flex-wrap items-end gap-2">
              <CodeInput value={code} onChange={setCode} label="Code from your authenticator app" error={turnOff.error ? errorMessage(turnOff.error) : null} autoFocus />
              <Button type="submit" variant="danger" loading={turnOff.isPending} disabled={code.length !== 6}>
                Disconnect
              </Button>
              <Button type="button" variant="secondary" onClick={() => setConfirmingOff(false)}>
                Cancel
              </Button>
            </form>
          ) : (
            <div className="flex flex-wrap gap-2">
              <Button loading={fresh.isPending} onClick={() => fresh.mutate()}>
                New recovery codes
              </Button>
              {stays ? null : (
                <Button icon={ShieldOff} onClick={() => setConfirmingOff(true)}>
                  Disconnect…
                </Button>
              )}
            </div>
          )}
        </div>
      ) : (
        <MfaSetup />
      )}
    </Card>
  );
}
