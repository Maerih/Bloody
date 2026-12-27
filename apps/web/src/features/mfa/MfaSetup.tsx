import { clsx } from "clsx";
import { ShieldCheck, Smartphone } from "lucide-react";
import { useState, type FormEvent } from "react";
import { errorMessage } from "../../api/client";
import { Button, Field, Input } from "../../components";
import { CopyButton } from "../../components/CopyButton";
import { QrCode } from "../../components/QrCode";
import { useOnce } from "../keys/parts";
import { useConfirmMfaSetup, useMfaChanged, useStartMfaSetup } from "./hooks";

/** The secret in groups of four, easier to type into an authenticator app by hand. */
function grouped(secret: string): string {
  return secret.replace(/(.{4})/g, "$1 ").trim();
}

/** The 6-digit code box of setup and of turning MFA off. */
export function CodeInput({ value, onChange, label = "6-digit code", error, autoFocus }: { value: string; onChange: (v: string) => void; label?: string; error?: string | null; autoFocus?: boolean }) {
  return (
    <Field label={label} error={error ?? undefined}>
      {(p) => (
        <Input
          {...p}
          inputMode="numeric"
          autoComplete="one-time-code"
          pattern="[0-9]*"
          maxLength={6}
          className="w-40 font-mono tracking-[0.3em]"
          value={value}
          autoFocus={autoFocus}
          onChange={(e) => onChange(e.target.value.replace(/\D/g, ""))}
        />
      )}
    </Field>
  );
}

/** Ten codes that each work once when the phone with the app is gone. Shown this once. */
export function RecoveryCodes({ codes, onDone }: { codes: string[]; onDone: () => void }) {
  return (
    <div className="space-y-3">
      <p className="text-sm text-fg-muted">If you lose your phone, each of these codes works once in place of the app. Save them in a password manager or on paper. They are not shown again.</p>
      <ul data-testid="recovery-codes" className="grid max-w-sm grid-cols-2 gap-x-6 gap-y-1 rounded border border-line bg-surface-2 px-4 py-3 font-mono text-sm text-fg">
        {codes.map((c) => (
          <li key={c}>{c}</li>
        ))}
      </ul>
      <div className="flex items-center gap-2">
        <Button variant="primary" onClick={onDone}>
          I have saved them
        </Button>
        <CopyButton value={codes.join("\n")} label="Copy all codes" />
      </div>
    </div>
  );
}

/**
 * Authenticator app setup: start → scan the QR code (or type the key) → confirm with a code → save
 * the recovery codes. The secret and the codes are shown only here, once. `narrow` stacks it in one
 * column and starts by itself, as one step of making a key.
 */
export function MfaSetup({ onDone, onCancel, narrow = false }: { onDone?: () => void; onCancel?: () => void; narrow?: boolean }) {
  const start = useStartMfaSetup();
  const confirm = useConfirmMfaSetup();
  const changed = useMfaChanged();
  const [code, setCode] = useState("");
  const enrollment = start.data;
  useOnce(() => {
    if (narrow) start.mutate();
  });

  const send = (value: string) => {
    if (value.length === 6 && !confirm.isPending) confirm.mutate(value, { onError: () => setCode("") });
  };
  const submit = (e: FormEvent) => {
    e.preventDefault();
    send(code);
  };

  if (confirm.data) {
    return (
      <RecoveryCodes
        codes={confirm.data.recoveryCodes}
        onDone={() => {
          changed();
          onDone?.();
        }}
      />
    );
  }
  if (!enrollment) {
    return (
      <div className="space-y-3">
        {narrow ? null : <p className="text-sm text-fg-muted">An app on your phone, such as Microsoft Authenticator, Google Authenticator, Authy or 1Password, gives a new 6-digit code every 30 seconds. It goes with your password, a key kept by a browser, or a spare key on paper.</p>}
        {start.error ? (
          <p role="alert" className="text-sm text-sev-critical">
            {errorMessage(start.error)}
          </p>
        ) : null}
        {narrow && !start.error ? null : (
          <div className="flex flex-wrap gap-2">
            <Button variant="primary" icon={Smartphone} loading={start.isPending} onClick={() => start.mutate()}>
              {narrow ? "Try again" : "Set up authenticator app"}
            </Button>
            {onCancel ? (
              <Button variant="secondary" onClick={onCancel}>
                Cancel
              </Button>
            ) : null}
          </div>
        )}
      </div>
    );
  }

  return (
    <div className={clsx("grid grid-cols-1 gap-4", !narrow && "md:grid-cols-[auto_minmax(0,1fr)]")}>
      <QrCode value={enrollment.otpauthUri} size={196} label="QR code for your authenticator app" />
      <div className="space-y-3">
        <p className="text-sm text-fg-muted">Add an account in your authenticator app and scan this code. Then type the 6 digits the app shows.</p>
        <form onSubmit={submit} className="flex flex-wrap items-end gap-2">
          <CodeInput
            value={code}
            onChange={(v) => {
              setCode(v);
              if (code.length < 6) send(v);
            }}
            error={confirm.error ? errorMessage(confirm.error) : null}
            autoFocus
          />
          <Button type="submit" variant="primary" icon={ShieldCheck} loading={confirm.isPending} disabled={code.length !== 6}>
            Connect
          </Button>
          {onCancel ? (
            <Button type="button" variant="secondary" onClick={onCancel}>
              Cancel
            </Button>
          ) : null}
        </form>
        <details className="text-sm text-fg-muted">
          <summary className="cursor-pointer">You cannot scan it?</summary>
          <p className="mt-2">Choose “enter a setup key” in the app and type:</p>
          <div className="mt-1 flex flex-wrap items-center gap-2">
            <code className="rounded border border-line bg-surface-2 px-2 py-1 font-mono text-sm text-fg" data-testid="mfa-secret">
              {grouped(enrollment.secret)}
            </code>
            <CopyButton value={enrollment.secret} label="Copy key" />
          </div>
        </details>
      </div>
    </div>
  );
}
