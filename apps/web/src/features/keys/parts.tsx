/** Building blocks of everything that asks someone for a key or a code. */
import { useCallback, useEffect, useRef, useState, type ReactNode } from "react";
import { errorMessage, isApiError } from "../../api/client";
import type { LoginResponse } from "../../api/types";
import { Button, Field, Input, Logo } from "../../components";
import { QrCode } from "../../components/QrCode";
import { collectFromPhone, showToPhone, type PhoneCode } from "./api";
import { KeyShape } from "./KeyShape";

/** Do something when a part of the page first appears, and never a second time: for what would undo itself if repeated. */
export function useOnce(run: () => void): void {
  const ran = useRef(false);
  useEffect(() => {
    if (ran.current) return;
    ran.current = true;
    run();
  });
}

/** The secret after the # in this page's address. Another link opened in the same tab starts the page afresh. */
export function useSecret(): string {
  const [secret] = useState(() => window.location.hash.slice(1));
  useEffect(() => {
    const again = () => window.location.reload();
    window.addEventListener("hashchange", again);
    return () => window.removeEventListener("hashchange", again);
  }, []);
  return secret;
}

/** The pages outside the console: whose door this is on one side, one thing to do on the other. */
export function SignInFrame({ keyId = "sciat", children }: { keyId?: string; children: ReactNode }) {
  return (
    <div className="grid min-h-screen grid-cols-1 bg-canvas lg:grid-cols-[minmax(0,1fr)_minmax(0,1.1fr)]">
      <aside className="relative hidden flex-col justify-between overflow-hidden bg-topbar p-10 text-topbar-fg lg:flex">
        <Logo inverse />
        <KeyShape id={keyId} className="pointer-events-none absolute -left-16 top-1/2 w-[125%] max-w-none -translate-y-1/2 text-topbar-hover" />
        <p className="relative max-w-md font-display text-3xl font-bold leading-tight text-white [text-wrap:balance]">Every security signal, behind one key.</p>
      </aside>
      <main className="flex flex-col items-center justify-between gap-8 p-6">
        <div className="self-start lg:hidden">
          <Logo />
        </div>
        <div className="my-auto w-full max-w-sm">{children}</div>
        <p className="w-full max-w-sm text-xs text-fg-subtle">Access is logged and monitored. Unauthorized use is prohibited.</p>
      </main>
    </div>
  );
}

export function Heading({ title, children }: { title: string; children?: ReactNode }) {
  return (
    <div>
      <h1 className="font-display text-2xl font-bold text-fg">{title}</h1>
      {children ? <div className="mt-1 text-base text-fg-muted">{children}</div> : null}
    </div>
  );
}

export function Problem({ children }: { children: ReactNode }) {
  return children ? (
    <p role="alert" className="rounded border border-sev-critical/30 bg-sev-critical/5 px-2.5 py-2 text-sm text-sev-critical">
      {children}
    </p>
  ) : null;
}

export const LINK = "text-left text-sm text-primary hover:underline disabled:opacity-55";

/** The six digits from someone's authenticator app. Typing the last one is enough: nothing else to press. */
export function CodeField({ value, onChange, onComplete, autoFocus = true }: { value: string; onChange: (v: string) => void; onComplete?: (code: string) => void; autoFocus?: boolean }) {
  const [lost, setLost] = useState(false);
  return (
    <div>
      <Field label={lost ? "Recovery code" : "Code from your authenticator app"}>
        {(p) => (
          <Input
            {...p}
            key={lost ? "recovery" : "code"}
            className="!h-10 font-mono text-md tracking-[0.2em]"
            autoFocus={autoFocus || lost}
            autoComplete="one-time-code"
            inputMode={lost ? "text" : "numeric"}
            maxLength={lost ? 20 : 6}
            placeholder={lost ? "xxxx-xxxx-xxxx" : "000000"}
            value={value}
            onChange={(e) => {
              const typed = lost ? e.target.value : e.target.value.replace(/\D/g, "");
              onChange(typed);
              if (!lost && typed.length === 6 && value.length < 6) onComplete?.(typed);
            }}
          />
        )}
      </Field>
      <button
        type="button"
        className="mt-1.5 text-xs text-primary hover:underline"
        onClick={() => {
          setLost(!lost);
          onChange("");
        }}
      >
        {lost ? "Use the app" : "I lost my phone: use a recovery code"}
      </button>
    </div>
  );
}

/** A code for a phone to scan, and the number to type there. Watches for the phone's answer. */
export function PhonePanel({ confirm = "", onApproved }: { confirm?: string; onApproved: (session?: LoginResponse) => void }) {
  const [code, setCode] = useState<PhoneCode | null>(null);
  const [over, setOver] = useState("");
  const done = useRef(onApproved);
  useEffect(() => {
    done.current = onApproved;
  });
  const show = useCallback(() => {
    setOver("");
    setCode(null);
    showToPhone(confirm).then(setCode, (err: unknown) => setOver(errorMessage(err)));
  }, [confirm]);
  useOnce(show);
  useEffect(() => {
    if (!code) return;
    let timer = 0;
    const look = async () => {
      try {
        const { status, session } = await collectFromPhone(code);
        if (status === "approved") return done.current(session);
        if (status === "refused") return setOver("Your phone refused.");
      } catch (err) {
        if (isApiError(err) && err.status >= 400 && err.status < 500 && err.status !== 429) return setOver(errorMessage(err)); // anything else may pass
      }
      timer = window.setTimeout(() => void look(), 1500);
    };
    timer = window.setTimeout(() => void look(), 1500);
    return () => clearTimeout(timer);
  }, [code]);

  if (over) {
    return (
      <div className="space-y-3">
        <Problem>{over}</Problem>
        <Button onClick={show}>Show a new code</Button>
      </div>
    );
  }
  return (
    <div className="flex items-center gap-5" aria-busy={!code}>
      {code ? <QrCode value={code.url} size={164} label="QR code for your phone" /> : <div className="skeleton h-[164px] w-[164px] rounded" />}
      <div className="min-w-0 space-y-3 text-sm text-fg-muted">
        <p>Scan this with your phone's camera.</p>
        <p>
          Your phone asks for this number:
          <span className="mt-0.5 block font-display text-4xl font-bold tabular-nums text-fg">{code?.number ?? "··"}</span>
        </p>
      </div>
    </div>
  );
}
