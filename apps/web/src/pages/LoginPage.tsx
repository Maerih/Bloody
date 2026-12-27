import { Building2, FileKey2, KeyRound, LockKeyhole, Smartphone, UserRoundCheck, type LucideIcon } from "lucide-react";
import { useEffect, useState, type FormEvent } from "react";
import { Navigate, useSearchParams } from "react-router-dom";
import { errorMessage, isApiError } from "../api/client";
import { useMe, useOidcStart } from "../api/hooks";
import type { LoginResponse } from "../api/types";
import { Button, Field, Input, Select, Textarea } from "../components";
import { openWithPasskey, openWithPassword, openWithSigner, openWithWritten, usualWay, type Way } from "../features/keys/api";
import { useAttempt, useEnter } from "../features/keys/hooks";
import { forgetKey, heldKeys, passkeysHere, type HeldKey } from "../features/keys/keys";
import { KeyShape } from "../features/keys/KeyShape";
import { CodeField, Heading, LINK, PhonePanel, Problem, SignInFrame } from "../features/keys/parts";
import { useDocumentTitle } from "../hooks/useDocumentTitle";
import { safeInternalPath } from "../lib/entityLinks";

const WAYS: { way: Way; label: string; icon: LucideIcon }[] = [
  { way: "browser", label: "Use this browser's key", icon: KeyRound },
  { way: "passkey", label: "Use my fingerprint, face or PIN", icon: UserRoundCheck },
  { way: "phone", label: "Use my phone", icon: Smartphone },
  { way: "written", label: "Type my spare key", icon: FileKey2 },
  { way: "password", label: "Use a password", icon: LockKeyhole },
];
const TITLE = "Open the Command Center";

/** Sign in with a key (kept by this browser, a phone, a fingerprint reader or on paper), a password, or SSO. */
export default function LoginPage() {
  useDocumentTitle("Sign in");
  const [params] = useSearchParams();
  const next = safeInternalPath(params.get("next"));
  const me = useMe();
  const enter = useEnter();
  const [held, setHeld] = useState<HeldKey[]>([]);
  const [way, setWay] = useState<Way | null>(null);
  const [note, setNote] = useState("");
  useEffect(() => {
    void heldKeys().then((keys) => {
      setHeld(keys);
      const usual = usualWay();
      const works = usual === "browser" ? keys.length > 0 : usual === "passkey" ? passkeysHere() : usual !== null;
      setWay(works ? usual : keys.length > 0 ? "browser" : "password");
    });
  }, []);

  if (me.isSuccess) return <Navigate to={next} replace />;

  const choose = (to: Way, why = "") => {
    setWay(to);
    setNote(why);
  };
  const forget = (key: HeldKey) => {
    void forgetKey(key.id);
    const left = held.filter((k) => k.id !== key.id);
    setHeld(left);
    if (left.length === 0) choose("password");
  };
  const others = WAYS.filter((w) => w.way !== way && (w.way !== "browser" || held.length > 0) && (w.way !== "passkey" || passkeysHere()));

  return (
    <SignInFrame keyId={held[0]?.id}>
      {way ? (
        <div className="space-y-7">
          <div key={way} className="space-y-5">
            {way === "browser" ? <BrowserKeyForm held={held} onForget={forget} onDone={enter} /> : null}
            {way === "passkey" ? <DeviceKeyForm note={note} onDone={enter} /> : null}
            {way === "phone" ? (
              <>
                <Heading title={TITLE}>{note || "With the key on your phone."}</Heading>
                <PhonePanel onApproved={() => void enter("phone")} />
              </>
            ) : null}
            {way === "written" ? <SpareKeyForm onDone={enter} /> : null}
            {way === "password" ? <PasswordForm onDone={enter} onKeyNeeded={() => choose(passkeysHere() ? "passkey" : "phone", "This account opens with a key, not with a password alone.")} /> : null}
          </div>
          <ul className="space-y-0.5 border-t border-line pt-4">
            {others.map((w) => (
              <li key={w.way}>
                <WayButton icon={w.icon} onClick={() => choose(w.way)}>
                  {w.label}
                </WayButton>
              </li>
            ))}
            <li>
              <SingleSignOn next={next} />
            </li>
          </ul>
        </div>
      ) : null}
    </SignInFrame>
  );
}

function WayButton({ icon: Icon, onClick, disabled, children }: { icon: LucideIcon; onClick: () => void; disabled?: boolean; children: string }) {
  return (
    <button type="button" disabled={disabled} onClick={onClick} className="-mx-2 flex items-center gap-2.5 rounded px-2 py-1.5 text-base text-fg-muted hover:bg-surface-3 hover:text-fg disabled:opacity-55">
      <Icon size={16} aria-hidden /> {children}
    </button>
  );
}

type Done = (way: Way) => Promise<void>;

function BrowserKeyForm({ held, onForget, onDone }: { held: HeldKey[]; onForget: (key: HeldKey) => void; onDone: Done }) {
  const [id, setId] = useState(held[0]?.id);
  const [code, setCode] = useState("");
  const { busy, error, run } = useAttempt();
  const key = held.find((k) => k.id === id) ?? held[0];
  if (!key) return null;
  const go = (value = code) =>
    void run(
      () => openWithSigner(key, value).then(() => onDone("browser")),
      () => setCode(""),
    );
  return (
    <form
      className="space-y-5"
      onSubmit={(e) => {
        e.preventDefault();
        go();
      }}
    >
      <KeyShape id={key.id} className="h-10 text-brand" />
      <Heading title={TITLE}>This browser holds {key.person ? `${key.person}'s` : "your"} key.</Heading>
      {held.length > 1 ? (
        <Field label="Whose key">
          {(p) => (
            <Select
              {...p}
              value={key.id}
              onChange={(e) => {
                setId(e.target.value);
                setCode("");
              }}
            >
              {held.map((k) => (
                <option key={k.id} value={k.id}>
                  {k.person}
                </option>
              ))}
            </Select>
          )}
        </Field>
      ) : null}
      <CodeField value={code} onChange={setCode} onComplete={go} />
      <Problem>{error}</Problem>
      {error.includes("not known here") ? (
        <button type="button" className={LINK} onClick={() => onForget(key)}>
          Remove this key from this browser
        </button>
      ) : null}
      <Button type="submit" variant="primary" size="lg" className="w-full" loading={busy} disabled={code.length < 6}>
        Open
      </Button>
    </form>
  );
}

function DeviceKeyForm({ note, onDone }: { note: string; onDone: Done }) {
  const { busy, error, run } = useAttempt();
  return (
    <>
      <Heading title={TITLE}>{note || "Your phone or computer checks that it is you, and opens the door."}</Heading>
      <Button variant="primary" size="lg" icon={KeyRound} className="w-full" autoFocus loading={busy} onClick={() => void run(() => openWithPasskey().then(() => onDone("passkey")))}>
        Use my key
      </Button>
      <Problem>{error}</Problem>
    </>
  );
}

function SpareKeyForm({ onDone }: { onDone: Done }) {
  const [text, setText] = useState("");
  const [code, setCode] = useState("");
  const { busy, error, run } = useAttempt();
  const go = (value = code) =>
    void run(
      () => openWithWritten(text, value).then(() => onDone("written")),
      () => setCode(""),
    );
  return (
    <form
      className="space-y-5"
      onSubmit={(e) => {
        e.preventDefault();
        go();
      }}
    >
      <Heading title="Type your spare key">The one you printed or wrote down.</Heading>
      <Field label="Spare key" hint="Eight groups of four. Capitals and dashes do not matter.">
        {(p) => <Textarea {...p} rows={2} autoFocus spellCheck={false} autoComplete="off" autoCapitalize="characters" className="min-h-0 resize-none font-mono text-md uppercase tracking-wider" value={text} onChange={(e) => setText(e.target.value)} />}
      </Field>
      <CodeField value={code} onChange={setCode} onComplete={(value) => text && go(value)} autoFocus={false} />
      <Problem>{error}</Problem>
      <Button type="submit" variant="primary" size="lg" className="w-full" loading={busy} disabled={!text || code.length < 6}>
        Open
      </Button>
    </form>
  );
}

function PasswordForm({ onDone, onKeyNeeded }: { onDone: Done; onKeyNeeded: () => void }) {
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [code, setCode] = useState("");
  const [needsCode, setNeedsCode] = useState(false);
  const { busy, error, run } = useAttempt();
  const go = (value = code) =>
    void run(
      async () => {
        const res: LoginResponse = await openWithPassword(email.trim(), password, needsCode ? value : "");
        if (res.mfaRequired) setNeedsCode(true); // the password was right: ask for the code
        else await onDone("password");
      },
      (err) => {
        setCode("");
        if (!isApiError(err) || err.code !== "key_required") return false;
        onKeyNeeded();
        return true;
      },
    );
  const submit = (e: FormEvent) => {
    e.preventDefault();
    go();
  };
  if (needsCode) {
    return (
      <form className="space-y-5" onSubmit={submit}>
        <Heading title="Enter your code">
          Signing in as {email.trim()}.{" "}
          <button
            type="button"
            className="text-primary hover:underline"
            onClick={() => {
              setNeedsCode(false);
              setPassword("");
            }}
          >
            Use another account
          </button>
        </Heading>
        <CodeField value={code} onChange={setCode} onComplete={go} />
        <Problem>{error}</Problem>
        <Button type="submit" variant="primary" size="lg" className="w-full" loading={busy} disabled={code.length < 6}>
          Sign in
        </Button>
      </form>
    );
  }
  return (
    <form className="space-y-5" onSubmit={submit} noValidate>
      <Heading title="Sign in">To your SCIAT Command Center.</Heading>
      <Field label="Work email">{(p) => <Input {...p} type="email" className="!h-10" autoComplete="username" autoFocus value={email} onChange={(e) => setEmail(e.target.value)} />}</Field>
      <Field label="Password">{(p) => <Input {...p} type="password" className="!h-10" autoComplete="current-password" value={password} onChange={(e) => setPassword(e.target.value)} />}</Field>
      <Problem>{error}</Problem>
      <Button type="submit" variant="primary" size="lg" className="w-full" loading={busy} disabled={!email.trim() || !password}>
        Sign in
      </Button>
    </form>
  );
}

function SingleSignOn({ next }: { next: string }) {
  const oidc = useOidcStart();
  const [message, setMessage] = useState("");
  const start = () => {
    setMessage("");
    oidc.mutate(
      { returnTo: next },
      {
        onSuccess: (res) => {
          const url = res?.authorizationUrl ?? res?.url;
          if (url && /^https?:\/\//i.test(url)) window.location.assign(url);
          else setMessage("Single sign-on did not return an address to go to. Contact your administrator.");
        },
        onError: (err) => setMessage(err.isNotFound || err.status === 501 ? "Single sign-on is not set up here. Choose another way." : errorMessage(err)),
      },
    );
  };
  return (
    <>
      <WayButton icon={Building2} disabled={oidc.isPending} onClick={start}>
        Use single sign-on (SSO)
      </WayButton>
      {message ? (
        <p role="status" className="mt-1 text-sm text-fg-muted">
          {message}
        </p>
      ) : null}
    </>
  );
}
