import { clsx } from "clsx";
import { Check, ShieldAlert, ShieldCheck, X } from "lucide-react";
import { useState, type FormEvent } from "react";
import { errorMessage } from "../api/client";
import { Button, Field, Input, Select } from "../components";
import { answerOnPhone, refuseOnPhone, whatIsAsked, type PhoneQuestion } from "../features/keys/api";
import { useAttempt } from "../features/keys/hooks";
import { heldKeys, passkeysHere, type HeldKey } from "../features/keys/keys";
import { CodeField, Heading, LINK, Problem, SignInFrame, useOnce, useSecret } from "../features/keys/parts";
import { useDocumentTitle } from "../hooks/useDocumentTitle";

/** What a phone shows after scanning a computer's code: who is asking, from where, and for what. */
export default function PhonePage() {
  useDocumentTitle("Your phone as a key");
  const id = useSecret();
  const [asked, setAsked] = useState<PhoneQuestion | null>(null);
  const [failed, setFailed] = useState("");
  const [held, setHeld] = useState<HeldKey[]>([]);
  const [key, setKey] = useState<HeldKey | null>(null); // null: the phone's own key, behind a fingerprint, face or PIN
  const [number, setNumber] = useState("");
  const [code, setCode] = useState("");
  const [answer, setAnswer] = useState<"" | "approved" | "refused">("");
  const { busy, error, run } = useAttempt();
  useOnce(() => {
    if (!id) return setFailed("Scan the code on your computer again.");
    whatIsAsked(id).then(setAsked, (err: unknown) => setFailed(errorMessage(err)));
    void heldKeys().then((keys) => {
      setHeld(keys);
      setKey(keys[0] ?? null);
    });
  });

  if (answer) {
    const yes = answer === "approved";
    return (
      <SignInFrame>
        <div className="space-y-4">
          <span className={clsx("flex h-14 w-14 items-center justify-center rounded-full", yes ? "bg-healthy-soft text-healthy" : "bg-surface-3 text-fg-muted")}>{yes ? <Check size={28} aria-hidden /> : <X size={28} aria-hidden />}</span>
          <Heading title={yes ? "Done" : "Refused"}>{yes ? "Look at your computer. You can close this page." : "Nothing was opened. If you did not scan this yourself, tell an administrator."}</Heading>
        </div>
      </SignInFrame>
    );
  }
  if (!asked) return <SignInFrame>{failed ? <Heading title="That did not work">{failed}</Heading> : null}</SignInFrame>;

  const approve = async (e: FormEvent) => {
    e.preventDefault();
    if (await run(() => answerOnPhone(id, number, key, code), () => setCode(""))) setAnswer("approved");
  };
  const refuse = async () => {
    if (await run(() => refuseOnPhone(id))) setAnswer("refused");
  };
  const confirming = asked.purpose === "confirm";
  const Place = asked.sameNetwork ? ShieldCheck : ShieldAlert;
  return (
    <SignInFrame>
      <form className="space-y-5" onSubmit={(e) => void approve(e)}>
        <Heading title={confirming ? "Is this you?" : "Open the Command Center on that computer?"}>
          {confirming ? (
            <>
              You are about to <strong className="font-semibold text-fg">{asked.action}</strong>.
            </>
          ) : null}
        </Heading>
        <div className="rounded border border-line bg-surface px-3 py-2.5 text-sm">
          <p className="font-semibold text-fg">{asked.browser}</p>
          <p className="text-fg-muted">at {asked.ip}</p>
          <p className={clsx("mt-2 flex items-start gap-1.5", asked.sameNetwork ? "text-healthy" : "text-sev-high")}>
            <Place size={15} aria-hidden className="mt-0.5 shrink-0" />
            {asked.sameNetwork ? "On the same network as this phone" : "On another network than this phone. Go on only if the computer is in front of you."}
          </p>
        </div>
        <Field label="Number on the computer's screen">
          {(p) => <Input {...p} className="!h-12 !w-24 text-center text-xl font-semibold tabular-nums" inputMode="numeric" autoComplete="off" maxLength={2} autoFocus value={number} onChange={(e) => setNumber(e.target.value.replace(/\D/g, ""))} />}
        </Field>
        {held.length > 1 && key ? (
          <Field label="Whose key">
            {(p) => (
              <Select {...p} value={key.id} onChange={(e) => setKey(held.find((k) => k.id === e.target.value) ?? null)}>
                {held.map((k) => (
                  <option key={k.id} value={k.id}>
                    {k.person}
                  </option>
                ))}
              </Select>
            )}
          </Field>
        ) : null}
        {key ? <CodeField value={code} onChange={setCode} autoFocus={false} /> : null}
        <Problem>{error}</Problem>
        <div className="flex gap-2">
          <Button type="submit" variant="primary" size="lg" className="flex-1" loading={busy} disabled={number.length !== 2 || (key !== null && code.length < 6)}>
            {confirming ? "Yes, confirm" : "Yes, open it"}
          </Button>
          <Button size="lg" disabled={busy} onClick={() => void refuse()}>
            No, this is not me
          </Button>
        </div>
        {held.length > 0 && passkeysHere() ? (
          <button type="button" className={LINK} onClick={() => setKey(key ? null : held[0]!)}>
            {key ? "Use my fingerprint, face or PIN instead" : "Use this browser's key instead"}
          </button>
        ) : null}
        {held.length === 0 ? <p className="text-xs text-fg-subtle">No key on this phone yet? On a computer where you are signed in, open Preferences and choose “Add a device”.</p> : null}
      </form>
    </SignInFrame>
  );
}
