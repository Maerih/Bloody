import { useEffect, useState, type ReactNode } from "react";
import { errorMessage } from "../../api/client";
import type { MeResponse } from "../../api/types";
import { Button } from "../../components";
import { MfaSetup } from "../mfa/MfaSetup";
import { makeDeviceKey, makeKeyInBrowser, type MyKey, type Way } from "./api";
import { canKeepKeys, deviceChecksOwner, passkeysHere } from "./keys";
import { KeyShape } from "./KeyShape";
import { Heading, LINK, Problem } from "./parts";
import { SpareKey } from "./SpareKey";

export const nameOf = (me: MeResponse) => me.user?.displayName || me.user?.email || me.principal.displayName || "you";

/**
 * Making a key: one button. A device that checks a fingerprint, face or PIN keeps the key itself.
 * Any other browser keeps it, together with an authenticator app. `open` uses up a registration
 * link first; without it, `me` is signed in. `otherwise` is offered until a key is being made: after
 * that, leaving would lose codes that are shown only once.
 */
export function KeySetup({ me: signedIn, open, otherwise, onDone }: { me?: MeResponse; open?: () => Promise<MeResponse>; otherwise?: ReactNode; onDone: (way: Way) => void }) {
  const [can, setCan] = useState<{ device: boolean; browser: boolean } | null>(null);
  const [me, setMe] = useState(signedIn);
  const [step, setStep] = useState<"start" | "app" | "ready" | "spare">("start");
  const [key, setKey] = useState<MyKey | null>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  useEffect(() => {
    void Promise.all([deviceChecksOwner(), canKeepKeys()]).then(([device, browser]) => setCan({ device, browser }));
  }, []);

  const attempt = async (work: () => Promise<void>) => {
    setBusy(true);
    setError("");
    try {
      await work();
    } catch (err) {
      setError(errorMessage(err));
    }
    setBusy(false);
  };
  const ready = (made: MyKey) => {
    setKey(made);
    setStep("ready");
  };
  const make = (where: "device" | "browser") =>
    attempt(async () => {
      const person = me ?? (await open!());
      setMe(person);
      if (where === "device") ready(await makeDeviceKey());
      else if (person.user?.mfaEnabled) ready(await makeKeyInBrowser(nameOf(person)));
      else setStep("app");
    });
  const appConnected = () => {
    setMe((m) => (m?.user ? { ...m, user: { ...m.user, mfaEnabled: true } } : m));
    setStep("start"); // where trying again starts from, should the last part fail
    void attempt(async () => ready(await makeKeyInBrowser(nameOf(me!))));
  };
  const enter = () => onDone(key?.kind === "passkey" ? "passkey" : "browser");

  if (!can) {
    return (
      <p role="status" className="text-sm text-fg-muted">
        Checking this device…
      </p>
    );
  }
  if (step === "app") {
    return (
      <div className="space-y-5">
        <Heading title="Connect your phone">Your browser will keep the key. An app on your phone gives the code that goes with it.</Heading>
        <MfaSetup narrow onDone={appConnected} />
      </div>
    );
  }
  if (step === "spare") {
    return (
      <div className="space-y-5">
        <Heading title="Your spare key" />
        <SpareKey owner={nameOf(me!)} onDone={enter} />
      </div>
    );
  }
  if (step === "ready" && key) {
    const inBrowser = key.kind === "browser";
    return (
      <div className="space-y-6">
        <KeyShape id={key.credentialId} cutting className="h-16 text-brand" />
        <Heading title="Your key is ready">
          {inBrowser
            ? "This browser keeps it. To sign in you need this browser and a code from your phone."
            : key.synced
              ? "Your phone or computer keeps it, and shares it with your other devices signed in to the same account."
              : "This device keeps it, and unlocks it only for you."}
        </Heading>
        {inBrowser ? <p className="text-sm text-fg-muted">Clearing this browser's data also clears the key. A spare key on paper gets you back in.</p> : null}
        {!inBrowser && !key.synced ? <p className="text-sm text-fg-muted">Add a second device in Preferences, so that losing this one does not lock you out.</p> : null}
        <div className="flex flex-wrap gap-2">
          {inBrowser ? (
            <Button variant="primary" size="lg" onClick={() => setStep("spare")}>
              Make a spare key
            </Button>
          ) : null}
          <Button variant={inBrowser ? "ghost" : "primary"} size="lg" onClick={enter}>
            {inBrowser ? "Not now, continue" : "Open the Command Center"}
          </Button>
        </div>
      </div>
    );
  }

  const nowhere = !can.device && !can.browser && !passkeysHere();
  return (
    <div className="space-y-6">
      <Heading title="Get your key">
        {me ? `Hello ${nameOf(me)}. ` : ""}A key opens your account instead of an e-mail address and a password. It is made on this device and never leaves it.
      </Heading>
      {nowhere ? (
        <Problem>This browser cannot keep a key. Leave private browsing, update the browser, or open this page on your phone.</Problem>
      ) : (
        <Button variant="primary" size="lg" className="w-full" loading={busy} onClick={() => void make(can.device || !can.browser ? "device" : "browser")}>
          Get my key
        </Button>
      )}
      <Problem>{error}</Problem>
      {can.device && can.browser ? (
        <button type="button" className={LINK} disabled={busy} onClick={() => void make("browser")}>
          Keep it in this browser instead, with an authenticator app
        </button>
      ) : null}
      {!can.device && can.browser && passkeysHere() ? (
        <button type="button" className={LINK} disabled={busy} onClick={() => void make("device")}>
          I have a phone or security key that can hold it
        </button>
      ) : null}
      {otherwise}
    </div>
  );
}
