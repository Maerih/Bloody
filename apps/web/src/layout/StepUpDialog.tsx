import { KeyRound, Smartphone } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { setStepUpHandler, type StepUpAnswer, type StepUpAsk } from "../api/client";
import { Button, Dialog } from "../components";
import { confirmWithCode, confirmWithPasskey } from "../features/keys/api";
import { useAttempt } from "../features/keys/hooks";
import { CodeField, LINK, PhonePanel, Problem } from "../features/keys/parts";

type Waiting = StepUpAsk & { answer: (how: StepUpAnswer) => void };

/**
 * "Is this you?" Dangerous actions (role grants, new keys, emergency response, approvals) are
 * refused until the person confirms them. The API says which action it is; this dialog takes the
 * person's key, their phone or a code, and the client sends the same request again.
 */
export function StepUpDialog() {
  const [waiting, setWaiting] = useState<Waiting | null>(null);
  useEffect(
    () =>
      setStepUpHandler(
        (ask) =>
          new Promise<StepUpAnswer>((resolve) =>
            setWaiting({
              ...ask,
              answer: (how) => {
                setWaiting(null);
                resolve(how);
              },
            }),
          ),
      ),
    [],
  );
  return waiting ? <Asking key={waiting.challenge} {...waiting} /> : null;
}

function Asking({ action, challenge, with: ways, answer }: Waiting) {
  const [phone, setPhone] = useState(false);
  const [code, setCode] = useState("");
  const { busy, error, run } = useAttempt();
  const keyButton = useRef<HTMLButtonElement>(null);
  const hasKey = ways.includes("passkey");
  const attempt = async (how: "key" | "code", confirm: () => Promise<unknown>) => {
    if (await run(confirm, () => setCode(""))) answer(how);
  };
  const send = (value = code) => void attempt("code", () => confirmWithCode(value));
  return (
    <Dialog open onClose={() => answer(false)} size="sm" title="Is this you?" initialFocus={hasKey ? keyButton : undefined}>
      <div className="space-y-4">
        <p className="text-base">
          You are about to <strong className="font-semibold">{action}</strong>.
        </p>
        {phone ? (
          <PhonePanel confirm={challenge} onApproved={() => answer("key")} />
        ) : (
          <>
            {hasKey ? (
              <Button ref={keyButton} variant="primary" size="lg" icon={KeyRound} className="w-full" loading={busy} onClick={() => void attempt("key", () => confirmWithPasskey(challenge))}>
                Yes, confirm with my key
              </Button>
            ) : null}
            {ways.includes("code") ? (
              <form
                className="space-y-3"
                onSubmit={(e) => {
                  e.preventDefault();
                  send();
                }}
              >
                <CodeField value={code} onChange={setCode} onComplete={send} autoFocus={!hasKey} />
                <Button type="submit" variant={hasKey ? "secondary" : "primary"} loading={busy} disabled={code.length < 6}>
                  Yes, confirm
                </Button>
              </form>
            ) : null}
          </>
        )}
        <Problem>{error}</Problem>
        <div className="flex items-center justify-between gap-2 border-t border-line pt-3">
          {challenge ? (
            <button type="button" className={`inline-flex items-center gap-1.5 ${LINK}`} onClick={() => setPhone(!phone)}>
              <Smartphone size={14} aria-hidden /> {phone ? "Confirm on this device" : "Confirm on my phone"}
            </button>
          ) : (
            <span />
          )}
          <Button variant="ghost" onClick={() => answer(false)}>
            No, cancel
          </Button>
        </div>
      </div>
    </Dialog>
  );
}
