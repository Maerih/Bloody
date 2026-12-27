import { Printer } from "lucide-react";
import { useState } from "react";
import { createPortal } from "react-dom";
import { errorMessage } from "../../api/client";
import { Button, CopyButton } from "../../components";
import { makeSpareKey } from "./api";
import { Problem, useOnce } from "./parts";

/** Makes a key to keep on paper, and shows it this once. The server holds only what recognises it. */
export function SpareKey({ owner, onDone }: { owner: string; onDone: () => void }) {
  const [text, setText] = useState("");
  const [error, setError] = useState("");
  useOnce(() => {
    makeSpareKey().then(
      (made) => setText(made.text),
      (err: unknown) => setError(errorMessage(err)),
    );
  });
  if (error) {
    return (
      <div className="space-y-3">
        <Problem>{error}</Problem>
        <Button onClick={onDone}>Close</Button>
      </div>
    );
  }
  if (!text) {
    return (
      <p role="status" className="text-sm text-fg-muted">
        Making your spare key…
      </p>
    );
  }
  const groups = text.split("-");
  return (
    <div className="space-y-4 text-sm">
      <p className="text-fg-muted">Print it or write it down, and keep it where you keep your house keys. With a code from your app it opens your account on any computer. It is not shown again.</p>
      <div data-testid="spare-key" className="grid grid-cols-4 gap-x-3 gap-y-2 rounded border border-line bg-surface-2 p-4 text-center font-mono text-lg font-semibold tracking-wider text-fg">
        {groups.map((g, i) => (
          <span key={i}>{g}</span>
        ))}
      </div>
      <div className="flex flex-wrap items-center gap-2">
        <Button icon={Printer} onClick={() => window.print()}>
          Print it
        </Button>
        <Button variant="primary" onClick={onDone}>
          I have it on paper
        </Button>
        <CopyButton value={text} label="Copy the spare key" />
      </div>
      {createPortal(
        <div className="print-sheet p-10">
          <h1 className="text-2xl font-bold">SCIAT Command Center spare key</h1>
          <p className="mt-1">{owner}</p>
          <p className="mt-8 grid w-80 grid-cols-4 gap-y-3 font-mono text-2xl font-semibold">
            {groups.map((g, i) => (
              <span key={i}>{g}</span>
            ))}
          </p>
          <p className="mt-8 max-w-lg">To use it, open {window.location.origin}/login and choose “Type my spare key”. You also need a code from your authenticator app. Making a new spare key cancels this one.</p>
        </div>,
        document.body,
      )}
    </div>
  );
}
