import { clsx } from "clsx";
import { useState } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { api } from "../../api/client";
import { moduleKeys } from "../../api/moduleHooks";
import type { AccessLink } from "../../api/types";
import { Button, CopyButton, Dialog } from "../../components";
import { useAttempt } from "./hooks";
import { Problem } from "./parts";

/** A registration link, ready to pass on. */
export function AccessLinkDialog({ name, link, onClose }: { name: string; link: AccessLink; onClose: () => void }) {
  return (
    <Dialog
      open
      title={`A key for ${name}`}
      onClose={onClose}
      footer={
        <Button variant="primary" onClick={onClose}>
          Done
        </Button>
      }
    >
      <div className="space-y-3 text-sm">
        <p className="text-fg-muted">Send this link to {name}, and to nobody else. They open it, press “Get my key”, and are in: no e-mail address, no password.</p>
        <div className="flex items-start gap-2 rounded border border-line bg-surface-2 p-3">
          <code className="min-w-0 flex-1 break-all font-mono text-xs text-fg">{link.url}</code>
          <CopyButton value={link.url} label="Copy the link" />
        </div>
        <p className="text-xs text-fg-subtle">It works once, for {link.hours} hours. It is not shown again, but you can make another.</p>
      </div>
    </Dialog>
  );
}

/** Give someone a way in: one more key, or a fresh start when they lost everything. */
export function GiveAccessDialog({ person, onClose }: { person: { id: string; name: string }; onClose: () => void }) {
  const qc = useQueryClient();
  const [reset, setReset] = useState(false);
  const [link, setLink] = useState<AccessLink | null>(null);
  const { busy, error, run } = useAttempt();
  if (link) return <AccessLinkDialog name={person.name} link={link} onClose={onClose} />;
  const make = () =>
    run(async () => {
      setLink(await api.post<AccessLink>(`/users/${encodeURIComponent(person.id)}/link`, { reset }));
      void qc.invalidateQueries({ queryKey: moduleKeys.users });
    });
  const choice = (value: boolean, title: string, text: string) => (
    <label className={clsx("flex cursor-pointer gap-3 rounded border p-3 text-sm", reset === value ? "border-primary bg-primary-soft" : "border-line hover:border-line-strong")}>
      <input type="radio" name="reset" className="mt-0.5 h-3.5 w-3.5 accent-[rgb(var(--primary))]" checked={reset === value} onChange={() => setReset(value)} />
      <span>
        <span className="block font-semibold text-fg">{title}</span>
        <span className="text-fg-muted">{text}</span>
      </span>
    </label>
  );
  return (
    <Dialog
      open
      title={`Registration link for ${person.name}`}
      onClose={onClose}
      footer={
        <>
          <Button onClick={onClose}>Cancel</Button>
          <Button variant={reset ? "danger" : "primary"} loading={busy} onClick={() => void make()}>
            {reset ? "Start over and make the link" : "Make the link"}
          </Button>
        </>
      }
    >
      <div className="space-y-2">
        {choice(false, "One more key", "They keep everything they have now.")}
        {choice(true, "Start over", "They lost their keys, or someone else may have them. Their keys, authenticator app and password are removed, and they are signed out everywhere.")}
        <Problem>{error}</Problem>
      </div>
    </Dialog>
  );
}
