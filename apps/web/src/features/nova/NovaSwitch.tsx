import { useState } from "react";
import { errorMessage } from "../../api/client";
import { useAllowNova, useKivuliClient } from "../../api/moduleHooks";
import { useSession } from "../../app/session";
import { Badge } from "../../components/Badge";
import { Button } from "../../components/Button";

/** Whether NOVA may read this client's incidents. Off until an administrator says so, because what it reads goes to an AI provider. */
export function NovaSwitch({ organizationId, name }: { organizationId: string; name: string }) {
  const session = useSession();
  const isStaff = session.can("intel:read", null);
  const q = useKivuliClient(organizationId, { enabled: isStaff });
  const allow = useAllowNova(organizationId);
  const [asking, setAsking] = useState(false);
  if (!isStaff || !q.data?.connected) return null;
  const on = q.data.nova;
  const canChange = session.can("org:write", null);
  return (
    <section className="space-y-3 border-t border-line pt-4">
      <div className="flex items-center justify-between gap-2">
        <h3 className="text-sm font-semibold text-heading">NOVA on incidents</h3>
        <Badge tone={on ? "success" : "neutral"}>{on ? "Allowed" : "Off"}</Badge>
      </div>
      <p className="text-sm text-fg-muted">
        {on
          ? "NOVA can read this client's open incidents and suggest what to do. It cannot do anything itself."
          : "NOVA, the AI in Kivuli, can read this client's open incidents and suggest what to do. It cannot do anything itself."}
      </p>
      {asking && !on ? (
        <div className="space-y-2 rounded border border-line p-3 text-sm text-fg-muted">
          <p>What NOVA reads goes to the company that runs its AI model (DeepSeek, unless you chose another in Kivuli).</p>
          <ul className="list-disc space-y-1 pl-5">
            <li>Sent: the client's name, alerts, command lines, outside addresses, file hashes, and what kind of devices and accounts are involved.</li>
            <li>Replaced or removed first: names of people and devices, email addresses, internal addresses and passwords.</li>
            <li>Never sent: notes your team wrote.</li>
          </ul>
          <p>A name Bloody does not know can still slip through in free text. Make sure your agreement with {name} allows this.</p>
          <div className="flex flex-wrap gap-2">
            <Button size="sm" variant="primary" loading={allow.isPending} onClick={() => allow.mutate(true, { onSuccess: () => setAsking(false) })}>
              Allow NOVA for {name}
            </Button>
            <Button size="sm" onClick={() => setAsking(false)}>
              Cancel
            </Button>
          </div>
        </div>
      ) : canChange ? (
        <Button size="sm" loading={allow.isPending} onClick={() => (on ? allow.mutate(false) : setAsking(true))}>
          {on ? "Stop NOVA for this client" : "Allow NOVA"}
        </Button>
      ) : null}
      {allow.isError ? (
        <p role="alert" className="text-sm text-sev-critical">
          {errorMessage(allow.error)}
        </p>
      ) : null}
    </section>
  );
}
