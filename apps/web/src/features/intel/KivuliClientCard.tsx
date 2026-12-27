import { useQueryClient } from "@tanstack/react-query";
import { clsx } from "clsx";
import { ExternalLink } from "lucide-react";
import { errorMessage } from "../../api/client";
import { useCreateNotificationChannel } from "../../api/hooks";
import { useKivuliClient } from "../../api/moduleHooks";
import { useSession } from "../../app/session";
import { Button } from "../../components/Button";

function Fact({ label, value, urgent = false }: { label: string; value: string | number; urgent?: boolean }) {
  return (
    <div>
      <dt className="text-xs text-fg-subtle">{label}</dt>
      <dd className={clsx("text-lg font-semibold tabular-nums", urgent ? "text-sev-critical" : "text-heading")}>{value}</dd>
    </div>
  );
}

/** How this client looks from outside, from Kivuli. SCIAT's own staff only: the client's users never see it. */
export function KivuliClientCard({ organizationId }: { organizationId: string }) {
  const session = useSession();
  const qc = useQueryClient();
  const allowed = session.can("intel:read", null);
  const q = useKivuliClient(organizationId, { enabled: allowed });
  const channel = useCreateNotificationChannel();
  if (!allowed || !q.data?.connected) return null;
  const c = q.data.client;
  const canWrite = session.can("settings:write", organizationId) || session.can("playbook:write", organizationId);
  const contact = c?.contact ?? [];
  const takeContact = () =>
    channel.mutate(
      { organizationId, name: `${c!.name} contact`.slice(0, 100), kind: "email", config: { to: contact }, enabled: true },
      { onSuccess: () => void qc.invalidateQueries({ queryKey: ["intel-kivuli-client", organizationId] }) },
    );
  return (
    <section className="space-y-3 border-t border-line pt-4">
      <div className="flex items-center justify-between gap-2">
        <h3 className="text-sm font-semibold text-heading">Seen from outside</h3>
        {c ? (
          <a href={c.url} target="_blank" rel="noopener noreferrer" className="inline-flex items-center gap-1 text-xs text-primary hover:underline">
            Open in Kivuli <ExternalLink size={11} aria-hidden />
          </a>
        ) : null}
      </div>
      {c ? (
        <>
          <dl className="grid grid-cols-3 gap-3">
            <Fact label="Exposure grade" value={c.grade ?? "Not yet"} />
            <Fact label={c.urgent_alerts ? `Open alerts, ${c.urgent_alerts} urgent` : "Open alerts"} value={c.open_alerts} urgent={c.urgent_alerts > 0} />
            <Fact label="Leaked logins" value={c.leaked_logins} urgent={c.leaked_logins > 0} />
          </dl>
          <p className="break-words text-xs text-fg-muted">{c.domains.length > 0 ? `Kivuli watches ${c.domains.join(", ")}.` : "Kivuli has no domains for this client yet, so it cannot find their leaks."}</p>
          {q.data.email || contact.length === 0 ? null : (
            <div className="space-y-2 rounded border border-line p-3">
              <p className="text-xs text-fg-muted">
                No email address is set up for this client. Kivuli has a confirmed one: <span className="break-all text-fg">{contact.join(", ")}</span>. Messages about leaked passwords are drafted to it, and each waits for approval.
              </p>
              {canWrite ? (
                <Button size="sm" loading={channel.isPending} onClick={takeContact}>
                  Use this address
                </Button>
              ) : null}
              {channel.isError ? <p className="text-sm text-sev-critical">{errorMessage(channel.error)}</p> : null}
            </div>
          )}
        </>
      ) : (
        <p className="text-sm text-fg-muted">Kivuli is not watching for this organization's leaks. Add it there, on the Clients page.</p>
      )}
    </section>
  );
}
