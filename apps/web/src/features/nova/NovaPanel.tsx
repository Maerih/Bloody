import { Sparkles } from "lucide-react";
import { useState } from "react";
import { Link } from "react-router-dom";
import { errorMessage } from "../../api/client";
import { novaIsReading, useAskNova, useIncidentNova, useNovaSuggestion, type NovaNote, type NovaSuggestion } from "../../api/moduleHooks";
import { useSession } from "../../app/session";
import { StatusBadge } from "../../components/Badge";
import { Button } from "../../components/Button";
import { Field, Input, Textarea } from "../../components/Form";
import { RelativeTime } from "../../components/RelativeTime";
import { Prose } from "./Prose";

/** What a suggestion would do, in words. */
const SAYS: Record<string, (target: string) => string> = {
  isolate_endpoint: (t) => `Cut ${t} off from the network`,
  collect_evidence: (t) => `Collect evidence from ${t}`,
  block_ip: (t) => `Block the address ${t}`,
  block_domain: (t) => `Block the domain ${t}`,
  disable_identity: (t) => `Disable the account of ${t}`,
  revoke_sessions: (t) => `Sign ${t} out everywhere`,
  send_email: () => "Send an email to the client",
};

function Suggestion({ incidentId, noteId, index, suggestion: s, canRequest }: { incidentId: string; noteId: string; index: number; suggestion: NovaSuggestion; canRequest: boolean }) {
  const use = useNovaSuggestion(incidentId);
  const isEmail = s.action === "send_email";
  const [subject, setSubject] = useState(s.subject ?? "");
  const [body, setBody] = useState(s.body ?? "");
  const [open, setOpen] = useState(false);
  const target = s.target.label ?? s.target.value ?? "";
  const ask = () => use.mutate(isEmail ? { noteId, index, subject: subject.trim(), body: body.trim() } : { noteId, index });
  return (
    <li className="space-y-2 px-3 py-2.5">
      <div className="flex flex-wrap items-start justify-between gap-x-3 gap-y-2">
        <div className="min-w-0 flex-1 basis-52">
          <p className="break-words text-base font-medium text-fg">{SAYS[s.action]?.(target) ?? `${s.action} ${target}`}</p>
          {s.why ? <p className="break-words text-sm text-fg-muted">{s.why}</p> : null}
        </div>
        {s.request ? (
          <span className="flex items-center gap-2 text-sm">
            <StatusBadge status={s.request.status} size="xs" />
            {s.request.status === "pending_approval" ? (
              <Link to="/soar/approvals" className="text-primary hover:underline">
                Approvals
              </Link>
            ) : null}
          </span>
        ) : !canRequest ? null : isEmail && !open ? (
          <Button size="sm" onClick={() => setOpen(true)}>
            Read and edit
          </Button>
        ) : isEmail ? null : (
          <Button size="sm" loading={use.isPending} onClick={ask}>
            Ask for approval
          </Button>
        )}
      </div>
      {isEmail && open && !s.request ? (
        <div className="space-y-2">
          <Field label="Subject">{(p) => <Input {...p} value={subject} maxLength={200} onChange={(e) => setSubject(e.target.value)} />}</Field>
          <Field label="Message">{(p) => <Textarea {...p} rows={8} value={body} maxLength={10_000} onChange={(e) => setBody(e.target.value)} />}</Field>
          <Button size="sm" loading={use.isPending} disabled={!subject.trim() || !body.trim()} onClick={ask}>
            Ask for approval
          </Button>
        </div>
      ) : null}
      {use.isError ? (
        <p role="alert" className="text-sm text-sev-critical">
          {errorMessage(use.error)}
        </p>
      ) : null}
    </li>
  );
}

function Note({ incidentId, note: n, canRequest }: { incidentId: string; note: NovaNote; canRequest: boolean }) {
  if (n.state === "failed") return <p className="text-sm text-fg-muted">{n.body}</p>;
  return (
    <div className="space-y-3">
      <Prose text={n.body ?? ""} />
      {n.suggestions.length > 0 ? (
        <div className="space-y-1.5">
          <h4 className="text-sm font-semibold text-heading">What NOVA suggests</h4>
          <ul className="divide-y divide-line rounded border border-line">
            {n.suggestions.map((s, i) => (
              <Suggestion key={i} incidentId={incidentId} noteId={n.id} index={i} suggestion={s} canRequest={canRequest} />
            ))}
          </ul>
        </div>
      ) : null}
      <p className="text-xs text-fg-subtle">
        Written by AI <RelativeTime value={n.answeredAt ?? n.createdAt} />
        {n.askedBy ? `, asked by ${n.askedBy}` : ""}. Check it before you act on it.
      </p>
    </div>
  );
}

/** NOVA's view of an incident. SCIAT's own staff only: its answers draw on what Kivuli knows about other clients. */
export function NovaPanel({ incidentId, organizationId }: { incidentId: string; organizationId: string }) {
  const session = useSession();
  const isStaff = session.can("intel:read", null);
  const q = useIncidentNova(incidentId, { enabled: isStaff });
  const ask = useAskNova(incidentId);
  if (!isStaff || !q.data?.connected) return null;
  const { allowed, notes } = q.data;
  const [latest, ...older] = notes;
  if (!allowed && !latest) {
    if (!session.can("org:write", null)) return null;
    return (
      <section aria-label="NOVA" className="border-b border-line px-4 py-3 text-sm text-fg-muted">
        NOVA can help with incidents once you allow it for this client.{" "}
        <Link to={`/organizations?id=${encodeURIComponent(organizationId)}`} className="text-primary hover:underline">
          Open the client's page
        </Link>
      </section>
    );
  }
  const reading = novaIsReading(latest);
  const canRequest = session.can("response:request", organizationId);
  return (
    <section aria-label="NOVA" className="space-y-3 border-b border-line px-4 py-3">
      <div className="flex items-center justify-between gap-2">
        <h3 className="text-xs font-semibold uppercase tracking-wide text-fg-muted">NOVA</h3>
        {allowed && !reading && session.can("ai:use", organizationId) ? (
          <Button size="sm" icon={Sparkles} loading={ask.isPending} onClick={() => ask.mutate()}>
            {latest ? "Ask again" : "Ask NOVA"}
          </Button>
        ) : null}
      </div>
      {ask.isError ? (
        <p role="alert" className="text-sm text-sev-critical">
          {errorMessage(ask.error)}
        </p>
      ) : null}
      <div aria-live="polite">
        {!latest ? (
          <p className="text-sm text-fg-muted">NOVA reads this incident, compares it with what Kivuli knows and says what it would do. You decide on each suggestion, and it then waits for approval.</p>
        ) : reading ? (
          <p className="text-sm text-fg-muted">NOVA is reading this incident. It usually takes a few minutes; you can leave this page.</p>
        ) : (
          <Note incidentId={incidentId} note={latest} canRequest={canRequest} />
        )}
      </div>
      {older.length > 0 ? (
        <details className="text-sm">
          <summary className="cursor-pointer text-fg-muted">
            Earlier answers ({older.length})
          </summary>
          <ul className="mt-2 space-y-4">
            {older.map((n) => (
              <li key={n.id} className="border-t border-line pt-3">
                <Note incidentId={incidentId} note={n} canRequest={canRequest} />
              </li>
            ))}
          </ul>
        </details>
      ) : null}
    </section>
  );
}
