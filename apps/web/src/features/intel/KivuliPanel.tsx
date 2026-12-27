import type { IndicatorType } from "@bloody/contracts";
import { ExternalLink, Search } from "lucide-react";
import { useState, type FormEvent } from "react";
import { errorMessage } from "../../api/client";
import { useKivuliContext, type KivuliAnswer } from "../../api/moduleHooks";
import { useSession } from "../../app/session";
import { Badge } from "../../components/Badge";
import { Button } from "../../components/Button";
import { Card } from "../../components/Card";
import { Input } from "../../components/Form";
import { formatDate } from "../../lib/format";
import { OpenKivuliButton } from "../keys/OpenKivuli";
import { inferIndicatorType } from "./indicatorType";

/** Observables Kivuli keeps; the others would always come back empty. */
const ASKABLE = new Set<string>(["ip", "domain", "url", "email", "md5", "sha1", "sha256"]);

function Names({ label, names }: { label: string; names: string[] }) {
  if (names.length === 0) return null;
  return (
    <div>
      <dt className="text-xs text-fg-subtle">{label}</dt>
      <dd className="text-sm text-fg">{names.join(", ")}</dd>
    </div>
  );
}

function Answer({ a }: { a: KivuliAnswer }) {
  if (!a.known) return <p className="text-sm text-fg-muted">Kivuli has never seen this.</p>;
  return (
    <div className="space-y-2">
      <div className="flex flex-wrap items-center gap-1.5">
        {a.harmless ? <Badge tone="success">Marked harmless by an analyst</Badge> : null}
        {a.listed_by.map((f) => (
          <Badge key={f} tone="danger">
            Listed by {f}
          </Badge>
        ))}
        {a.first_seen ? <span className="text-xs text-fg-subtle">First seen {formatDate(a.first_seen)}{a.last_seen ? `, last seen ${formatDate(a.last_seen)}` : ""}</span> : null}
      </div>
      <dl className="grid gap-2 sm:grid-cols-2">
        <Names label="Threat groups named alongside it" names={a.actors} />
        <Names label="Malware" names={a.malware} />
        <Names label="Victims in the same reports" names={a.victims} />
        <Names label="Analyst notes" names={a.notes} />
      </dl>
      {a.findings.length > 0 ? (
        <ul className="divide-y divide-line rounded border border-line">
          {a.findings.map((f) => (
            <li key={f.url} className="px-2.5 py-1.5 text-sm">
              <a href={f.url} target="_blank" rel="noopener noreferrer" className="text-heading hover:underline">
                {f.title}
              </a>
              <span className="block text-xs text-fg-subtle">
                {f.source}, {formatDate(f.date)}
              </span>
            </li>
          ))}
        </ul>
      ) : null}
      {a.url ? (
        <a href={a.url} target="_blank" rel="noopener noreferrer" className="inline-flex items-center gap-1 text-xs text-primary hover:underline">
          Open in Kivuli <ExternalLink size={11} aria-hidden />
        </a>
      ) : null}
    </div>
  );
}

/** What Kivuli knows about one observable. Analysts only: the answer can name other clients. */
export function KivuliPanel({ type, value }: { type: IndicatorType; value: string }) {
  const session = useSession();
  const allowed = session.can("intel:read", null) && ASKABLE.has(type);
  const q = useKivuliContext(type, value, { enabled: allowed });
  if (!allowed || (q.data && !q.data.connected)) return null;
  return (
    <section>
      <h3 className="mb-2 text-xs font-semibold uppercase tracking-wide text-fg-muted">What Kivuli knows</h3>
      {q.isPending ? <p className="text-sm text-fg-subtle">Asking Kivuli…</p> : q.isError ? <p className="text-sm text-fg-subtle">{errorMessage(q.error)}</p> : q.data.connected ? <Answer a={q.data} /> : null}
    </section>
  );
}

/** Look up any address, domain or file hash, whether or not it is an indicator here. */
export function KivuliLookup() {
  const session = useSession();
  const [text, setText] = useState("");
  const [asked, setAsked] = useState<{ type: IndicatorType; value: string } | null>(null);
  const [error, setError] = useState<string | null>(null);
  if (!session.can("intel:read", null)) return null;
  const submit = (e: FormEvent) => {
    e.preventDefault();
    const value = text.trim();
    const type = inferIndicatorType(value);
    if (!type || !ASKABLE.has(type)) return setError("Enter an IP address, domain, link, email address or file hash");
    setError(null);
    setAsked({ type, value });
  };
  return (
    <Card title="Ask Kivuli" info="Kivuli is SCIAT's dark-web platform. It answers with threat groups, malware, victims and reports connected to what you enter." actions={<OpenKivuliButton />}>
      <form onSubmit={submit} className="flex flex-wrap items-center gap-2">
        <Input value={text} onChange={(e) => setText(e.target.value)} placeholder="IP address, domain, link or file hash" aria-label="Address, domain or file hash to look up in Kivuli" className="min-w-0 flex-1 font-mono" />
        <Button type="submit" size="sm" variant="primary" icon={Search}>
          Look up
        </Button>
      </form>
      {error ? (
        <p role="alert" className="mt-2 text-sm text-sev-critical">
          {error}
        </p>
      ) : null}
      {asked ? (
        <div className="mt-3" aria-live="polite">
          <LookupResult key={`${asked.type}:${asked.value}`} {...asked} />
        </div>
      ) : null}
    </Card>
  );
}

function LookupResult({ type, value }: { type: IndicatorType; value: string }) {
  const q = useKivuliContext(type, value);
  if (q.isPending) return <p className="text-sm text-fg-subtle">Asking Kivuli…</p>;
  if (q.isError) return <p className="text-sm text-fg-subtle">{errorMessage(q.error)}</p>;
  if (!q.data.connected) return <p className="text-sm text-fg-muted">Kivuli is not connected. Add it under Integrations.</p>;
  return <Answer a={q.data} />;
}
