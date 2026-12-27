import { Laptop, Pencil, Plus, Printer, Trash2, X } from "lucide-react";
import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { api, errorMessage } from "../../api/client";
import type { MeResponse } from "../../api/types";
import { useSession } from "../../app/session";
import { Badge, Button, ButtonLink, Card, CopyButton, Dialog, Field, IconButton, Input, RelativeTime } from "../../components";
import { QrCode } from "../../components/QrCode";
import { MfaCard } from "../mfa/MfaCard";
import type { MyKey } from "./api";
import { useAttempt, useMyKeys, useMySessions, useRefreshAccount } from "./hooks";
import { forgetKey, heldKeys } from "./keys";
import { nameOf } from "./KeySetup";
import { KeyShape } from "./KeyShape";
import { LINK, Problem } from "./parts";
import { SpareKey } from "./SpareKey";

const KIND = { passkey: "Held by one device", browser: "Kept by one browser", written: "On paper" };
const HOW: Record<string, string> = { password: "a password", oidc: "single sign-on", key: "a key", phone: "a phone", link: "a registration link" };
/** Losing one device cannot lock this person out. */
const enough = (keys: MyKey[]) => keys.some((k) => k.synced) || keys.length >= 2;

/** Everything about how someone gets into their account: keys, app, password, and where they are signed in. */
export function SignInSecurity() {
  const { me } = useSession();
  const own = me.user != null && me.session?.method !== "sandbox";
  const keys = useMyKeys({ enabled: own });
  if (!own) {
    return (
      <Card title="Signing in">
        <p className="text-sm text-fg-muted">Not available in the demo sandbox.</p>
      </Card>
    );
  }
  const list = keys.data ?? [];
  return (
    <>
      <Problem>{keys.error ? errorMessage(keys.error) : null}</Problem>
      {keys.data ? <KeysCard me={me} keys={list} /> : null}
      <MfaCard needed={list.some((k) => k.kind !== "passkey")} />
      {keys.data ? <PasswordCard me={me} keys={list} /> : null}
      <SessionsCard />
    </>
  );
}

function KeysCard({ me, keys }: { me: MeResponse; keys: MyKey[] }) {
  const refresh = useRefreshAccount();
  const { busy, error, run } = useAttempt();
  const [device, setDevice] = useState<{ url: string; minutes: number; before: number } | null>(null);
  const [spare, setSpare] = useState(false);
  const [naming, setNaming] = useState<MyKey | null>(null);
  const [removing, setRemoving] = useState<MyKey | null>(null);
  const [held, setHeld] = useState<string[]>([]);
  useEffect(() => void heldKeys().then((mine) => setHeld(mine.map((k) => k.id))), []);
  const hasOneHere = keys.some((k) => k.here || held.includes(k.credentialId));
  const app = me.user?.mfaEnabled === true;

  const rename = async (key: MyKey) => {
    if (!(await run(() => api.patch(`/auth/keys/${key.id}`, { name: key.name.trim() })))) return;
    setNaming(null);
    refresh();
  };
  const remove = async (key: MyKey) => {
    if (!(await run(() => api.delete(`/auth/keys/${key.id}`)))) return;
    await forgetKey(key.credentialId);
    setRemoving(null);
    refresh();
  };
  const addDevice = () => run(async () => setDevice({ ...(await api.post<{ url: string; minutes: number }>("/auth/links")), before: keys.length }));

  if (keys.length === 0) {
    return (
      <Card title="Your keys">
        <div className="space-y-3">
          <p className="max-w-xl text-sm text-fg-muted">You have no key yet. With one, you sign in without an e-mail address or a password, and there is no password to steal.</p>
          <ButtonLink to="/setup" variant="primary">
            Get my key
          </ButtonLink>
        </div>
      </Card>
    );
  }
  return (
    <Card
      title="Your keys"
      count={keys.length}
      padded={false}
      actions={
        hasOneHere ? null : (
          <Link to="/setup" className="inline-flex items-center gap-1 text-sm text-primary hover:underline">
            <Plus size={13} aria-hidden /> Key for this browser
          </Link>
        )
      }
    >
      <ul className="divide-y divide-line">
        {keys.map((k) => (
          <li key={k.id} className="flex items-center gap-4 px-3 py-2.5">
            <KeyShape id={k.credentialId} className="h-6 text-brand" />
            <div className="min-w-0 flex-1">
              <div className="flex flex-wrap items-center gap-2 text-base font-medium text-fg">
                {k.name}
                {k.here ? <Badge tone="success">You are using it</Badge> : null}
              </div>
              <div className="text-xs text-fg-subtle">
                {k.kind === "passkey" && k.synced ? "Shared by your own devices" : KIND[k.kind]}.{" "}
                {k.lastUsedAt ? (
                  <>
                    Used <RelativeTime value={k.lastUsedAt} /> from {k.lastIp}
                  </>
                ) : (
                  <>
                    Added <RelativeTime value={k.createdAt} />, not used yet
                  </>
                )}
              </div>
            </div>
            <IconButton icon={Pencil} size={14} label={`Rename ${k.name}`} onClick={() => setNaming({ ...k })} />
            <IconButton icon={Trash2} size={14} label={`Remove ${k.name}`} onClick={() => setRemoving(k)} />
          </li>
        ))}
      </ul>
      <div className="space-y-3 border-t border-line p-3">
        {enough(keys) ? null : <p className="rounded border border-sev-medium/30 bg-sev-medium/10 px-3 py-2 text-sm text-fg">You have one key, in one place. Add another, so that losing it does not lock you out.</p>}
        <div className="flex flex-wrap gap-2">
          <Button icon={Laptop} loading={busy} onClick={() => void addDevice()}>
            Add a device
          </Button>
          <Button icon={Printer} disabled={!app} title={app ? undefined : "Connect an authenticator app first: a spare key works together with its codes"} onClick={() => setSpare(true)}>
            {keys.some((k) => k.kind === "written") ? "Replace my spare key" : "Make a spare key on paper"}
          </Button>
        </div>
        {naming || removing ? null : <Problem>{error}</Problem>}
      </div>
      {device ? <AddDevice {...device} onClose={() => setDevice(null)} /> : null}
      <Dialog
        open={spare}
        title="Your spare key"
        onClose={() => {
          setSpare(false);
          refresh();
        }}
      >
        <SpareKey
          owner={nameOf(me)}
          onDone={() => {
            setSpare(false);
            refresh();
          }}
        />
      </Dialog>
      {naming ? (
        <Dialog
          open
          size="sm"
          title="Rename this key"
          onClose={() => setNaming(null)}
          footer={
            <>
              <Button onClick={() => setNaming(null)}>Cancel</Button>
              <Button variant="primary" loading={busy} disabled={!naming.name.trim()} onClick={() => void rename(naming)}>
                Save
              </Button>
            </>
          }
        >
          <Field label="Name" error={error || null}>
            {(p) => <Input {...p} autoFocus maxLength={80} value={naming.name} onChange={(e) => setNaming({ ...naming, name: e.target.value })} />}
          </Field>
        </Dialog>
      ) : null}
      {removing ? (
        <Dialog
          open
          size="sm"
          title="Remove this key?"
          onClose={() => setRemoving(null)}
          footer={
            <>
              <Button onClick={() => setRemoving(null)}>Keep it</Button>
              <Button variant="danger" loading={busy} onClick={() => void remove(removing)}>
                Remove it
              </Button>
            </>
          }
        >
          <div className="space-y-3">
            <p className="text-sm text-fg-muted">
              <strong className="font-semibold text-fg">{removing.name}</strong> will no longer open your account, and browsers signed in with it are signed out. This cannot be undone, but you can always make a new key.
            </p>
            <Problem>{error}</Problem>
          </div>
        </Dialog>
      ) : null}
    </Card>
  );
}

function AddDevice({ url, minutes, before, onClose }: { url: string; minutes: number; before: number; onClose: () => void }) {
  const refresh = useRefreshAccount();
  const keys = useMyKeys({ watch: true }).data ?? [];
  const added = keys.length > before ? keys.at(-1) : undefined;
  const close = () => {
    refresh();
    onClose();
  };
  return (
    <Dialog open title="Add a device" onClose={close}>
      {added ? (
        <div className="space-y-4 text-sm">
          <KeyShape id={added.credentialId} cutting className="h-12 text-brand" />
          <p>
            <strong className="font-semibold">{added.name}</strong> now opens your account.
          </p>
          <Button variant="primary" onClick={close}>
            Done
          </Button>
        </div>
      ) : (
        <div className="flex flex-wrap items-center gap-5">
          <QrCode value={url} size={176} label="QR code that registers another device" />
          <div className="max-w-60 space-y-3 text-sm text-fg-muted">
            <p>Scan this with the phone you want to add, then press “Get my key” on it.</p>
            <p className="flex items-center gap-1">
              For another computer, copy the link <CopyButton value={url} label="Copy the link" />
            </p>
            <p className="text-xs text-fg-subtle">It works once, for {minutes} minutes. Whoever opens it gets into your account, so keep it to yourself.</p>
          </div>
        </div>
      )}
    </Dialog>
  );
}

function PasswordCard({ me, keys }: { me: MeResponse; keys: MyKey[] }) {
  const refresh = useRefreshAccount();
  const { busy, error, run } = useAttempt();
  const [open, setOpen] = useState(false);
  const [form, setForm] = useState({ currentPassword: "", newPassword: "" });
  const close = () => {
    setOpen(false);
    setForm({ currentPassword: "", newPassword: "" });
  };
  const save = async () => {
    if (!(await run(() => api.post("/auth/password", form, { skipAuthRedirect: true })))) return;
    close();
    refresh();
  };
  const switchOff = async () => {
    if (await run(() => api.post("/auth/password/off"))) refresh();
  };
  const has = me.user?.hasPassword !== false;
  return (
    <Card title="Password" actions={has ? <Badge>On</Badge> : <Badge tone="success">Off</Badge>}>
      <div className="space-y-3">
        {!has ? (
          <p className="text-sm text-fg-muted">Your account has no password, so nobody can steal or guess it. Your keys are the only way in.</p>
        ) : open ? (
          <form
            className="max-w-sm space-y-3"
            onSubmit={(e) => {
              e.preventDefault();
              void save();
            }}
          >
            <Field label="Current password">{(p) => <Input {...p} type="password" autoFocus autoComplete="current-password" value={form.currentPassword} onChange={(e) => setForm({ ...form, currentPassword: e.target.value })} />}</Field>
            <Field label="New password" hint="Your other browsers are signed out when you change it.">
              {(p) => <Input {...p} type="password" autoComplete="new-password" value={form.newPassword} onChange={(e) => setForm({ ...form, newPassword: e.target.value })} />}
            </Field>
            <div className="flex gap-2">
              <Button type="submit" variant="primary" loading={busy} disabled={!form.currentPassword || !form.newPassword}>
                Change password
              </Button>
              <Button onClick={close}>Cancel</Button>
            </div>
          </form>
        ) : (
          <>
            <p className="text-sm text-fg-muted">
              {enough(keys) ? "Your keys open your account by themselves. Switch the password off, and there is none left to steal or guess. That also signs out your other browsers." : "Once you have two keys, or one that your devices share, you can switch your password off."}
            </p>
            <div className="flex flex-wrap gap-2">
              {enough(keys) ? (
                <Button variant="primary" loading={busy} onClick={() => void switchOff()}>
                  Switch off my password
                </Button>
              ) : null}
              <Button onClick={() => setOpen(true)}>Change it…</Button>
            </div>
          </>
        )}
        <Problem>{error}</Problem>
      </div>
    </Card>
  );
}

function SessionsCard() {
  const sessions = useMySessions();
  const refresh = useRefreshAccount();
  const { busy, error, run } = useAttempt();
  const end = async (work: () => Promise<unknown>) => {
    if (await run(work)) refresh();
  };
  const list = sessions.data;
  return (
    <Card
      title="Where you are signed in"
      info="See one you do not know? Sign it out, then remove its key or change your password."
      padded={false}
      actions={
        list && list.length > 1 ? (
          <Button size="sm" loading={busy} onClick={() => void end(() => api.post("/auth/sessions/end-others"))}>
            Sign out all others
          </Button>
        ) : null
      }
    >
      <ul className="divide-y divide-line">
        {(list ?? []).map((s) => (
          <li key={s.id} className="flex items-center gap-3 px-3 py-2.5">
            <div className="min-w-0 flex-1">
              <div className="flex flex-wrap items-center gap-2 text-base font-medium text-fg">
                {s.browser}
                {s.current ? <Badge tone="success">This one</Badge> : null}
              </div>
              <div className="text-xs text-fg-subtle">
                {s.ip}. Opened with {s.key ? `“${s.key}”` : (HOW[s.method] ?? s.method)} <RelativeTime value={s.createdAt} />
                {s.current ? null : (
                  <>
                    , last used <RelativeTime value={s.lastSeenAt} />
                  </>
                )}
              </div>
            </div>
            {s.current ? null : (
              <Button size="sm" variant="ghost" disabled={busy} onClick={() => void end(() => api.delete(`/auth/sessions/${s.id}`))}>
                Sign out
              </Button>
            )}
          </li>
        ))}
      </ul>
      {error || sessions.error ? (
        <div className="p-3">
          <Problem>{error || errorMessage(sessions.error)}</Problem>
        </div>
      ) : null}
    </Card>
  );
}

const LATER = "sciat-key-later";
const askedLately = () => {
  try {
    return Date.now() - Number(localStorage.getItem(LATER)) < 14 * 86_400_000;
  } catch {
    return true;
  }
};

/** For people who still sign in with a password: once in a while, the better way. */
export function KeyNudge() {
  const { me } = useSession();
  const [quiet, setQuiet] = useState(askedLately);
  if (quiet || me.session?.method !== "password" || me.user?.keys !== 0) return null;
  const later = () => {
    setQuiet(true);
    try {
      localStorage.setItem(LATER, String(Date.now()));
    } catch {
      /* storage is off */
    }
  };
  return (
    <div className="mb-3 flex items-center gap-4 rounded border border-line bg-surface px-3 py-2.5 shadow-card">
      <KeyShape id={me.user.id} className="hidden h-6 text-brand sm:block" />
      <p className="min-w-0 flex-1 text-sm text-fg">
        <strong className="font-semibold">Sign in with a key.</strong> No e-mail address, no password, nothing to steal. It takes about a minute.
      </p>
      <Link to="/setup" className={`${LINK} font-medium`}>
        Get my key
      </Link>
      <IconButton icon={X} size={14} label="Not now" onClick={later} />
    </div>
  );
}
