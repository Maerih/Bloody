import { act, fireEvent, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { makeMe, USER_ID } from "../../test/fixtures";
import { mockApi, renderApp, renderWithSession } from "../../test/utils";
import { GiveAccessDialog } from "./AccessLink";
import { newWrittenKey, prove, readWrittenKey } from "./keys";
import { KeyNudge, SignInSecurity } from "./SignInSecurity";

const ORIGIN = window.location.origin;
const ask = { challenge: "Y2hhbGxlbmdl", origin: ORIGIN, domain: "localhost", passkeys: true };
const unauthorized = { status: 401, body: { error: { code: "unauthorized", message: "Sign in" } } };
const user = (more: object = {}) => ({ id: USER_ID, email: "analyst@example.test", displayName: "Test Analyst", mfaEnabled: true, hasPassword: true, hasPasskey: false, keys: 1, ...more });
const session = { id: "s1", method: "password" as const, mfaVerified: true };
const key = (more: object = {}) => ({ id: "k1", kind: "passkey", name: "Phone", synced: false, credentialId: "cred-1", createdAt: "2026-12-01T10:00:00Z", lastUsedAt: null, lastIp: null, here: false, ...more });
const type = (label: RegExp, value: string) => fireEvent.change(screen.getByLabelText(label), { target: { value } });

/** /auth/me before and after signing in. */
const profileBehind = (door: { open: boolean }) => ({
  get status() {
    return door.open ? 200 : 401;
  },
  body: () => (door.open ? makeMe() : unauthorized.body),
});

afterEach(() => window.history.replaceState(null, "", "/"));

describe("the spare key on paper", () => {
  it("is read back however it is typed, and leads to the same signing key", async () => {
    const text = await newWrittenKey();
    expect(text).toMatch(/^([0-9A-HJKMNP-TV-Z]{4}-){7}[0-9A-HJKMNP-TV-Z]{4}$/);
    const a = await readWrittenKey(text);
    const b = await readWrittenKey(text.toLowerCase().replaceAll("-", " ").replaceAll("0", "o").replaceAll("1", "l"));
    expect(b.id).toBe(a.id);
    expect(await prove(b, "signin", ask)).toEqual(await prove(a, "signin", ask));
  });

  it("notices a typing mistake, and never signs for another address", async () => {
    const text = await newWrittenKey();
    const wrong = (text[0] === "A" ? "B" : "A") + text.slice(1);
    await expect(readWrittenKey(wrong)).rejects.toThrow("not a complete key");
    await expect(readWrittenKey("ABCD")).rejects.toThrow("not a complete key");
    await expect(prove(await readWrittenKey(text), "signin", { ...ask, origin: "https://evil.example" })).rejects.toThrow("works only at");
  });
});

describe("signing in", () => {
  it("opens with the spare key and a code, and offers it first the next time", async () => {
    const text = await newWrittenKey();
    const door = { open: false };
    const { calls } = mockApi({
      "/auth/me": profileBehind(door),
      "POST /auth/keys/challenge": ask,
      "POST /auth/keys/signin": () => {
        door.open = true;
        return { token: "t" };
      },
    });
    renderApp("/login");
    fireEvent.click(await screen.findByRole("button", { name: "Type my spare key" }));
    type(/^Spare key/, text);
    type(/^Code/, "123456");
    await waitFor(() => expect(calls.find((c) => c.path === "/auth/keys/signin")?.body).toMatchObject({ challenge: ask.challenge, code: "123456", proof: { id: expect.any(String), signature: expect.any(String) } }));
    await waitFor(() => expect(localStorage.getItem("sciat-way")).toBe("written"));
  });

  it("asks for the app's code only once the password was right, and points people with a key to it", async () => {
    const { calls } = mockApi({ "/auth/me": unauthorized, "POST /auth/login": { mfaRequired: true } });
    renderApp("/login");
    await screen.findByLabelText(/^Work email/);
    type(/^Work email/, "a@example.test");
    type(/^Password/, "secret");
    fireEvent.click(screen.getByRole("button", { name: "Sign in" }));
    expect(await screen.findByRole("heading", { name: "Enter your code" })).toBeInTheDocument();
    expect(calls.find((c) => c.path === "/auth/login")?.body).toEqual({ email: "a@example.test", password: "secret", browserKey: expect.any(String) });
    fireEvent.click(screen.getByRole("button", { name: /recovery code/ }));
    type(/^Recovery code/, "aaaa-bbbb-cccc");
    fireEvent.click(screen.getByRole("button", { name: "Sign in" }));
    await waitFor(() => expect(calls.filter((c) => c.path === "/auth/login").at(-1)?.body).toMatchObject({ totp: "aaaa-bbbb-cccc" }));
  });

  it("sends someone whose account opens with a key to their key", async () => {
    mockApi({ "/auth/me": unauthorized, "POST /auth/login": { status: 401, body: { error: { code: "key_required", message: "key" } } } });
    renderApp("/login");
    await screen.findByLabelText(/^Work email/);
    type(/^Work email/, "a@example.test");
    type(/^Password/, "secret");
    fireEvent.click(screen.getByRole("button", { name: "Sign in" }));
    expect(await screen.findByText("This account opens with a key, not with a password alone.")).toBeInTheDocument();
  });

  it("shows a phone what to scan and the number, and goes in when it approves", async () => {
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
    try {
      const door = { open: false };
      mockApi({
        "/auth/me": profileBehind(door),
        "POST /auth/phone": { id: "p1", secret: "x", number: "42", url: `${ORIGIN}/phone#p1`, seconds: 180 },
        "POST /auth/phone/p1/collect": () => {
          door.open = true;
          return { status: "approved", session: {} };
        },
      });
      renderApp("/login");
      const flush = () => act(() => vi.advanceTimersByTimeAsync(50));
      for (let i = 0; i < 40 && !screen.queryByRole("button", { name: "Use my phone" }); i++) await flush();
      fireEvent.click(screen.getByRole("button", { name: "Use my phone" }));
      for (let i = 0; i < 10 && !screen.queryByText("42"); i++) await flush();
      expect(screen.getByRole("img", { name: "QR code for your phone" })).toBeInTheDocument();
      expect(screen.getByText("42")).toBeInTheDocument();
      await act(() => vi.advanceTimersByTimeAsync(1600));
      expect(localStorage.getItem("sciat-way")).toBe("phone");
    } finally {
      vi.useRealTimers();
    }
  });

  it("explains a registration link that is not complete", async () => {
    mockApi({ "/auth/me": unauthorized });
    renderApp("/register");
    expect(await screen.findByRole("heading", { name: "This link is not complete" })).toBeInTheDocument();
  });
});

describe("a phone that scanned a computer's code", () => {
  const question = { ...ask, purpose: "confirm", action: "create an API key", status: "waiting", browser: "Firefox on Linux", ip: "10.0.0.7", sameNetwork: false };

  it("says who is asking, for what, and can refuse", async () => {
    window.history.replaceState(null, "", "/phone#p1");
    const { calls } = mockApi({ "/auth/phone/p1": question, "POST /auth/phone/p1/refuse": {} });
    renderApp("/phone");
    expect(await screen.findByRole("heading", { name: "Is this you?" })).toBeInTheDocument();
    expect(screen.getByText("create an API key")).toBeInTheDocument();
    expect(screen.getByText("Firefox on Linux")).toBeInTheDocument();
    expect(screen.getByText(/On another network than this phone/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Yes, confirm" })).toBeDisabled();
    fireEvent.click(screen.getByRole("button", { name: "No, this is not me" }));
    expect(await screen.findByRole("heading", { name: "Refused" })).toBeInTheDocument();
    expect(calls.some((c) => c.path === "/auth/phone/p1/approve")).toBe(false);
  });
});

describe("Preferences: signing in", () => {
  const sessions = { items: [{ id: "s1", current: true, method: "password", browser: "Firefox on Linux", key: null, ip: "10.0.0.7", createdAt: "2026-12-01T10:00:00Z", lastSeenAt: "2026-12-01T10:00:00Z" }, { id: "s2", current: false, method: "key", browser: "Chrome on Android", key: "Phone", ip: "10.0.0.8", createdAt: "2026-12-01T10:00:00Z", lastSeenAt: "2026-12-01T10:00:00Z" }] };

  it("warns about a single key, renames and removes keys, and signs out other browsers", async () => {
    const { calls } = mockApi({ "/auth/keys": { items: [key()] }, "/auth/sessions": sessions, "PATCH /auth/keys/k1": key({ name: "My phone" }), "DELETE /auth/keys/k1": { status: 204, body: null }, "DELETE /auth/sessions/s2": { status: 204, body: null } });
    renderWithSession(<SignInSecurity />, { me: makeMe({ user: user(), session }) });
    expect(await screen.findByText(/You have one key, in one place/)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Switch off my password" })).not.toBeInTheDocument();
    expect(await screen.findByText(/Opened with “Phone”/)).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Rename Phone" }));
    type(/^Name/, "My phone");
    fireEvent.click(screen.getByRole("button", { name: "Save" }));
    await waitFor(() => expect(calls.find((c) => c.method === "PATCH")?.body).toEqual({ name: "My phone" }));
    fireEvent.click(await screen.findByRole("button", { name: /^Remove / }));
    fireEvent.click(within(await screen.findByRole("dialog")).getByRole("button", { name: "Remove it" }));
    await waitFor(() => expect(calls.some((c) => c.method === "DELETE" && c.path === "/auth/keys/k1")).toBe(true));
    fireEvent.click(screen.getByRole("button", { name: "Sign out" }));
    await waitFor(() => expect(calls.some((c) => c.method === "DELETE" && c.path === "/auth/sessions/s2")).toBe(true));
  });

  it("offers to switch the password off once losing one device cannot lock the person out", async () => {
    const { calls } = mockApi({ "/auth/keys": { items: [key({ synced: true })] }, "/auth/sessions": sessions, "POST /auth/password/off": { status: 204, body: null } });
    renderWithSession(<SignInSecurity />, { me: makeMe({ user: user(), session }) });
    fireEvent.click(await screen.findByRole("button", { name: "Switch off my password" }));
    await waitFor(() => expect(calls.some((c) => c.path === "/auth/password/off")).toBe(true));
    expect(screen.queryByText(/You have one key, in one place/)).not.toBeInTheDocument();
  });

  it("reminds people with only a password, until they say not now", () => {
    mockApi({});
    const me = makeMe({ user: user({ keys: 0 }), session });
    const { unmount } = renderWithSession(<KeyNudge />, { me });
    expect(screen.getByRole("link", { name: "Get my key" })).toHaveAttribute("href", "/setup");
    fireEvent.click(screen.getByRole("button", { name: "Not now" }));
    expect(screen.queryByText("Sign in with a key.")).not.toBeInTheDocument();
    unmount();
    renderWithSession(<KeyNudge />, { me });
    expect(screen.queryByText("Sign in with a key.")).not.toBeInTheDocument();
  });
});

describe("administrators", () => {
  it("give someone a fresh start, and get the link to pass on", async () => {
    const { calls } = mockApi({ "POST /users/u9/link": { url: "https://soc.example.test/register#abc", hours: 24 } });
    renderWithSession(<GiveAccessDialog person={{ id: "u9", name: "Amina" }} onClose={() => undefined} />);
    fireEvent.click(screen.getByRole("radio", { name: /Start over/ }));
    fireEvent.click(screen.getByRole("button", { name: "Start over and make the link" }));
    expect(await screen.findByText("https://soc.example.test/register#abc")).toBeInTheDocument();
    expect(calls.find((c) => c.method === "POST")?.body).toEqual({ reset: true });
  });
});

describe("Is this you?", () => {
  it("names the action, takes a code, and sends the same request again", async () => {
    let confirmed = false;
    const refused = new Response(JSON.stringify({ error: { code: "mfa_step_up_required", message: "Confirm", details: { action: "add a user", challenge: "c1", with: ["code"] } } }), { status: 403, headers: { "content-type": "application/json" } });
    const { fetchMock, calls } = mockApi({
      "/auth/me": makeMe({ user: user(), session }),
      "/auth/keys": { items: [key({ synced: true })] },
      "/auth/sessions": { items: [] },
      "POST /auth/mfa/verify": () => {
        confirmed = true;
        return {};
      },
      "POST /auth/password/off": { status: 204, body: null },
    });
    const plain = fetchMock.getMockImplementation()!;
    fetchMock.mockImplementation(async (input, init) => (String(input).endsWith("/auth/password/off") && !confirmed ? refused.clone() : plain(input, init)));
    renderApp("/preferences");
    fireEvent.click(await screen.findByRole("button", { name: "Switch off my password" }, { timeout: 5000 }));
    const dialog = await screen.findByRole("dialog", { name: "Is this you?" });
    expect(dialog).toHaveTextContent("You are about to add a user.");
    expect(within(dialog).queryByRole("button", { name: /with my key/ })).not.toBeInTheDocument();
    fireEvent.change(within(dialog).getByLabelText(/^Code/), { target: { value: "123456" } });
    await waitFor(() => expect(calls.some((c) => c.path === "/auth/password/off")).toBe(true));
    expect(calls.find((c) => c.path === "/auth/mfa/verify")?.body).toEqual({ code: "123456" });
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
  });
});
