import { fireEvent, screen, waitFor } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { makeMe, USER_ID } from "../../test/fixtures";
import { mockApi, renderApp, renderWithSession } from "../../test/utils";
import { MfaCard } from "./MfaCard";
import { MfaPolicyCard } from "./MfaPolicyCard";

const SECRET = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP";
const user = (mfaEnabled: boolean, mfaSetupRequired = false) => ({ id: USER_ID, email: "analyst@example.test", displayName: "Test Analyst", mfaEnabled, mfaSetupRequired, hasPassword: true });
const session = { id: "s1", method: "password" as const, mfaVerified: true };

function typeCode(code: string) {
  fireEvent.change(screen.getByRole("textbox", { name: /code/i }), { target: { value: code } });
}

describe("Authenticator app in Preferences", () => {
  it("connects an app: QR code, a code, then the recovery codes", async () => {
    const { calls } = mockApi({
      "POST /auth/mfa/totp/enroll": { secret: SECRET, otpauthUri: `otpauth://totp/SCIAT%3Aanalyst?secret=${SECRET}&issuer=SCIAT` },
      "POST /auth/mfa/totp/confirm": { mfaEnabled: true, recoveryCodes: ["aaaa-bbbb-cccc", "dddd-eeee-ffff"] },
      "/auth/me": makeMe({ user: user(true), session }),
    });
    renderWithSession(<MfaCard />, { me: makeMe({ user: user(false), session }) });
    expect(screen.getByText("Not connected")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Set up authenticator app" }));
    expect(await screen.findByRole("img", { name: "QR code for your authenticator app" })).toBeInTheDocument();
    expect(screen.getByTestId("mfa-secret")).toHaveTextContent("JBSW Y3DP EHPK 3PXP");

    expect(screen.getByRole("button", { name: "Connect" })).toBeDisabled();
    typeCode("12a3456"); // the sixth digit sends it
    await waitFor(() => expect(calls.find((c) => c.path === "/auth/mfa/totp/confirm")?.body).toEqual({ code: "123456" }));
    expect(await screen.findByTestId("recovery-codes")).toHaveTextContent("dddd-eeee-ffff");
    expect(calls.some((c) => c.path === "/auth/me")).toBe(false); // not until they are saved
    expect(screen.getByRole("button", { name: "I have saved them" })).toBeInTheDocument();
  });

  it("shows a wrong code and lets the person try again", async () => {
    mockApi({
      "POST /auth/mfa/totp/enroll": { secret: SECRET, otpauthUri: `otpauth://totp/x?secret=${SECRET}` },
      "POST /auth/mfa/totp/confirm": { status: 400, body: { error: { code: "invalid_mfa_code", message: "Invalid verification code" } } },
    });
    renderWithSession(<MfaCard />, { me: makeMe({ user: user(false), session }) });
    fireEvent.click(screen.getByRole("button", { name: "Set up authenticator app" }));
    await screen.findByRole("img", { name: /QR code/ });
    typeCode("000000");
    expect(await screen.findByText("Invalid verification code")).toBeInTheDocument();
    expect(screen.getByRole("textbox", { name: /code/i })).toHaveValue("");
  });

  it("disconnects the app with a code", async () => {
    const { calls } = mockApi({ "POST /auth/mfa/totp/disable": { mfaEnabled: false }, "/auth/me": makeMe({ user: user(false), session }) });
    renderWithSession(<MfaCard />, { me: makeMe({ user: user(true), session }) });
    expect(screen.getByText("Connected")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Disconnect…" }));
    typeCode("654321");
    fireEvent.click(screen.getByRole("button", { name: "Disconnect" }));
    await waitFor(() => expect(calls.find((c) => c.path === "/auth/mfa/totp/disable")?.body).toEqual({ code: "654321" }));
  });

  it("keeps the app when the account or a key needs it", () => {
    mockApi({});
    const me = makeMe({ user: user(true), session });
    renderWithSession(<MfaCard />, { me: { ...me, account: { ...me.account, requireMfa: true } } });
    expect(screen.getByText(/does not accept a password alone, so it stays connected/)).toBeInTheDocument();
    renderWithSession(<MfaCard needed />, { me: makeMe({ user: user(true), session }) });
    expect(screen.getByText(/browser keys and spare key work only together/)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Disconnect…" })).not.toBeInTheDocument();
  });
});

describe("When a password alone is not accepted", () => {
  it("shows only the way to a key or an app until one is set up", async () => {
    const me = makeMe({ user: user(false, true), session });
    mockApi({ "/auth/me": { ...me, account: { ...me.account, requireMfa: true } }, "POST /auth/mfa/totp/enroll": { secret: SECRET, otpauthUri: `otpauth://totp/x?secret=${SECRET}` } });
    renderApp("/");
    expect(await screen.findByRole("heading", { name: "Get your key" })).toBeInTheDocument();
    expect(screen.getByText(/Fixture Security no longer accepts a password alone/)).toBeInTheDocument();
    expect(await screen.findByRole("button", { name: "Sign out" })).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Keep my password and add an authenticator app" }));
    expect(await screen.findByRole("img", { name: /QR code/ })).toBeInTheDocument();
    expect(screen.queryByRole("navigation", { name: "Primary" })).not.toBeInTheDocument();
  });
});

describe("MFA policy (Users & Teams)", () => {
  it("lets an administrator with a key or app require it for everyone", async () => {
    const { calls } = mockApi({ "/auth/mfa/policy": { requireMfa: false, usersWithMfa: 3, usersWithoutMfa: 5 }, "PUT /auth/mfa/policy": { requireMfa: true } });
    renderWithSession(<MfaPolicyCard />, { me: makeMe({ user: user(true), session }) });
    expect(await screen.findByText("A password alone can open an account")).toBeInTheDocument();
    expect(screen.getByText(/3 people have a key or an authenticator app, 5 have neither/)).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Require a key or app for everyone" }));
    await waitFor(() => expect(calls.find((c) => c.method === "PUT")?.body).toEqual({ requireMfa: true }));
  });

  it("asks an administrator without either to set one up first", async () => {
    mockApi({ "/auth/mfa/policy": { requireMfa: false, usersWithMfa: 0, usersWithoutMfa: 4 } });
    renderWithSession(<MfaPolicyCard />, { me: makeMe({ user: user(false), session }) });
    expect(await screen.findByRole("button", { name: "Require a key or app for everyone" })).toBeDisabled();
    expect(screen.getByText("Make your own key, or connect an app, in Preferences first.")).toBeInTheDocument();
  });
});
