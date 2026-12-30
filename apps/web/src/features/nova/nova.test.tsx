import { fireEvent, screen, waitFor } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { makeMe, ORG_A } from "../../test/fixtures";
import { mockApi, renderWithSession } from "../../test/utils";
import { NovaPanel } from "./NovaPanel";
import { NovaSwitch } from "./NovaSwitch";

const INCIDENT = "00000000-0000-4000-8000-0000000000e1";
const PATH = `/incidents/${INCIDENT}/nova`;
const NOW = "2026-12-27T08:00:00.000Z";
const note = (extra: object = {}) => ({ id: "n1", state: "answered", question: true, askedBy: "Amina", body: "It **is** malware.\n\n- Check `run.ps1`\n- Call them", suggestions: [], createdAt: NOW, answeredAt: NOW, ...extra });
const isolate = { action: "isolate_endpoint", target: { kind: "asset", id: "a1", label: "fin-laptop-07" }, why: "It is reaching out", request: null };
const email = { action: "send_email", target: { kind: "incident", id: INCIDENT, label: "#7" }, why: "They should know", subject: "Your laptop", body: "Please unplug it.", request: null };
const panel = () => <NovaPanel incidentId={INCIDENT} organizationId={ORG_A} />;

describe("NovaPanel", () => {
  it("asks, says it is reading, and offers no second question meanwhile", async () => {
    let notes: object[] = [];
    const { calls } = mockApi({
      [PATH]: () => ({ connected: true, allowed: true, notes }),
      [`POST ${PATH}`]: () => ({ connected: true, allowed: true, notes: (notes = [note({ state: "asked", body: null, answeredAt: null })]) }),
    });
    renderWithSession(panel());
    fireEvent.click(await screen.findByRole("button", { name: "Ask NOVA" }));
    expect(await screen.findByText(/NOVA is reading this incident/)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /Ask/ })).not.toBeInTheDocument();
    expect(calls.filter((c) => c.method === "POST")).toHaveLength(1);
  });

  it("shows the answer and turns a suggestion into a request that waits for approval", async () => {
    let request: object | null = null;
    const { calls } = mockApi({
      [PATH]: () => ({ connected: true, allowed: true, notes: [note({ suggestions: [{ ...isolate, request }, email] })] }),
      [`POST ${PATH}/n1/suggestions/0`]: () => ((request = { id: "r1", status: "pending_approval" }), {}),
      [`POST ${PATH}/n1/suggestions/1`]: {},
    });
    renderWithSession(panel());
    expect((await screen.findByText("is")).tagName).toBe("STRONG");
    expect(screen.getByText("run.ps1").tagName).toBe("CODE");
    expect(screen.getByText(/asked by Amina/)).toBeInTheDocument();
    expect(screen.getByText("Cut fin-laptop-07 off from the network")).toBeInTheDocument();
    // An email is read before it can be asked for.
    expect(screen.getAllByRole("button", { name: "Ask for approval" })).toHaveLength(1);
    fireEvent.click(screen.getByRole("button", { name: "Ask for approval" }));
    expect(await screen.findByRole("link", { name: "Approvals" })).toHaveAttribute("href", "/soar/approvals");
    fireEvent.click(screen.getByRole("button", { name: "Read and edit" }));
    fireEvent.change(screen.getByLabelText("Message"), { target: { value: "Please unplug it now." } });
    fireEvent.click(screen.getByRole("button", { name: "Ask for approval" }));
    await waitFor(() => expect(calls.find((c) => c.path.endsWith("/suggestions/1"))?.body).toEqual({ subject: "Your laptop", body: "Please unplug it now." }));
  });

  it("shows why there is no answer", async () => {
    mockApi({ [PATH]: { connected: true, allowed: true, notes: [note({ state: "failed", body: "NOVA is not set up on this server" })] } });
    renderWithSession(panel());
    expect(await screen.findByText("NOVA is not set up on this server")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Ask again" })).toBeInTheDocument();
  });

  it("points an administrator to the switch while NOVA is off", async () => {
    mockApi({ [PATH]: { connected: true, allowed: false, notes: [] } });
    renderWithSession(panel());
    expect(await screen.findByRole("link", { name: "Open the client's page" })).toHaveAttribute("href", `/organizations?id=${ORG_A}`);
    expect(screen.queryByRole("button")).not.toBeInTheDocument();
  });

  it("asks nothing for someone who works for the client", async () => {
    const { calls } = mockApi({ [PATH]: { connected: true, allowed: true, notes: [note()] } });
    renderWithSession(panel(), { me: makeMe({ bindings: [{ role: "org_admin", organizationId: ORG_A }] }) });
    await new Promise((r) => setTimeout(r, 50));
    expect(screen.queryByLabelText("NOVA")).not.toBeInTheDocument();
    expect(calls.filter((c) => c.path.includes("nova"))).toEqual([]);
  });
});

describe("NovaSwitch", () => {
  it("says what leaves before it is switched on, and stops in one press", async () => {
    let nova = false;
    const { calls } = mockApi({
      [`/intel/kivuli/organizations/${ORG_A}`]: () => ({ connected: true, client: null, email: false, nova }),
      [`PUT /organizations/${ORG_A}/nova`]: ({ body }: { body: unknown }) => ((nova = (body as { allowed: boolean }).allowed), { allowed: nova }),
    });
    renderWithSession(<NovaSwitch organizationId={ORG_A} name="Acme Bank" />);
    fireEvent.click(await screen.findByRole("button", { name: "Allow NOVA" }));
    expect(screen.getByText(/company that runs its AI model/)).toBeInTheDocument();
    expect(calls.some((c) => c.method === "PUT")).toBe(false);
    fireEvent.click(screen.getByRole("button", { name: "Allow NOVA for Acme Bank" }));
    fireEvent.click(await screen.findByRole("button", { name: "Stop NOVA for this client" }));
    await screen.findByRole("button", { name: "Allow NOVA" });
    expect(calls.filter((c) => c.method === "PUT").map((c) => c.body)).toEqual([{ allowed: true }, { allowed: false }]);
  });

  it("cannot be changed by an analyst", async () => {
    mockApi({ [`/intel/kivuli/organizations/${ORG_A}`]: { connected: true, client: null, email: false, nova: true } });
    renderWithSession(<NovaSwitch organizationId={ORG_A} name="Acme Bank" />, { me: makeMe({ bindings: [{ role: "soc_analyst_t2", organizationId: null }] }) });
    expect(await screen.findByText("Allowed")).toBeInTheDocument();
    expect(screen.queryByRole("button")).not.toBeInTheDocument();
  });
});
