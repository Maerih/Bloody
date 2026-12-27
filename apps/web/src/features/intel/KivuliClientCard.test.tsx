import { fireEvent, screen, waitFor } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { makeMe, ORG_A } from "../../test/fixtures";
import { mockApi, renderWithSession } from "../../test/utils";
import { KivuliClientCard } from "./KivuliClientCard";

const PATH = `/intel/kivuli/organizations/${ORG_A}`;
const client = { client_id: 5, name: "Acme Bank", url: "https://kivuli.example/clients/5", domains: ["acme.example"], open_alerts: 4, urgent_alerts: 1, leaked_logins: 9, grade: "C", contact: ["it@acme.example"] };

describe("KivuliClientCard", () => {
  it("shows the outside view and sets up the client's confirmed address in one press", async () => {
    let email = false;
    const { calls } = mockApi({
      [PATH]: () => ({ connected: true, client, email }),
      "POST /notifications/channels": () => ((email = true), { id: "ch-1" }),
    });
    renderWithSession(<KivuliClientCard organizationId={ORG_A} />);
    expect(await screen.findByText("Open alerts, 1 urgent")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: /Open in Kivuli/ })).toHaveAttribute("href", client.url);
    fireEvent.click(screen.getByRole("button", { name: "Use this address" }));
    await waitFor(() => expect(screen.queryByText(/No email address is set up/)).not.toBeInTheDocument());
    expect(calls.find((c) => c.method === "POST")?.body).toEqual({ organizationId: ORG_A, name: "Acme Bank contact", kind: "email", config: { to: ["it@acme.example"] }, enabled: true });
  });

  it("says when Kivuli is not watching this organization", async () => {
    mockApi({ [PATH]: { connected: true, client: null, email: false } });
    renderWithSession(<KivuliClientCard organizationId={ORG_A} />);
    expect(await screen.findByText(/not watching for this organization's leaks/)).toBeInTheDocument();
  });

  it("asks nothing for someone who works for the client", async () => {
    const { calls } = mockApi({ [PATH]: { connected: true, client, email: true } });
    const { container } = renderWithSession(<KivuliClientCard organizationId={ORG_A} />, { me: makeMe({ bindings: [{ role: "customer_viewer", organizationId: ORG_A }] }) });
    await new Promise((r) => setTimeout(r, 50));
    expect(container.textContent).not.toContain("Seen from outside");
    expect(calls.filter((c) => c.path.includes("kivuli"))).toEqual([]);
  });
});
