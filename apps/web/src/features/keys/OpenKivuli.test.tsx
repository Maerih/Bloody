import { fireEvent, screen, waitFor } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { HamburgerMenu } from "../../layout/HamburgerMenu";
import { makeMe, USER_ID } from "../../test/fixtures";
import { mockApi, renderWithSession } from "../../test/utils";

const refusal = (code: string, message: string) => ({ status: 409, body: { error: { code, message } } });
const person = (kivuli: boolean) => makeMe({ user: { id: USER_ID, email: "amina@example.test", displayName: "Amina", mfaEnabled: true, kivuli } });
const openMenu = () => fireEvent.click(screen.getByRole("button", { name: "Main menu" }));

describe("Open Kivuli", () => {
  it("is offered only to people who have an account there", () => {
    mockApi({});
    const { unmount } = renderWithSession(<HamburgerMenu />, { me: person(false) });
    openMenu();
    expect(screen.queryByRole("menuitem", { name: "Open Kivuli" })).not.toBeInTheDocument();
    unmount();
    renderWithSession(<HamburgerMenu />, { me: person(true) });
    openMenu();
    expect(screen.getByRole("menuitem", { name: "Open Kivuli" })).toBeInTheDocument();
  });

  it("says what went wrong after the menu has closed", async () => {
    mockApi({ "POST /auth/kivuli": refusal("kivuli_unreachable", "Kivuli could not answer just now. Try again in a minute.") });
    renderWithSession(<HamburgerMenu />, { me: person(true) });
    openMenu();
    fireEvent.click(screen.getByRole("menuitem", { name: "Open Kivuli" }));
    expect(await screen.findByRole("dialog", { name: "Kivuli did not open" })).toHaveTextContent("Try again in a minute");
    fireEvent.click(screen.getAllByRole("button", { name: "Close" }).at(-1)!);
    await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());
  });

  it("never follows an address that is not a web page", async () => {
    mockApi({ "POST /auth/kivuli": { url: "javascript:alert(1)" } });
    renderWithSession(<HamburgerMenu />, { me: person(true) });
    openMenu();
    fireEvent.click(screen.getByRole("menuitem", { name: "Open Kivuli" }));
    expect(await screen.findByRole("dialog", { name: "Kivuli did not open" })).toHaveTextContent("cannot be opened");
  });
});
