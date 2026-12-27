import { useEffect } from "react";
import { Navigate, useNavigate } from "react-router-dom";
import { api } from "../api/client";
import { useMe } from "../api/hooks";
import type { MeResponse } from "../api/types";
import { openLink } from "../features/keys/api";
import { useEnter } from "../features/keys/hooks";
import { KeySetup } from "../features/keys/KeySetup";
import { Heading, SignInFrame, useSecret } from "../features/keys/parts";
import { useDocumentTitle } from "../hooks/useDocumentTitle";

/** Where a registration link leads: one button, and this device has a key. No e-mail address, no password. */
export default function RegisterPage() {
  useDocumentTitle("Get your key");
  const token = useSecret();
  const enter = useEnter();
  const navigate = useNavigate();
  useEffect(() => {
    if (token) window.history.replaceState(window.history.state, "", "/register"); // not left in the address bar or the history
  }, [token]);
  return (
    <SignInFrame keyId={token || undefined}>
      {token ? (
        <KeySetup
          open={async () => {
            await openLink(token);
            return api.get<MeResponse>("/auth/me", { skipAuthRedirect: true });
          }}
          onDone={(way) => void enter(way).then(() => navigate("/", { replace: true }))}
        />
      ) : (
        <WithoutLink />
      )}
    </SignInFrame>
  );
}

/** Reloaded half-way: the link is used up, but this browser may still finish. */
function WithoutLink() {
  const me = useMe();
  if (me.isPending) return null;
  if (me.data?.user?.registering) return <Navigate to="/" replace />;
  return <Heading title="This link is not complete">Open the whole link you were sent. If it still does not work, ask an administrator for a new one: each link works once.</Heading>;
}
