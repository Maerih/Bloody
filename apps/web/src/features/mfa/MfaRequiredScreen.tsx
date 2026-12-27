import { LogOut } from "lucide-react";
import { useState } from "react";
import { useNavigate } from "react-router-dom";
import { useLogout } from "../../api/hooks";
import type { MeResponse } from "../../api/types";
import { Button } from "../../components";
import { rememberWay } from "../keys/api";
import { KeySetup } from "../keys/KeySetup";
import { Heading, LINK, SignInFrame } from "../keys/parts";
import { MfaSetup } from "./MfaSetup";

/**
 * Shown instead of the console to someone who came through a registration link and has no key yet, or
 * whose account no longer accepts a password alone. The API answers nothing else until they are done.
 */
export function MfaRequiredScreen({ me, onDone }: { me: MeResponse; onDone: () => void }) {
  const logout = useLogout();
  const navigate = useNavigate();
  const [app, setApp] = useState(false);
  const signOut = (
    <div className="border-t border-line pt-3">
      <Button variant="ghost" size="sm" icon={LogOut} loading={logout.isPending} onClick={() => logout.mutate(undefined, { onSettled: () => navigate("/login", { replace: true }) })}>
        Sign out
      </Button>
    </div>
  );
  return (
    <SignInFrame keyId={me.user?.id}>
      <div className="space-y-6">
        {me.user?.registering ? null : <p className="rounded border border-line bg-primary-soft px-3 py-2 text-sm text-fg">{me.account.name} no longer accepts a password alone. Make your key to continue.</p>}
        {app ? (
          <>
            <Heading title="Connect your phone">You keep your password. From now on it also needs a code from an app on your phone.</Heading>
            <MfaSetup narrow onDone={onDone} onCancel={() => setApp(false)} />
          </>
        ) : (
          <KeySetup
            me={me}
            otherwise={
              <>
                {me.user?.hasPassword ? (
                  <button type="button" className={`block ${LINK}`} onClick={() => setApp(true)}>
                    Keep my password and add an authenticator app
                  </button>
                ) : null}
                {signOut}
              </>
            }
            onDone={(way) => {
              rememberWay(way);
              onDone();
            }}
          />
        )}
      </div>
    </SignInFrame>
  );
}
