import { Link, Navigate, useNavigate } from "react-router-dom";
import { errorMessage } from "../api/client";
import { useMe } from "../api/hooks";
import { useEnter } from "../features/keys/hooks";
import { KeySetup } from "../features/keys/KeySetup";
import { LINK, Problem, SignInFrame } from "../features/keys/parts";
import { useDocumentTitle } from "../hooks/useDocumentTitle";

/** Making a key when already signed in. */
export default function KeySetupPage() {
  useDocumentTitle("Get your key");
  const me = useMe();
  const enter = useEnter();
  const navigate = useNavigate();
  if (me.error?.status === 401) return <Navigate to="/login?next=/setup" replace />;
  return (
    <SignInFrame keyId={me.data?.user?.id}>
      {me.isError ? <Problem>{errorMessage(me.error)}</Problem> : null}
      {me.data ? (
        <KeySetup
          me={me.data}
          onDone={(way) => void enter(way).then(() => navigate("/preferences", { replace: true }))}
          otherwise={
            <Link to="/preferences" className={`block ${LINK}`}>
              Back to Preferences
            </Link>
          }
        />
      ) : null}
    </SignInFrame>
  );
}
