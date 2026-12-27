import { ArrowUpRight } from "lucide-react";
import type { ReactNode } from "react";
import { api, ApiError, STEP_UP_REQUIRED } from "../../api/client";
import { useSession } from "../../app/session";
import { Button } from "../../components/Button";
import { Dialog } from "../../components/Overlay";
import { useAttempt } from "./hooks";

const declined = (err: unknown) => err instanceof ApiError && err.code === STEP_UP_REQUIRED;

/** Carry on in Kivuli as the same person, after one touch of the key. Null for people without an account there. */
export function useOpenKivuli(): { open: () => void; busy: boolean; problem: ReactNode } | null {
  const { me } = useSession();
  const { busy, error, run, clear } = useAttempt();
  if (!me.user?.kivuli) return null;
  const open = () =>
    void run(async () => {
      const { url } = await api.post<{ url: string }>("/auth/kivuli", {});
      if (!/^https?:\/\//i.test(url)) throw new Error("Kivuli answered with an address that cannot be opened.");
      window.location.assign(url);
    }, declined);
  const problem = (
    <Dialog open={error !== ""} onClose={clear} title="Kivuli did not open" size="sm" footer={<Button onClick={clear}>Close</Button>}>
      <p className="text-sm">{error}</p>
    </Dialog>
  );
  return { open, busy, problem };
}

export function OpenKivuliButton() {
  const kivuli = useOpenKivuli();
  if (!kivuli) return null;
  return (
    <>
      <Button size="sm" icon={ArrowUpRight} loading={kivuli.busy} onClick={kivuli.open}>
        Open Kivuli
      </Button>
      {kivuli.problem}
    </>
  );
}
