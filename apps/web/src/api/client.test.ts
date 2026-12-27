import { afterEach, describe, expect, it, vi } from "vitest";
import { api, ApiError, buildUrl, filenameFromDisposition, readCookie, setStepUpHandler, setUnauthorizedHandler } from "./client";
import { normalizeSearchResponse } from "./hooks";
import { mockApi } from "../test/utils";

// The test environment has no IndexedDB to keep a real key in.
vi.mock("../features/keys/keys", async (original) => ({ ...(await original<object>()), signRenewal: async () => "signed" }));

afterEach(() => {
  document.cookie = "bloody_csrf=; expires=Thu, 01 Jan 1970 00:00:00 GMT; path=/";
  setUnauthorizedHandler(null);
  setStepUpHandler(null);
});

describe("buildUrl", () => {
  it("prefixes /api/v1 and drops empty params", () => {
    expect(buildUrl("/incidents", { organizationId: null, q: "", limit: 50, severity: ["critical", "high"] })).toBe(
      "/api/v1/incidents?limit=50&severity=critical%2Chigh",
    );
    expect(buildUrl("auth/me")).toBe("/api/v1/auth/me");
  });
});

describe("api client", () => {
  it("sends credentials and the CSRF header on mutations only", async () => {
    document.cookie = "bloody_csrf=tok%20123; path=/";
    const { calls } = mockApi({ "/auth/me": { ok: true }, "POST /organizations": { id: "1" } });
    await api.get("/auth/me");
    await api.post("/organizations", { name: "x" });
    const [get, post] = calls;
    expect(get!.init.credentials).toBe("include");
    expect((get!.init.headers as Record<string, string>)["x-csrf-token"]).toBeUndefined();
    expect((post!.init.headers as Record<string, string>)["x-csrf-token"]).toBe("tok 123");
    expect((post!.init.headers as Record<string, string>)["Content-Type"]).toBe("application/json");
    expect(post!.body).toEqual({ name: "x" });
  });

  it("parses the uniform error envelope into ApiError", async () => {
    mockApi({ "/incidents/x": { status: 403, body: { error: { code: "forbidden", message: "Nope", requestId: "req-1" } } } });
    const err = await api.get("/incidents/x").catch((e: unknown) => e);
    expect(err).toBeInstanceOf(ApiError);
    expect((err as ApiError).status).toBe(403);
    expect((err as ApiError).code).toBe("forbidden");
    expect((err as ApiError).requestId).toBe("req-1");
    expect((err as ApiError).isForbidden).toBe(true);
  });

  it("invokes the unauthorized handler on 401 unless skipped", async () => {
    mockApi({ "/incidents": { status: 401, body: { error: { code: "unauthorized", message: "expired" } } } });
    const handler = vi.fn();
    setUnauthorizedHandler(handler);
    await expect(api.get("/incidents")).rejects.toBeInstanceOf(ApiError);
    expect(handler).toHaveBeenCalledTimes(1);
    await expect(api.get("/incidents", { skipAuthRedirect: true })).rejects.toBeInstanceOf(ApiError);
    expect(handler).toHaveBeenCalledTimes(1);
  });

  it("maps network failures to a status-0 ApiError", async () => {
    vi.stubGlobal("fetch", vi.fn().mockRejectedValue(new TypeError("Failed to fetch")));
    const err = (await api.get("/x").catch((e: unknown) => e)) as ApiError;
    expect(err.isNetworkError).toBe(true);
  });

  it("asks once on step-up, then re-sends the request", async () => {
    const stepUp = { status: 403, body: { error: { code: "mfa_step_up_required", message: "Confirm it is you" } } };
    const responses = [stepUp, { status: 201, body: { id: "k1" } }, stepUp, stepUp];
    const fetch = vi.fn(async () => {
      const r = responses.shift()!;
      return new Response(JSON.stringify(r.body), { status: r.status, headers: { "content-type": "application/json" } });
    });
    vi.stubGlobal("fetch", fetch);
    const handler = vi.fn().mockResolvedValue("code");
    setStepUpHandler(handler);
    await expect(api.post("/api-keys", { name: "k" })).resolves.toEqual({ id: "k1" });
    expect(handler).toHaveBeenCalledTimes(1);
    expect(fetch).toHaveBeenCalledTimes(2);
    // Still refused after confirming: the error surfaces instead of prompting forever.
    const err = (await api.post("/api-keys", { name: "k" }).catch((e: unknown) => e)) as ApiError;
    expect(err.code).toBe("mfa_step_up_required");
    expect(handler).toHaveBeenCalledTimes(2);
    expect(fetch).toHaveBeenCalledTimes(4);
  });

  it("tells the person which action it is, and answers waiting requests with one code but not with one key", async () => {
    const refused = (action: string) => ({ error: { code: "mfa_step_up_required", message: "Confirm", details: { action, challenge: "c", with: ["passkey", "code"] } } });
    const confirmed = new Set<string>();
    vi.stubGlobal(
      "fetch",
      vi.fn(async (url: string) => {
        const ok = confirmed.has(url) || confirmed.has("all");
        return new Response(JSON.stringify(ok ? { ok: true } : refused(url)), { status: ok ? 200 : 403, headers: { "content-type": "application/json" } });
      }),
    );
    const asked: string[] = [];
    const answerWith = (how: "key" | "code") =>
      setStepUpHandler(async (ask) => {
        asked.push(ask.action);
        confirmed.add(how === "code" ? "all" : ask.action);
        return how;
      });
    answerWith("key");
    await Promise.all([api.post("/a"), api.post("/b")]);
    expect(asked).toEqual(["/api/v1/a", "/api/v1/b"]);
    asked.length = 0;
    confirmed.clear();
    answerWith("code");
    await Promise.all([api.post("/a"), api.post("/b")]);
    expect(asked).toEqual(["/api/v1/a"]);
  });

  it("renews a session unseen, once for every request that notices", async () => {
    let fresh = false;
    let renewals = 0;
    const redirect = vi.fn();
    setUnauthorizedHandler(redirect);
    const respond = (status: number, body: unknown) => new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
    vi.stubGlobal(
      "fetch",
      vi.fn(async (url: string, init: RequestInit) => {
        if (url.endsWith("/auth/renew") && init.method === "POST") {
          renewals++;
          fresh = true;
          return respond(200, {});
        }
        if (url.endsWith("/auth/renew")) return respond(200, { sessionId: "s", nonce: "n" });
        return fresh ? respond(200, { ok: true }) : respond(401, { error: { code: "session_renew", message: "Renew" } });
      }),
    );
    await expect(Promise.all([api.get("/a"), api.get("/b"), api.post("/c")])).resolves.toEqual([{ ok: true }, { ok: true }, { ok: true }]);
    expect(renewals).toBe(1);
    expect(redirect).not.toHaveBeenCalled();
  });

  it("goes to sign-in when this browser cannot renew the session", async () => {
    const redirect = vi.fn();
    setUnauthorizedHandler(redirect);
    const { calls } = mockApi({
      "/a": { status: 401, body: { error: { code: "session_renew", message: "Renew" } } },
      "/auth/renew": { sessionId: "s", nonce: "n" },
      "POST /auth/renew": { status: 400, body: { error: { code: "key_problem", message: "no" } } },
    });
    await expect(api.get("/a")).rejects.toMatchObject({ code: "session_renew" });
    expect(redirect).toHaveBeenCalledTimes(1);
    expect(calls.filter((c) => c.path === "/a")).toHaveLength(1);
  });

  it("surfaces the step-up error when the person cancels", async () => {
    mockApi({ "POST /users/u1/password": { status: 403, body: { error: { code: "mfa_step_up_required", message: "Confirm it is you" } } } });
    setStepUpHandler(vi.fn().mockResolvedValue(false));
    await expect(api.post("/users/u1/password", { password: "x" })).rejects.toMatchObject({ code: "mfa_step_up_required" });
  });

  it("resolves 204 to undefined", async () => {
    mockApi({ "POST /auth/logout": { status: 204, body: null } });
    await expect(api.post("/auth/logout")).resolves.toBeUndefined();
  });
});

describe("helpers", () => {
  it("reads cookies", () => {
    expect(readCookie("b", "a=1; b=two%20words; c=3")).toBe("two words");
    expect(readCookie("z", "a=1")).toBeNull();
  });

  it("parses content-disposition filenames", () => {
    expect(filenameFromDisposition('attachment; filename="report.pdf"')).toBe("report.pdf");
    expect(filenameFromDisposition("attachment; filename*=UTF-8''r%C3%A9sum%C3%A9.pdf")).toBe("résumé.pdf");
    expect(filenameFromDisposition(null)).toBeNull();
  });

  it("normalizes search responses of different shapes", () => {
    expect(normalizeSearchResponse({ items: [{ kind: "incident", id: "i1", title: "Ransomware" }] })[0]).toMatchObject({
      kind: "incident",
      title: "Ransomware",
      href: "/incidents/i1",
    });
    const grouped = normalizeSearchResponse({ groups: [{ kind: "asset", items: [{ id: "a1", name: "dc01" }] }] });
    expect(grouped[0]).toMatchObject({ kind: "asset", title: "dc01", href: "/assets/a1" });
    // Unsafe external hrefs are replaced by the canonical in-app route.
    expect(normalizeSearchResponse([{ kind: "incident", id: "i2", title: "x", href: "//evil.example" }])[0]!.href).toBe("/incidents/i2");
    expect(normalizeSearchResponse("garbage")).toEqual([]);
  });
});
