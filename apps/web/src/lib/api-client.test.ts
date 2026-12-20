import { afterEach, beforeEach, expect, it, vi } from "vitest";
beforeEach(() => {
  vi.resetModules();
});
afterEach(() => {
  vi.unstubAllGlobals();
  vi.unstubAllEnvs();
});
it("does not send credentials when the independent API is unconfigured", async () => {
  vi.stubEnv("VITE_API_BASE_URL", "");
  const fetchMock = vi.fn();
  vi.stubGlobal("fetch", fetchMock);
  const { rpc } = await import("./api-client");
  await expect(rpc("accessStatus")()).rejects.toThrow("not configured");
  expect(fetchMock).not.toHaveBeenCalled();
});
it("stores only the per-user session and sends it on subsequent API calls", async () => {
  vi.stubEnv("VITE_API_BASE_URL", "https://api.example");
  const fetchMock = vi
    .fn()
    .mockResolvedValueOnce(Response.json({ ok: true, sessionToken: "per-user-session" }))
    .mockResolvedValueOnce(Response.json({ state: "trial" }));
  vi.stubGlobal("fetch", fetchMock);
  const { rpc } = await import("./api-client");
  expect(await rpc("authenticate")()).toEqual({ ok: true });
  await rpc("accessStatus")();
  expect(fetchMock.mock.calls[1]?.[0]).toBe("https://api.example/api/accessStatus");
  expect(fetchMock.mock.calls[1]?.[1].headers.authorization).toBe("Bearer per-user-session");
});
it("clears the fallback on sign-out", async () => {
  vi.stubEnv("VITE_API_BASE_URL", "https://api.example");
  const fetchMock = vi
    .fn()
    .mockResolvedValueOnce(Response.json({ ok: true, sessionToken: "per-user-session" }))
    .mockResolvedValueOnce(Response.json({ ok: true }))
    .mockResolvedValueOnce(Response.json({}));
  vi.stubGlobal("fetch", fetchMock);
  const { rpc } = await import("./api-client");
  await rpc("authenticate")();
  await rpc("signOut")();
  await rpc("accessStatus")();
  expect(fetchMock.mock.calls[2]?.[1].headers.authorization).toBeUndefined();
});
it("rejects an insecure remote API before sending a session credential", async () => {
  vi.stubEnv("VITE_API_BASE_URL", "http://api.example");
  const fetchMock = vi.fn();
  vi.stubGlobal("fetch", fetchMock);
  const { rpc } = await import("./api-client");
  await expect(rpc("accessStatus")()).rejects.toThrow("HTTPS");
  expect(fetchMock).not.toHaveBeenCalled();
});

it("uses a deadline and never follows an API redirect", async () => {
  vi.stubEnv("VITE_API_BASE_URL", "https://api.example");
  const fetchMock = vi.fn().mockResolvedValue(Response.redirect("https://other.example"));
  vi.stubGlobal("fetch", fetchMock);
  const { rpc } = await import("./api-client");
  await expect(rpc("accessStatus")()).rejects.toThrow();
  expect(fetchMock.mock.calls[0]?.[1]).toMatchObject({
    redirect: "error",
    signal: expect.anything(),
  });
});
