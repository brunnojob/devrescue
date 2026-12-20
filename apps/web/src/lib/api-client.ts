// Only per-user session credentials enter the browser. Infrastructure secrets stay on Azure.
import { readJson, serviceUrl } from "./http";
let session: string | null = null;
export const API_BASE = (import.meta.env["VITE_API_BASE_URL"] || "").replace(/\/$/, "");
type AnyFn = (...args: never[]) => Promise<unknown>;
export function rpc<F extends AnyFn>(name: string): F {
  return (async (options?: { data?: unknown }) => {
    if (!API_BASE)
      throw new Error(
        "API endpoint is not configured. Set the public API URL in the Pages deployment settings.",
      );
    const endpoint = serviceUrl(API_BASE);
    if (endpoint.pathname !== "/" || !/^[A-Za-z]+$/.test(name)) throw Error("Invalid API endpoint");
    const method = ["getSyncStatus", "accessStatus"].includes(name) ? "GET" : "POST";
    const token = session;
    const response = await fetch(`${endpoint.origin}/api/${name}`, {
      method,
      redirect: "error",
      credentials: "include",
      cache: "no-store",
      signal: AbortSignal.timeout(25000),
      headers: {
        ...(method === "POST" ? { "content-type": "application/json" } : {}),
        ...(token ? { authorization: `Bearer ${token}` } : {}),
      },
      ...(method === "POST" ? { body: JSON.stringify(options?.data ?? {}) } : {}),
    });
    const payload = await readJson(
      response,
      name === "listRemoteReports" ? 8 * 1024 * 1024 : 256 * 1024,
    );
    if (name === "authenticate" && payload.ok && typeof payload.sessionToken === "string") {
      session = payload.sessionToken;
      delete payload.sessionToken;
    }
    if (name === "signOut") session = null;
    return payload;
  }) as unknown as F;
}
// Server function references are stable API clients; this preserves component call signatures.
export function useServerFn<F extends AnyFn>(fn: F): F {
  return fn;
}
