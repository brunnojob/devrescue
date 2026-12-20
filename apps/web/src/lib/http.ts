// The deployment sets one origin. Never take a service URL from a report or user input.
export function serviceUrl(value: string) {
  const url = new URL(value);
  const local = ["localhost", "127.0.0.1"].includes(url.hostname);
  if (
    url.hostname.endsWith(".localhost") ||
    url.hostname.endsWith(".local") ||
    url.username ||
    url.password ||
    url.search ||
    url.hash ||
    (local
      ? !["http:", "https:"].includes(url.protocol)
      : url.protocol !== "https:" || !/^[a-z0-9.-]+\.[a-z]+$/.test(url.hostname))
  )
    throw Error("A trusted HTTPS endpoint is required");
  return url;
}

export function parseJson(bytes: Uint8Array) {
  try {
    const text = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
    const value = JSON.parse(text);
    const check = (node: unknown, depth: number) => {
      if (depth > 32) throw Error();
      if (!node || typeof node !== "object") return;
      for (const [key, child] of Object.entries(node)) {
        if (["__proto__", "prototype", "constructor"].includes(key)) throw Error();
        check(child, depth + 1);
      }
    };
    check(value, 0);
    return value;
  } catch {
    throw new SyntaxError("Invalid JSON input");
  }
}

export async function readJson(response: Response, limit: number) {
  if (
    !response.ok ||
    response.redirected ||
    !response.body ||
    Number(response.headers.get("content-length")) > limit
  ) {
    await response.body?.cancel();
    throw Error("Invalid service response");
  }
  const reader = response.body.getReader();
  const bytes = new Uint8Array(limit);
  let size = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      if (size + value.length > limit) throw Error("Response too large");
      bytes.set(value, size);
      size += value.length;
    }
    return parseJson(bytes.subarray(0, size));
  } finally {
    await reader.cancel();
  }
}
