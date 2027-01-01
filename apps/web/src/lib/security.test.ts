import { afterEach, expect, it, vi } from "vitest";
import { analyze, toJSON, toMarkdown, MAX_BYTES } from "./analyzer";
import { buildPlan, sourceHints } from "./diagnosis";
import { parseSyncReport, toSyncReport } from "./sync-report";
import { readJson, serviceUrl } from "./http";
import { buildDbConfig, EXPECTED_HOST } from "./db.server";
import { readFileSync } from "node:fs";

afterEach(() => vi.unstubAllGlobals());
it("bounds bytes, lines, groups and regex inputs before rendering", () => {
  expect(() => analyze("é".repeat(MAX_BYTES / 2 + 1))).toThrow();
  for (const invalid of ["a\0b", "PK\x03\x04"]) expect(() => analyze(invalid)).toThrow();
  expect(analyze("\n".repeat(60000))).toMatchObject({ truncated: true, lineCount: 60000 });
  expect(analyze("A".repeat(MAX_BYTES)).truncated).toBe(true);
  const lines = Array.from(
    { length: 201 },
    (_, i) => `file-${i}.ts(1,3): error TS2322: details`,
  );
  const capped = analyze(lines.join("\n"));
  expect(capped.findings).toHaveLength(200);
  expect(capped.truncated).toBe(true);
  expect(
    sourceHints(
      { ruleId: "typescript", evidence: ["Cannot find name '('."] },
      "import ".repeat(3000),
    ),
  ).toEqual([]);
  expect(analyze("migration ".repeat(1600)).findings).toHaveLength(0);
}, 3000);
it("keeps evidence local and makes reproducible, inert exports without a network", () => {
  const fetchMock = vi.fn();
  vi.stubGlobal("fetch", fetchMock);
  const raw =
    "src/data.ts(2,2): error TS2322: private-sentinel \x60\x60\x60 [x] forged <script>javascript:\n    at private-sentinel\nAuthorization: Basic private-sentinel\nENV_NAME=private-sentinel\nCannot find module 'private-sentinel'\n-----BEGIN PRIVATE" +
    " KEY-----\nprivate-sentinel";
  const r = analyze(raw);
  expect(buildPlan(r).diagnoses.length).toBeGreaterThan(0);
  const sync = toSyncReport(r);
  expect(toJSON(analyze(raw.replaceAll("\n", "\r\n")))).toBe(toJSON(r));
  expect(JSON.stringify(sync)).not.toContain("src/data.ts");
  for (const text of [JSON.stringify(sync), toJSON(r), toMarkdown(r)])
    expect(text).not.toMatch(/private-sentinel|forged|<script>|javascript:/);
  expect(fetchMock).not.toHaveBeenCalled();
  const many = { ...sync, title: "é".repeat(33000) };
  expect(() => parseSyncReport(many)).toThrow("Report too large");
});
it("restricts service URLs, response sizes and redirects", async () => {
  for (const value of [
    "javascript:alert(1)",
    "https://127.0.0.2",
    "http://api.example",
    "https://u@api.example",
    "https://[::1]",
    "https://169.254.169.254",
  ])
    expect(() => serviceUrl(value)).toThrow();
  const chunks = new ReadableStream({
    start(c) {
      c.enqueue(new Uint8Array(3));
      c.enqueue(new Uint8Array(2));
      c.close();
    },
  });
  await expect(readJson(new Response(chunks), 4)).rejects.toThrow("too large");
  await expect(readJson(Response.redirect("http://127.0.0.1"), 128)).rejects.toThrow();
  const db = buildDbConfig({
    DATABASE_URL: "postgres://" + EXPECTED_HOST + "/db?host=other.example&port=1111",
  });
  expect(db.ok && db.config.connectionString).not.toContain("other.example");
});
it("avoids persistence, external scripts and unescaped HTML in the workbench", () => {
  for (const file of [
    "src/lib/preferences.tsx",
    "src/routes/index.tsx",
    "src/lib/api-client.ts",
    "src/components/AccessGate.tsx",
    "src/components/RemoteSync.tsx",
    "index.html",
  ]) {
    expect(readFileSync(file, "utf8")).not.toMatch(
      /localStorage|sessionStorage|indexedDB|document\.cookie|dangerouslySetInnerHTML|\.innerHTML|<script [^>]*src="https?:/,
    );
  }
  expect(readFileSync("vite.config.ts", "utf8")).toContain("default-src 'none'");
});
