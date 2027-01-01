import { describe, it, expect } from "vitest";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { analyze, compareLogs, redact, stripAnsi, toJSON } from "./analyzer";
import { SAMPLES } from "./samples";
import { translate } from "./preferences";

// SAMPLES is indexed by display name, and tsconfig sets noUncheckedIndexedAccess,
// so a raw index yields string | undefined. Keep the fallback in one place.
const sample = (name: string) => SAMPLES[name] ?? "";
const ids = (s: string) => analyze(s).findings.map((f) => f.ruleId);
const fixture = (name: string) => readFileSync(resolve("src/lib/fixtures", name), "utf8");

describe("analyzer", () => {
  it("strips ANSI", () => expect(stripAnsi("\x1b[31mred\x1b[0m")).toBe("red"));
  it("redacts URLs, tokens, passwords", () => {
    const { text } = redact(
      "postgres://u:pw@h/db password=hunter2 ghp_abcdefghijklmnopqrstuvwxyz0123",
    );
    expect(text).not.toContain("pw@");
    expect(text).not.toContain("hunter2");
    expect(text).not.toContain("ghp_abc");
  });
  it("finds TS location and dedupes repeats", () => {
    const r = analyze(sample("Node / TypeScript build"));
    const ts = r.findings.filter((f) => f.ruleId === "ts-diagnostic");
    expect(ts).toHaveLength(2);
    expect(ts.find((f) => f.location === "src/api/client.ts:42:7")?.occurrences).toBe(2);
    expect(ts.find((f) => f.location === "src/api/client.ts:42:7")?.title).toBe(
      "TypeScript error TS2322",
    );
    expect(ts.find((f) => f.location === "src/routes/home.tsx:12:3")?.title).toBe(
      "TypeScript error TS2304",
    );
    expect(ids(sample("Node / TypeScript build"))).toEqual(
      expect.arrayContaining(["npm-missing-script", "eaddrinuse", "oom"]),
    );
  });
  it("groups TypeScript diagnostics by error code and file path", () => {
    const log = [
      "src/api.ts(12,3): error TS2322: Type 'string' is not assignable to type 'number'.",
      "src/api.ts(18,9): error TS2322: Type 'boolean' is not assignable to type 'number'.",
      "src/api.ts(20,1): error TS2307: Cannot find module './missing'.",
      "src/other.ts(4,2): error TS2322: Type 'string' is not assignable to type 'number'.",
    ].join("\n");
    const ts = analyze(log).findings.filter((f) => f.ruleId === "ts-diagnostic");
    expect(ts).toHaveLength(3);
    const grouped = ts.find((f) => f.location === "src/api.ts:12:3")!;
    expect(grouped.title).toBe("TypeScript error TS2322");
    expect(grouped.occurrences).toBe(2);
    expect(grouped.evidence).toHaveLength(2);
    expect(grouped.evidence[1]).toContain("Type 'boolean'");
    expect(ts.find((f) => f.location === "src/api.ts:20:1")?.title).toBe("TypeScript error TS2307");
    expect(ts.find((f) => f.location === "src/other.ts:4:2")?.occurrences).toBe(1);
  });
  it("does not export an arbitrary numeric string as a compiler code", () => {
    const code = "TS" + "7".repeat(256);
    const result = analyze(`app.ts(1,1): error ${code}: fixture`);
    expect(toJSON(result)).not.toContain(code);
  });
  it("keeps the TypeScript error code when translating titles", () => {
    expect(translate("TypeScript error TS2322", "pt")).toBe("Erro TypeScript TS2322");
    expect(translate("TypeScript error TS2307", "en")).toBe("TypeScript error TS2307");
    expect(translate("TypeScript compile error", "pt")).toBe("Erro de compilação TypeScript");
    expect(translate("Other title", "pt")).toBe("Other title");
  });
  it("missing module supersedes traceback", () => {
    const i = ids(sample("Python service"));
    expect(i).toContain("py-missing-module");
    expect(i).not.toContain("py-traceback");
    expect(i).toContain("pg-connection");
    expect(i).not.toContain("dns");
  });
  it("detects npm/docker/git/network/tests", () => {
    expect(ids(sample("npm install conflict"))).toEqual(
      expect.arrayContaining(["npm-eresolve", "enospc"]),
    );
    expect(ids(sample("Docker / Git / network"))).toEqual(
      expect.arrayContaining(["docker-permission", "git-conflict", "dns", "tls", "tests-failed"]),
    );
  });
  it("compares logs", () => {
    const c = compareLogs("Error: listen EADDRINUSE :::3000", "npm ERR! code ERESOLVE");
    expect(c.resolved[0]?.ruleId).toBe("eaddrinuse");
    expect(c.introduced[0]?.ruleId).toBe("npm-eresolve");
  });
  it("detects Docker build and Compose failures with hints and evidence lines", () => {
    const copy = analyze(fixture("docker-copy-missing.log")).findings;
    expect(copy.map((f) => f.ruleId)).toEqual(["docker-copy-missing"]);
    expect(copy[0]?.category).toBe("docker");
    expect(copy[0]?.evidence[0]).toMatch(/^L1: COPY failed: file not found/);
    expect(copy[0]?.commands[0]).toContain("docker build --progress=plain");
    expect(copy[0]?.explanation).toMatch(/build context|COPY/i);

    const oom = analyze(fixture("docker-oom.log")).findings;
    expect(oom.map((f) => f.ruleId)).toEqual(expect.arrayContaining(["docker-build-oom", "oom"]));
    expect(oom.map((f) => f.ruleId)).not.toContain("docker-build");
    const buildOom = oom.find((f) => f.ruleId === "docker-build-oom");
    expect(buildOom?.title).toMatch(/exit 137/);
    expect(buildOom?.evidence[0]).toMatch(/^L2: .*exit code: 137$/);
    expect(buildOom?.commands.join(" ")).toMatch(/docker build --progress=plain/);
    expect(buildOom?.warnings.join(" ")).toMatch(/memory/i);

    const port = analyze(fixture("docker-compose-port.log")).findings;
    expect(port.map((f) => f.ruleId)).toEqual(["docker-port"]);
    expect(port[0]?.title).toBe("Docker port is already allocated");
    expect(port[0]?.location).toBeUndefined();
    expect(port[0]?.evidence[0]).toMatch(/^L5: .*port is already allocated/);
    expect(port[0]?.commands.join(" ")).toMatch(/docker ps/);
    expect(port[0]?.warnings.join(" ")).toMatch(/Confirm which container/i);
    expect(toJSON(analyze(fixture("docker-compose-port.log")))).not.toContain("0.0.0.0:8080");
    const twoPorts = analyze(
      [
        "Error response from daemon: driver failed programming external connectivity on endpoint demo-web-1: Bind for 0.0.0.0:8080 failed: port is already allocated",
        "Error response from daemon: driver failed programming external connectivity on endpoint demo-api-1: Bind for 0.0.0.0:9090 failed: port is already allocated",
      ].join("\n"),
    ).findings.filter((f) => f.ruleId === "docker-port");
    expect(twoPorts).toHaveLength(2);

    expect(ids("ERROR: failed to solve: failed to read dockerfile")).toEqual(["docker-build"]);
    expect(
      ids(
        'ERROR: failed to solve: failed to compute cache key: failed to calculate checksum of ref demo: "/package.json": not found',
      ),
    ).toEqual(["docker-copy-missing"]);
    expect(analyze(fixture("docker-non-failures.txt")).findings).toEqual([]);
  });
});
