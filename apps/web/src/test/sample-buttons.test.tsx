import { fireEvent, render, screen } from "@testing-library/react";
import { useState } from "react";
import { describe, expect, it, vi } from "vitest";
import { Analyze } from "@/routes/index";
import { analyze } from "@/lib/analyzer";
import { SAMPLE_BUTTONS, SAMPLES } from "@/lib/samples";

// Mirrors the state the workbench route keeps for the log box and its report.
function Workbench() {
  const [input, setInput] = useState("");
  const [result, setResult] = useState<ReturnType<typeof analyze> | null>(null);
  const run = (text = input) => {
    if (!text) return setResult(null);
    setResult(analyze(text));
  };
  return (
    <Analyze
      input={input}
      setInput={(value) => {
        setInput(value);
        setResult(null);
      }}
      run={run}
      result={result}
    />
  );
}

const cards = () => document.querySelectorAll("[data-finding]").length;

describe("workbench sample buttons", () => {
  it("shows one compact button per sample and loads a sanitized log on click", () => {
    const fetchMock = vi.fn();
    vi.stubGlobal("fetch", fetchMock);
    render(<Workbench />);
    expect(SAMPLE_BUTTONS).toEqual(["Node", "Python", "Docker", "TypeScript"]);
    for (const name of SAMPLE_BUTTONS) {
      const sample = SAMPLES[name] ?? "";
      expect(sample.length).toBeGreaterThan(0);
      fireEvent.click(screen.getByRole("button", { name }));
      const box = screen.getByLabelText("Log input") as HTMLTextAreaElement;
      expect(box.value).toBe(sample);
      // Analysis runs in the same click, without leaving the browser.
      expect(cards()).toBeGreaterThan(0);
    }
    const typescript = screen.getByRole("button", { name: "TypeScript" });
    fireEvent.click(typescript);
    expect(screen.getByText("TypeScript error TS2322")).toBeTruthy();
    expect(fetchMock).not.toHaveBeenCalled();
    vi.unstubAllGlobals();
  });

  it("keeps sample credentials redacted before they reach the report", () => {
    const node = analyze(SAMPLES["Node"] ?? "");
    expect(node.sanitized).not.toContain("ghp_abcdefghijklmnopqrstuvwxyz0123456789");
    expect(node.findings.length).toBeGreaterThan(0);
    const python = analyze(SAMPLES["Python"] ?? "");
    expect(python.sanitized).not.toContain("SuperSecret123");
    expect(python.findings.map((f) => f.ruleId)).toContain("py-missing-module");
    const docker = analyze(SAMPLES["Docker"] ?? "");
    expect(docker.findings.map((f) => f.ruleId)).toContain("docker-permission");
    const typescript = analyze(SAMPLES["TypeScript"] ?? "");
    expect(typescript.findings.map((f) => f.ruleId)).toContain("ts-diagnostic");
  });
});
