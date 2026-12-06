import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";
import { MotionConfig } from "framer-motion";
import { ScannerWorkbench } from "../components/Scanner/ScannerWorkbench";
import { api } from "../lib/api";
import type { ScanResponse } from "../types/api";

describe("ScannerWorkbench (Case Intake)", () => {
  it("opens a phishing case, annotates flagged phrases on paper, and stamps DANGEROUS", async () => {
    const mockResult: ScanResponse = {
      id: "11111111-1111-1111-1111-111111111111",
      input_type: "text",
      input_preview: "URGENT: Your Chase account",
      verdict: "Dangerous",
      confidence_score: 94,
      summary: "High-risk phishing attempt using urgency and lookalike domain.",
      red_flags: [
        {
          category: "spoofed_domain",
          title: "Potential Chase Brand Impersonation",
          explanation: "Domain mimics Chase outside official domains.",
          severity: "critical",
          evidence: "chase-verify-alert.xyz",
        },
      ],
      next_steps: ["Do not click the link or enter any information."],
      technical_signals: { character_count: 120 },
      analysis_mode: "deterministic_heuristic",
      cached: false,
      created_at: new Date().toISOString(),
    };

    const spy = vi.spyOn(api, "scanText").mockResolvedValue({
      result: mockResult,
      rateLimit: { limit: 10, remaining: 9, resetSeconds: 60 },
    });
    const onRateLimitUpdate = vi.fn();

    const user = userEvent.setup();
    render(
      <MotionConfig reducedMotion="user">
        <ScannerWorkbench onRateLimitUpdate={onRateLimitUpdate} />
      </MotionConfig>
    );

    await user.click(screen.getByRole("button", { name: /load a phishing sms/i }));
    await user.click(screen.getByRole("button", { name: /open the case/i }));

    await waitFor(() => {
      expect(screen.getByText("DANGEROUS")).toBeInTheDocument();
    });
    expect(screen.getByText(/94% confidence/i)).toBeInTheDocument();
    expect(screen.getByText(/Potential Chase Brand Impersonation/i)).toBeInTheDocument();
    expect(screen.getByText(/Do not click the link/i)).toBeInTheDocument();
    expect(
      screen.getByRole("button", { name: "chase-verify-alert.xyz" })
    ).toBeInTheDocument();
    expect(onRateLimitUpdate).toHaveBeenCalledWith({ limit: 10, remaining: 9, resetSeconds: 60 });

    spy.mockRestore();
  });

  it("switches to URL Inspector tab and validates URL scheme", async () => {
    const user = userEvent.setup();
    render(
      <MotionConfig reducedMotion="user">
        <ScannerWorkbench onRateLimitUpdate={vi.fn()} />
      </MotionConfig>
    );

    await user.click(screen.getByRole("tab", { name: /url inspector/i }));
    const urlInput = screen.getByLabelText(/target website url/i);
    await user.type(urlInput, "ftp://invalid.example.com");
    await user.click(screen.getByRole("button", { name: /open the case/i }));

    expect(await screen.findByRole("alert")).toHaveTextContent(/must begin with http/i);
  });
});
