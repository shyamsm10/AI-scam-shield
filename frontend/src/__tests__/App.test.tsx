import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";
import App from "../App";

describe("ScamShield AI Case Intake App", () => {
  it("renders the Case Intake desk and opens sign-in modal", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue(new Response(null, { status: 401 }))
    );

    const user = userEvent.setup();
    render(<App />);

    expect(
      screen.getByRole("heading", { name: /is this message trying to rob you\?/i })
    ).toBeInTheDocument();

    expect(screen.getByRole("tab", { name: /text \/ email/i })).toHaveAttribute(
      "aria-selected",
      "true"
    );

    await user.click(screen.getByRole("button", { name: /sign in/i }));
    expect(screen.getByRole("dialog")).toBeInTheDocument();
  });
});
