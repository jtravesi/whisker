import { render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

import { App } from "./App.tsx";
import { fakeApi } from "./test/fakeApi.ts";

afterEach(() => vi.unstubAllGlobals());

describe("App", () => {
  it("shows the sign-in page without a session", async () => {
    fakeApi({ "GET /api/v1/auth/me": () => ({ status: 401, body: { error: "unauthorized" } }) });
    window.history.replaceState(null, "", "/");
    render(<App />);
    expect(await screen.findByRole("heading", { name: "Sign in to whisker" })).toBeTruthy();
  });
});
