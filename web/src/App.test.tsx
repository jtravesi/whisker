import { render } from "@testing-library/react";
import { describe, expect, it } from "vitest";

import { App } from "./App.tsx";

describe("App", () => {
  it("renders the empty shell without invented content", () => {
    const { container } = render(<App />);
    const main = container.querySelector("main#app");
    expect(main).not.toBeNull();
    expect(main?.childElementCount).toBe(0);
  });
});
