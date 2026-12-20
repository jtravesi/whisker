import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";

import { fakeApi } from "../test/fakeApi.ts";
import { PasswordForm } from "./PasswordForm.tsx";

afterEach(() => vi.unstubAllGlobals());

function setup() {
  const api = fakeApi({ "POST /api/v1/auth/password": () => ({ status: 204 }) });
  const onChanged = vi.fn();
  render(<PasswordForm username="cristina" variant="forced" onChanged={onChanged} />);
  return { api, onChanged, user: userEvent.setup() };
}

const submit = () => screen.getByRole("button", { name: "Change password and continue" });

describe("PasswordForm", () => {
  it("explains what to fix instead of ignoring the click", async () => {
    const { api, user } = setup();

    await user.click(submit());
    expect(screen.getByRole("alert").textContent).toBe("Enter the temporary password.");
    expect(document.activeElement).toBe(screen.getByLabelText("Temporary password"));

    await user.type(screen.getByLabelText("Temporary password"), "tq7R-mX4c-Lp9w-Zb2k");
    await user.type(screen.getByLabelText("New password"), "short");
    await user.click(submit());
    expect(screen.getByRole("alert").textContent).toBe("Use 12 to 128 characters.");
    expect(document.activeElement).toBe(screen.getByLabelText("New password"));

    await user.clear(screen.getByLabelText("New password"));
    await user.type(screen.getByLabelText("New password"), "a long new password");
    await user.click(submit());
    expect(screen.getByRole("alert").textContent).toBe("Passwords do not match.");
    expect(document.activeElement).toBe(screen.getByLabelText("Confirm new password"));

    expect(api.calls).toHaveLength(0);
  });

  it("sends the change once every rule is met", async () => {
    const { api, onChanged, user } = setup();
    await user.type(screen.getByLabelText("Temporary password"), "tq7R-mX4c-Lp9w-Zb2k");
    await user.type(screen.getByLabelText("New password"), "a long new password");
    await user.type(screen.getByLabelText("Confirm new password"), "a long new password");
    await user.click(submit());
    expect(api.calls[0]?.body).toEqual({
      current_password: "tq7R-mX4c-Lp9w-Zb2k",
      new_password: "a long new password",
    });
    expect(onChanged).toHaveBeenCalled();
  });
});
