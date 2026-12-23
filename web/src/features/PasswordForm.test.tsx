import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";

import { ui } from "../components/ui.tsx";
import { fakeApi } from "../test/fakeApi.ts";
import { PasswordForm } from "./PasswordForm.tsx";

afterEach(() => vi.unstubAllGlobals());

function setup(
  variant: "forced" | "account" = "forced",
  result: { status: number; body?: unknown } = { status: 204 },
) {
  const api = fakeApi({ "POST /api/v1/auth/password": () => result });
  const onChanged = vi.fn();
  render(<PasswordForm username="cristina" variant={variant} onChanged={onChanged} />);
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

  async function changeFromAccount(user: ReturnType<typeof userEvent.setup>) {
    await user.type(screen.getByLabelText("Current password"), "the old password");
    await user.type(screen.getByLabelText("New password"), "a long new password");
    await user.type(screen.getByLabelText("Confirm new password"), "a long new password");
    await user.click(screen.getByRole("button", { name: "Change password" }));
  }

  it("shows that the password was changed", async () => {
    const { user } = setup("account");
    expect(screen.queryByRole("status")).toBeNull();
    await changeFromAccount(user);
    const notice = await screen.findByRole("status");
    expect(notice.textContent).toBe("Password changed.");
    // On screen, not only for screen readers.
    expect(notice.closest(`.${ui.srOnly}`)).toBeNull();
    expect(screen.getByLabelText<HTMLInputElement>("Current password").value).toBe("");

    // A later attempt that fails does not keep the old success message.
    await user.click(screen.getByRole("button", { name: "Change password" }));
    expect(screen.queryByRole("status")).toBeNull();
  });

  it("does not claim success when the server refuses", async () => {
    const { user } = setup("account", { status: 400, body: { error: "invalid_credentials" } });
    await changeFromAccount(user);
    expect((await screen.findByRole("alert")).textContent).toBe(
      "The current password is not correct.",
    );
    expect(screen.queryByRole("status")).toBeNull();
  });

  it.each(["forced", "account"] as const)(
    "tells password managers whose password it is (%s)",
    (variant) => {
      setup(variant);
      const field = document.querySelector<HTMLInputElement>('input[autocomplete="username"]');
      expect(field?.value).toBe("cristina");
      expect(field?.readOnly).toBe(true);
      expect(field?.tabIndex).toBe(-1);
    },
  );
});
