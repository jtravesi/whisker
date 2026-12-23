// Helpers for the tests of pages with the findings filters.

import { screen, within } from "@testing-library/react";
import type { UserEvent } from "@testing-library/user-event";

/** The button of a filter that takes several values. */
export const filterButton = (name: string) =>
  screen.getByRole("button", { name: new RegExp(`^${name} `) });

/** Opens the filter, clicks these checkboxes and closes it. */
export async function check(user: UserEvent, name: string, ...options: string[]) {
  await user.click(filterButton(name));
  const list = within(screen.getByRole("group", { name }));
  for (const option of options) await user.click(list.getByRole("checkbox", { name: option }));
  await user.keyboard("{Escape}");
}
