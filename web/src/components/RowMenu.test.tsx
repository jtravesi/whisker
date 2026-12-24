import { fireEvent, render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, expect, test, vi } from "vitest";

import { RowMenu } from "./RowMenu.tsx";

const MENU = { width: 290, height: 150 };

/** Lays out the button at a place of a 1000 × 700 window; jsdom has no layout. */
function layout(button: { top: number; right: number }) {
  vi.spyOn(document.documentElement, "clientWidth", "get").mockReturnValue(1000);
  vi.spyOn(document.documentElement, "clientHeight", "get").mockReturnValue(700);
  vi.spyOn(Element.prototype, "getBoundingClientRect").mockImplementation(function (this: Element) {
    return this.getAttribute("role") === "menu"
      ? new DOMRect(0, 0, MENU.width, MENU.height)
      : new DOMRect(button.right - 36, button.top, 36, 36);
  });
}

async function openMenu() {
  render(
    <RowMenu label="Actions" actions={[{ label: "Edit", icon: "edit", onSelect: vi.fn() }]} />,
  );
  await userEvent.click(screen.getByRole("button", { name: "Actions" }));
  return screen.getByRole("menu");
}

const position = ({ style }: HTMLElement) => ({ top: style.top, left: style.left });

afterEach(() => vi.restoreAllMocks());

test("opens under its button, with their right sides aligned", async () => {
  layout({ top: 100, right: 900 });
  expect(position(await openMenu())).toEqual({ top: "140px", left: "610px" });
});

test("opens above its button when it does not fit below", async () => {
  layout({ top: 600, right: 900 });
  expect(position(await openMenu())).toEqual({ top: "446px", left: "610px" });
});

test("follows its button when something scrolls", async () => {
  layout({ top: 300, right: 900 });
  const menu = await openMenu();
  layout({ top: 200, right: 900 });
  // Not bubbling, like the scroll of a table.
  fireEvent(menu, new Event("scroll"));
  expect(position(menu)).toEqual({ top: "240px", left: "610px" });
});

test("stays inside a narrow window", async () => {
  layout({ top: 100, right: 200 });
  expect(position(await openMenu())).toEqual({ top: "140px", left: "8px" });
});
