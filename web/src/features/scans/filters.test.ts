import { describe, expect, it } from "vitest";

import { hasScanFilters, NO_SCAN_FILTERS, parseScanFilters, scanFilterParams } from "./filters.ts";

const ID = "6f1c2b1e-0000-4000-8000-000000000002";
const parse = (search: string, all = false) => parseScanFilters(new URLSearchParams(search), all);

describe("scan filters", () => {
  it("reads and writes the URL", () => {
    const search = `project=webshop&status=done&status=failed&mode=black_box&launched_by=${ID}&page=2`;
    const f = parse(search, true);
    expect(f).toEqual({
      project: "webshop",
      status: ["done", "failed"],
      mode: ["black_box"],
      launchedBy: ID,
      page: 1,
    });
    expect(new URLSearchParams(scanFilterParams(f)).toString()).toBe(search);
    expect(scanFilterParams(NO_SCAN_FILTERS)).toEqual([]);
  });

  it("ignores what is not valid and keeps the rest", () => {
    expect(parse("status=open&status=failed&status=queued&status=failed").status).toEqual([
      "queued",
      "failed",
    ]);
    expect(parse("mode=gray_box&mode=black_box&mode=sast&mode=sast").mode).toEqual([
      "sast",
      "black_box",
      "gray_box",
    ]);
    expect(parse("launched_by=jdoe").launchedBy).toBeNull();
    expect(parse(`launched_by=${ID.toUpperCase()}`).launchedBy).toBe(ID);
    for (const page of ["0", "-1", "x", "1.5", "2001", ""]) {
      expect(parse(`page=${page}`).page).toBe(0);
    }
    expect(parse("status=toString&constructor=1")).toEqual(NO_SCAN_FILTERS);
  });

  it("takes a project only on the page of all projects", () => {
    expect(parse("project=webshop").project).toBeNull();
    expect(parse("project=", true).project).toBeNull();
  });

  it("does not count the page as a filter", () => {
    expect(hasScanFilters(parse("page=3"))).toBe(false);
    expect(hasScanFilters(parse("status=done"))).toBe(true);
    expect(hasScanFilters(parse("mode=sast"))).toBe(true);
  });
});
