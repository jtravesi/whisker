import { describe, expect, it } from "vitest";

import { startHost, tidyHost, tidyNumber, tidyPath, widened, type Scope } from "./scope.ts";

const hosts = (...names: string[]) => names.map((host) => ({ host, port: 443 }));
const base: Scope = {
  hosts: hosts("a.example"),
  sign_in_hosts: [],
  allowed_paths: ["/shop"],
  excluded_paths: ["/shop/admin/users"],
};

// The cases of TestWidened in backend/internal/scope/scope_test.go.
describe("widened", () => {
  const two = { ...base, hosts: hosts("a.example", "b.example") };
  const open = { ...base, allowed_paths: [] };
  const login = { ...base, sign_in_hosts: hosts("b.example") };
  const cases: [string, Scope, Scope, string[]][] = [
    ["same", base, base, []],
    ["host added", base, two, ["host_added"]],
    ["port changed", base, { ...base, hosts: [{ host: "a.example", port: 8443 }] }, ["host_added"]],
    ["host removed", two, base, []],
    ["path added", base, { ...base, allowed_paths: ["/shop", "/api"] }, ["allowed_path_added"]],
    ["parent path", base, { ...base, allowed_paths: ["/"] }, ["allowed_path_added"]],
    ["path in other case", base, { ...base, allowed_paths: ["/Shop"] }, ["allowed_path_added"]],
    ["path below", base, { ...base, allowed_paths: ["/shop/cart"] }, []],
    ["last path removed", base, open, ["allowed_paths_removed"]],
    ["first path added", open, base, []],
    ["root path removed", { ...base, allowed_paths: ["/"] }, open, []],
    ["exclusion removed", base, { ...base, excluded_paths: [] }, ["excluded_path_removed"]],
    [
      "exclusion made narrower",
      base,
      { ...base, excluded_paths: ["/shop/admin/users/1"] },
      ["excluded_path_removed"],
    ],
    ["exclusion made broader", base, { ...base, excluded_paths: ["/SHOP/admin"] }, []],
    ["exclusion added", base, { ...base, excluded_paths: ["/shop/x", "/shop/admin/users"] }, []],
    ["sign-in host added", base, login, ["sign_in_host_added"]],
    ["sign-in host removed", login, base, []],
    ["allowed host only to sign in", two, login, []],
    ["sign-in host allowed", login, two, ["host_added"]],
    [
      "several",
      base,
      { hosts: hosts("b.example"), sign_in_hosts: [], allowed_paths: [], excluded_paths: [] },
      ["host_added", "allowed_paths_removed", "excluded_path_removed"],
    ],
  ];
  it.each(cases)("%s", (_, from, to, want) => {
    expect(widened(from, to).map((c) => c.kind)).toEqual(want);
  });
});

describe("what is written", () => {
  it("is compared as whisker stores it", () => {
    expect(tidyHost(" Shop.Example.com. ", "443")).toEqual({ host: "shop.example.com", port: 443 });
    expect(tidyHost("[fd00::1]", "x")).toEqual({ host: "fd00::1", port: 0 });
    expect([tidyPath(" /a/ "), tidyPath("/")]).toEqual(["/a", "/"]);
    expect(["10", "", "-1", "1.5", "1e3"].map(tidyNumber)).toEqual([10, 0, 0, 0, 0]);
  });

  it("gives the host of a start URL once it is valid", () => {
    expect(startHost("https://Shop.example.com/a")).toEqual({
      host: "shop.example.com",
      port: 443,
    });
    expect(startHost("http://[fd00::1]:8080")).toEqual({ host: "fd00::1", port: 8080 });
    for (const url of ["", "https://", "htp//a.example", "ftp://a.example", "a.example"]) {
      expect(startHost(url)).toBeNull();
    }
  });
});
