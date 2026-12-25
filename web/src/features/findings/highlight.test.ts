import { describe, expect, it } from "vitest";

import { markEvidence, markParameter, type Part } from "./highlight.ts";

const marked = (parts: Part[]) => parts.filter((p) => p.marked).map((p) => p.text);
const whole = (parts: Part[]) => parts.map((p) => p.text).join("");
const post = (body: string, headers = "Host: a.example") =>
  `POST http://a.example/login HTTP/1.1\n${headers}\n\n${body}`;

describe("markParameter", () => {
  it.each<[string, string, string, string[]]>([
    [
      "a query string",
      "GET http://a.example/s?q=%27%28&page=1 HTTP/1.1\nHost: a.example",
      "q",
      ["q=%27%28"],
    ],
    ["its last value", "GET http://a.example/s?a=1&q=x HTTP/1.1", "q", ["q=x"]],
    ["one without a value", "GET http://a.example/s?q HTTP/1.1", "q", ["q"]],
    ["an encoded name", "GET http://a.example/?a%5B0%5D=x HTTP/1.1", "a[0]", ["a%5B0%5D=x"]],
    ["a JSON text", post(`{"email":"'","password":"x"}`), "email", [`"email":"'"`]],
    ["a JSON number", post(`{"id": 7, "ids": 8}`), "id", [`"id": 7`]],
    ["quotes in JSON", post(`{"email":"a\\"b, c","x":1}`), "email", [`"email":"a\\"b, c"`]],
    ["a field inside others", post(`{"user":{"email":"'"}}`), "user.email", [`"email":"'"`]],
    [
      "only the field with that path",
      post(`{"user":{"id":1},"order":{"id":2},"id":3}`),
      "user.id",
      [`"id":1`],
    ],
    ["not one inside others", post(`{"user":{"id":1},"id":3}`), "id", [`"id":3`]],
    ["an element of a list", post(`{"tags":["a","'"]}`), "tags[1]", [`"'"`]],
    ["a field in a list", post(`{"items":[{"id":1},{"id":2}]}`), "items[1].id", [`"id":2`]],
    ["a list", post(`{"tags":["a",["b"]],"x":1}`), "tags", [`"tags":["a",["b"]]`]],
    ["an escaped name", post(`{"a\u0062":1}`), "ab", [`"a\u0062":1`]],
    ["a cut text", post(`{"x":1,"email":"abc`), "email", [`"email":"abc`]],
    ["a cut list", post(`{"tags":["a","b`), "tags", [`"tags":["a","b`]],
    ["a field, not its header", post("origin=x", "Origin: http://a"), "origin", ["origin=x"]],
    ["a form", post("email=%27&password=x"), "email", ["email=%27"]],
    ["the last field of a form", post("a=1&my+name=x"), "my name", ["my+name=x"]],
    ["a cookie", post("", "Cookie: a=1; lang=[masked]; b=2"), "lang", ["lang=[masked]"]],
    ["a header", post("", "Host: a.example\nReferer: x"), "referer", ["Referer: x"]],
    [
      "a form in parts",
      post('--b\nContent-Disposition: form-data; name="file"\n\n<x>\n--b--'),
      "file",
      ['name="file"\n\n<x>'],
    ],
  ])("marks %s", (_, request, parameter, want) => {
    const parts = markParameter(request, parameter);
    expect(marked(parts)).toEqual(want);
    expect(whole(parts)).toBe(request);
  });

  it("does not mark names that only contain it, nor values", () => {
    const request = post("myemail=1&x=email&emails=2", "X-Email: a");
    expect(marked(markParameter(request, "email"))).toEqual([]);
    expect(marked(markParameter("GET http://a.example/?xq=1&qq=2 HTTP/1.1", "q"))).toEqual([]);
  });

  it("takes any name as text, not as a pattern", () => {
    for (const name of [".*", "(", "[", "a\\", "$&", "\ud800", '"', "+"]) {
      const request = post(`{"a":"b"}`);
      const parts = markParameter(request, name);
      expect(marked(parts)).toEqual([]);
      expect(whole(parts)).toBe(request);
    }
    expect(whole(markParameter(post("a=1"), undefined))).toBe(post("a=1"));
  });

  it("does not take long on hostile text", () => {
    const begin = performance.now();
    for (const body of [
      '"a":"' + "\\".repeat(16_000),
      "a=".repeat(8000),
      '"a":'.repeat(4000),
      "[".repeat(16_000),
      '{"' + '\\"'.repeat(8000),
      '{"a":'.repeat(3000),
    ])
      markParameter(post(body), "a");
    markParameter(post('name="a"\n' + "x\n".repeat(8000)), "a");
    markParameter(`GET / HTTP/1.1\nCookie: ${" ;".repeat(8000)}`, "a");
    expect(performance.now() - begin).toBeLessThan(1000);
  });
});

describe("markEvidence", () => {
  it("marks each place where it is, as it is", () => {
    const response = "HTTP/1.1 500 Error\n\n<b>.*</b> .* x";
    const parts = markEvidence(response, ".*");
    expect(marked(parts)).toEqual([".*", ".*"]);
    expect(whole(parts)).toBe(response);
    for (const none of [undefined, "", "  ", "not there"])
      expect(markEvidence(response, none)).toEqual([{ text: response, marked: false }]);
  });

  it("stops after enough marks", () => {
    const parts = markEvidence("a".repeat(5000), "a");
    expect(marked(parts)).toHaveLength(50);
    expect(whole(parts)).toHaveLength(5000);
  });
});
