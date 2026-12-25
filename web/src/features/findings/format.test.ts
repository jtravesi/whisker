import { describe, expect, it } from "vitest";

import { vulnerability } from "../../test/findings.ts";
import {
  formatScore,
  formatWhen,
  linesText,
  locationText,
  owaspShort,
  rating,
  scores,
  secretPlace,
  snippetLines,
  toolLine,
} from "./format.ts";

describe("finding formatting", () => {
  it("rates scores with the CVSS thresholds the API uses", () => {
    expect([0, 0.1, 3.9, 4, 6.9, 7, 8.9, 9, 10].map(rating)).toEqual([
      "none",
      "low",
      "low",
      "medium",
      "medium",
      "high",
      "high",
      "critical",
      "critical",
    ]);
    expect(formatScore(9)).toBe("9.0");
    expect(formatScore(9.3)).toBe("9.3");
  });

  it("says when with the time only for today and yesterday", () => {
    const now = new Date(2027, 2, 1, 0, 30);
    const when = (...at: [number, number, number, number, number]) =>
      formatWhen(new Date(...at).toISOString(), now);
    expect(when(2027, 2, 1, 0, 5)).toBe("Today, 00:05");
    expect(when(2027, 1, 28, 23, 59)).toBe("Yesterday, 23:59");
    expect(when(2027, 1, 27, 23, 59)).toBe("27 Feb 2027");
    expect(when(2026, 2, 1, 0, 5)).toBe("01 Mar 2026");
  });

  it("picks the project's CVSS version and keeps the other", () => {
    const f = vulnerability();
    expect(scores(f, "4.0").shown).toMatchObject({ version: "4.0", score: 9.3 });
    expect(scores(f, "4.0").other).toMatchObject({ version: "3.1", score: 9.8 });
    expect(scores(f, "3.1").shown).toMatchObject({ version: "3.1", score: 9.8 });
  });

  it("names the tool, the OWASP category and the location", () => {
    const f = vulnerability();
    expect(toolLine(f)).toBe("SAST · Opengrep");
    expect(owaspShort({ id: "A05:2025", name: "Injection" })).toBe("A05 Injection");
    expect(locationText(f)).toBe("src/routes/products.js:42");
  });

  it("describes lines and columns", () => {
    const l = vulnerability().location;
    expect(linesText(l)).toBe("line 42 · columns 15–72");
    expect(linesText({ ...l, end_column: 15 })).toBe("line 42 · column 15");
    expect(linesText({ ...l, end_line: 45 })).toBe("lines 42–45");
  });

  it("gives every line of a secret", () => {
    const l = { file: "certs/server.pem", start_line: 1, end_line: 27 };
    expect(secretPlace(l)).toBe("certs/server.pem:1–27");
    expect(secretPlace({ ...l, end_line: 1 })).toBe("certs/server.pem:1");
  });

  it("numbers the lines around the snippet and knows which are hidden", () => {
    const l = {
      ...vulnerability().location,
      start_line: 3,
      end_line: 4,
      snippet: "c\nd\n",
      context: { before: ["a", ""], after: ["e", ""], hidden_lines: [2, 6] },
    };
    const line = (n: number, text: string, hit = false, hidden = false) => ({
      n,
      text,
      hit,
      hidden,
    });
    expect(snippetLines(l)).toEqual([
      line(1, "a"),
      line(2, "", false, true),
      line(3, "c", true),
      line(4, "d", true),
      line(5, "e"),
      line(6, "", false, true),
    ]);
    // Only the first lines of a long match are kept.
    expect(snippetLines({ ...l, end_line: 40 }).map((x) => x.n)).toEqual([1, 2, 3, 4, 41, 42]);
  });

  it("numbers snippet lines from the first line, without the final newline", () => {
    const l = { ...vulnerability().location, start_line: 7, snippet: "a\r\nb\n\nc\n" };
    expect(snippetLines(l)).toEqual([
      { n: 7, text: "a", hit: true, hidden: false },
      { n: 8, text: "b", hit: true, hidden: false },
      { n: 9, text: "", hit: true, hidden: false },
      { n: 10, text: "c", hit: true, hidden: false },
    ]);
    expect(snippetLines({ ...l, snippet: "" })).toEqual([]);
  });
});
