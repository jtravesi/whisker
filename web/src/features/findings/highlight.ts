// What to mark in the request and the response of an HTTP finding (F-007):
// the parameter with its value, and the evidence that the tool gave.

/** A part of a text, marked or not. */
export interface Part {
  text: string;
  marked: boolean;
}

type Range = [start: number, end: number];

/** More would mark most of the text. */
const MAX_MARKS = 50;

const literal = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

/** As a URL writes it. Text that is not valid Unicode stays as it is. */
function encoded(s: string): string {
  try {
    return encodeURIComponent(s);
  } catch {
    return s;
  }
}

/** The matches of the first group of a pattern. */
function ranges(text: string, pattern: RegExp, from = 0): Range[] {
  const found: Range[] = [];
  for (const m of text.slice(from).matchAll(pattern)) {
    const start = from + m.index + m[0].length - (m[1] ?? "").length;
    if (m[1]) found.push([start, start + m[1].length]);
    if (found.length === MAX_MARKS) break;
  }
  return found;
}

/** The text in parts, with what is inside the ranges marked. */
function split(text: string, marks: Range[]): Part[] {
  const parts: Part[] = [];
  let at = 0;
  for (const [start, end] of marks.sort((a, b) => a[0] - b[0])) {
    if (end <= at) continue;
    if (start > at) parts.push({ text: text.slice(at, start), marked: false });
    parts.push({ text: text.slice(Math.max(start, at), end), marked: true });
    at = end;
  }
  if (at < text.length) parts.push({ text: text.slice(at), marked: false });
  return parts;
}

/** A string (or its start, when the text is cut), a sign, or any other value. */
const JSON_TOKEN = /"(?:[^"\\]|\\[^])*(?:"|\\?$)|[{}[\],:]|[^\s{}[\],:"]+/g;

function jsonString(token: string): string {
  try {
    return String(JSON.parse(token));
  } catch {
    return token.slice(1, -1);
  }
}

/**
 * Where a JSON text has a field, by its whole path as ZAP writes it:
 * "email", "user.email" or "items[0].id". The text can be cut, or be wrong.
 */
function jsonRanges(text: string, path: string, from: number): Range[] {
  interface Open {
    list: boolean;
    /** Null: the field is not inside. */
    path: string | null;
    /** Where to mark from, if it is the field itself. */
    start: number | null;
    index: number;
    key: { name: string; start: number } | null;
  }
  const found: Range[] = [];
  const open: Open[] = [];
  for (const m of text.slice(from).matchAll(JSON_TOKEN)) {
    const [token] = m;
    const start = from + m.index;
    const end = start + token.length;
    const parent = open.at(-1);
    if (token === ":") continue;
    if (token === ",") {
      if (parent) {
        parent.index++;
        parent.key = null;
      }
      continue;
    }
    if (token === "}" || token === "]") {
      const closed = open.pop();
      if (closed && closed.start !== null) found.push([closed.start, end]);
      continue;
    }
    if (parent && !parent.list && !parent.key) {
      parent.key = { name: jsonString(token), start };
      continue;
    }
    // A value.
    let here: string | null = "";
    if (parent?.path === null) here = null;
    else if (parent?.list) here = `${parent.path}[${parent.index}]`;
    else if (parent) here = `${parent.path ? `${parent.path}.` : ""}${parent.key?.name ?? ""}`;
    const mark = here && here === path ? (parent?.key?.start ?? start) : null;
    if (token === "{" || token === "[") {
      if (here !== null && !path.startsWith(here)) here = null;
      open.push({ list: token === "[", path: here, start: mark, index: 0, key: null });
    } else if (mark !== null) found.push([mark, end]);
  }
  // Cut before it ended.
  for (const o of open) if (o.start !== null) found.push([o.start, text.length]);
  return found.slice(0, MAX_MARKS);
}

/**
 * Marks a parameter with its value: in the query string and the body (a form
 * or JSON), or else in the cookies, or else in the headers. The tool does not
 * say which, and a header can have the name of a field.
 */
export function markParameter(request: string, parameter: string | undefined): Part[] {
  if (!parameter) return split(request, []);
  const line = request.indexOf("\n");
  const blank = request.indexOf("\n\n");
  const head = blank < 0 ? request : request.slice(0, blank);
  const from = blank < 0 ? request.length : blank + 2;
  const body = request.slice(from).trimStart();

  // As it is, and as a URL or a form writes it.
  const names = [
    ...new Set([
      parameter,
      encoded(parameter),
      new URLSearchParams([[parameter, ""]]).toString().slice(0, -1),
    ]),
  ]
    .map(literal)
    .join("|");

  const marks = ranges(
    line < 0 ? request : request.slice(0, line),
    new RegExp(`[?&]((?:${names})(?:=[^&#\\s]*)?)(?=[&#\\s]|$)`, "g"),
  );
  if (body.startsWith("{") || body.startsWith("[")) {
    marks.push(...jsonRanges(request, parameter, from));
  } else if (body.startsWith("--")) {
    const part = `(name="${literal(parameter)}"[^\\n]*\\n(?:[^\\n]+\\n)*\\n[^\\n]*)`;
    marks.push(...ranges(request, new RegExp(part, "g"), from));
  } else {
    marks.push(...ranges(request, new RegExp(`(?<=^|&)((?:${names})=[^&\\n]*)`, "g"), from));
  }
  if (marks.length === 0)
    marks.push(...ranges(head, new RegExp(`^cookie:.*?[ ;]((?:${names})=[^;\\n]*)`, "gim")));
  if (marks.length === 0)
    marks.push(...ranges(head, new RegExp(`\\n(${literal(parameter)}:[^\\n]*)`, "gi")));
  return split(request, marks);
}

/** Marks the evidence in a response, wherever it is. */
export function markEvidence(response: string, evidence: string | undefined): Part[] {
  const marks: Range[] = [];
  if (evidence?.trim()) {
    let at = response.indexOf(evidence);
    while (at >= 0 && marks.length < MAX_MARKS) {
      marks.push([at, at + evidence.length]);
      at = response.indexOf(evidence, at + evidence.length);
    }
  }
  return split(response, marks);
}
