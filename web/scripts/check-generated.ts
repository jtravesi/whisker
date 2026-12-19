// Fails if generated files are out of date with docs/api/openapi.yaml or
// docs/ui/tokens.json. Regenerates into a temporary directory, so the working
// tree is never modified.

import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { buildCss, type Tokens } from "./gen-tokens.ts";

const tmp = mkdtempSync(join(tmpdir(), "whisker-gen-"));
let failed = false;

function compare(committed: string, fresh: string): void {
  if (readFileSync(committed, "utf8") !== readFileSync(fresh, "utf8")) {
    console.error(`out of date: web/${committed} (run 'make gen' and commit the result)`);
    failed = true;
  }
}

try {
  const schema = join(tmp, "schema.gen.ts");
  execFileSync("pnpm", ["exec", "openapi-typescript", "../docs/api/openapi.yaml", "-o", schema], {
    stdio: ["ignore", "ignore", "inherit"],
  });
  compare("src/api/schema.gen.ts", schema);

  const tokens = JSON.parse(readFileSync("../docs/ui/tokens.json", "utf8")) as Tokens;
  const css = join(tmp, "tokens.css");
  writeFileSync(css, buildCss(tokens));
  compare("src/styles/tokens.css", css);
} finally {
  rmSync(tmp, { recursive: true, force: true });
}

process.exit(failed ? 1 : 0);
