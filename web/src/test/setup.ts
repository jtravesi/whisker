// Testing Library cleans the DOM automatically only with Vitest globals.
import { cleanup } from "@testing-library/react";
import { afterEach } from "vitest";

afterEach(cleanup);

// A screen left over from a finished test must not reach the network: once its
// fake API is gone its requests stay pending instead of failing the run.
globalThis.fetch = () => new Promise(() => {});

// jsdom does not implement scrolling (node-environment tests have no DOM).
if (typeof Element !== "undefined") {
  Element.prototype.scrollIntoView ??= function scrollIntoView() {};
}
