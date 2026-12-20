// Testing Library cleans the DOM automatically only with Vitest globals.
import { cleanup } from "@testing-library/react";
import { afterEach } from "vitest";

afterEach(cleanup);
