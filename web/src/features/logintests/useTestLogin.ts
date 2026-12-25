import { useEffect, useRef, useState } from "react";

import type { TestUserSummary } from "../testusers/format.ts";
import { startLoginTest, useRefreshLoginTests } from "./api.ts";
import { isActive } from "./format.ts";

/** The Test login button: it starts a test, unless one goes on, and opens it. */
export function useTestLogin(
  projectId: string,
  targetId: string,
  open: (testUserId: string) => void,
  firstError = "",
) {
  const refresh = useRefreshLoginTests();
  const [starting, setStarting] = useState(false);
  // Whose test did not start, if it is known.
  const [failed, setFailed] = useState({ testUserId: "", text: firstError });
  // Someone who left while a test was starting is not brought back.
  const shown = useRef(false);
  useEffect(() => {
    shown.current = true;
    return () => {
      shown.current = false;
    };
  }, []);

  async function test(u: TestUserSummary) {
    setFailed({ testUserId: u.id, text: "" });
    if (!u.last_login_test || !isActive(u.last_login_test.status)) {
      setStarting(true);
      const text = await startLoginTest({ projectId, targetId, testUserId: u.id });
      await refresh();
      setStarting(false);
      setFailed({ testUserId: u.id, text });
      if (text || !shown.current) return;
    }
    open(u.id);
  }
  return { starting, error: failed.text, errorOf: failed.testUserId, test };
}
