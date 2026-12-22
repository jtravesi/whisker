import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { useEffect, useState } from "react";
// This one supports flushSync navigations (the findings filters).
import { RouterProvider } from "react-router/dom";

import { setSessionExpiredHandler } from "./api/client.ts";
import { createAppRouter } from "./routes.tsx";
import { markSessionExpired, signedOut } from "./session/session.ts";

export function App() {
  const [queryClient] = useState(
    () => new QueryClient({ defaultOptions: { queries: { retry: 1 } } }),
  );
  const [router] = useState(createAppRouter);

  // A signed-in session that stops being valid (idle or absolute timeout,
  // disabled, revoked) sends the user back to sign in with a notice.
  useEffect(() => {
    // The guards of the current screen react to the missing user.
    setSessionExpiredHandler(() => {
      markSessionExpired();
      signedOut(queryClient);
    });
    return () => setSessionExpiredHandler(null);
  }, [queryClient]);

  return (
    <QueryClientProvider client={queryClient}>
      <RouterProvider router={router} />
    </QueryClientProvider>
  );
}
