import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { useState } from "react";

// Empty application shell. Screens are implemented only from docs/ui/
// (Login arrives with F-001); nothing is rendered until then.
export function App() {
  const [queryClient] = useState(
    () => new QueryClient({ defaultOptions: { queries: { retry: 1 } } }),
  );
  return (
    <QueryClientProvider client={queryClient}>
      <main id="app" />
    </QueryClientProvider>
  );
}
