import * as React from "react";

import { getClientProviders } from "./registry";
import { normalizeReferenceSearchResults } from "./referenceValidation";
import type { ReferenceContext, ReferenceSearchResult } from "./types";

type ReferenceSearchState = {
  key: string;
  provider: ReturnType<typeof getClientProviders>["references"] | null;
  results: ReferenceSearchResult[];
  status: "idle" | "loading" | "ready";
};

/** Authorized, non-persisted reference suggestions for the shared @ palette. */
export function useReferenceSuggestions(input: {
  context: ReferenceContext;
  enabled: boolean;
  limit: number;
  query: string;
}) {
  const provider = getClientProviders().references;
  const context = React.useMemo<ReferenceContext>(
    () => ({
      channelId: input.context.channelId,
      channelType: input.context.channelType,
      surface: input.context.surface,
    }),
    [input.context.channelId, input.context.channelType, input.context.surface],
  );
  const key = JSON.stringify([
    provider.id,
    input.enabled,
    input.limit,
    input.context.channelId,
    input.context.channelType,
    input.context.surface,
    input.query,
  ]);
  const [state, setState] = React.useState<ReferenceSearchState>({
    key: "",
    provider: null,
    results: [],
    status: "idle",
  });

  React.useEffect(() => {
    if (!input.enabled) {
      setState({ key, provider, results: [], status: "idle" });
      return;
    }
    const controller = new AbortController();
    setState({ key, provider, results: [], status: "loading" });
    void provider
      .search({
        query: input.query,
        context,
        signal: controller.signal,
        limit: input.limit,
      })
      .then((results) => {
        if (controller.signal.aborted) return;
        setState({
          key,
          provider,
          results: normalizeReferenceSearchResults(results, input.limit),
          status: "ready",
        });
      })
      .catch(() => {
        if (!controller.signal.aborted) {
          setState({ key, provider, results: [], status: "ready" });
        }
      });
    return () => controller.abort();
  }, [context, input.enabled, input.limit, input.query, key, provider]);

  return state.key === key && state.provider === provider
    ? state
    : ({
        key,
        provider,
        results: [],
        status: input.enabled ? "loading" : "idle",
      } as const);
}
