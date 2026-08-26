import * as React from "react";

import { uniqueAutocompleteLabels } from "@/features/agents/lib/agentAutocompleteEligibility";
import type { MentionSuggestion } from "@/features/messages/ui/MentionAutocomplete";
import type { ChannelType } from "@/shared/api/types";
import {
  referenceInsertionText,
  type ReferenceSearchResult,
} from "@/shared/clientExtensions";
import { useReferenceSuggestions } from "@/shared/clientExtensions/useReferenceSuggestions";
import type { MentionCandidate } from "./mentionCandidates";

export const MENTION_LIMIT = 50;
const REFERENCE_MENTION_LIMIT = 10;

export function mapReferenceMentions(
  results: readonly ReferenceSearchResult[],
): MentionSuggestion[] {
  return results.map((result) => ({
    kind: "reference",
    reference: result.reference,
    displayName: result.displayName,
    avatarUrl: result.iconUrl,
    secondaryLabel: result.secondaryLabel,
    insertText: referenceInsertionText(result.reference),
  }));
}

export function mergeReferenceMentions(
  local: MentionSuggestion[],
  references: MentionSuggestion[],
): MentionSuggestion[] {
  return [
    ...local.slice(0, Math.max(0, MENTION_LIMIT - references.length)),
    ...references.slice(0, MENTION_LIMIT),
  ];
}

/** Adapts authorized resource results to the existing mention palette contract. */
export function useResourceRefs(
  query: string | null,
  channelId: string | null,
  channelType?: ChannelType | null,
) {
  const context = React.useMemo(
    () => ({ channelId, channelType, surface: "composer" as const }),
    [channelId, channelType],
  );
  const search = useReferenceSuggestions({
    context,
    enabled: query !== null,
    limit: REFERENCE_MENTION_LIMIT,
    query: query?.trim() ?? "",
  });

  return React.useMemo(() => {
    const suggestions = mapReferenceMentions(search.results);
    return {
      merge: (local: MentionSuggestion[]) =>
        mergeReferenceMentions(local, suggestions),
      names: (candidates: readonly MentionCandidate[]) => [
        ...uniqueAutocompleteLabels(candidates),
        ...suggestions.map((suggestion) => suggestion.displayName),
      ],
    };
  }, [search.results]);
}
