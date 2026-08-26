import * as React from "react";

import { BuzzLinkChip } from "@/shared/ui/markdown/BuzzLinkChip";
import type { InlineChipIconKind } from "@/shared/ui/mentionChip";
import type {
  ReferenceComponentExtension,
  ReferenceExtensionRendererProps,
} from "./types";

const RESOURCE_KINDS = new Set([
  "data_source",
  "file",
  "knowledge_base",
  "table",
  "workflow",
]);

function iconFor(kind: string): InlineChipIconKind {
  switch (kind) {
    case "workflow":
      return "agent";
    case "file":
      return "message";
    case "data_source":
      return "repo";
    default:
      return "project";
  }
}

function ScrydonResourceReference({
  context,
  href,
  interactive,
  provider,
  reference,
}: ReferenceExtensionRendererProps) {
  const [hydrated, setHydrated] = React.useState<
    Awaited<ReturnType<typeof provider.hydrate>> | undefined
  >();

  React.useEffect(() => {
    const controller = new AbortController();
    setHydrated(undefined);
    void provider
      .hydrate({ reference, context, signal: controller.signal })
      .then((result) => {
        if (!controller.signal.aborted) setHydrated(result);
      })
      .catch(() => {
        if (!controller.signal.aborted) setHydrated({ state: "unavailable" });
      });
    return () => controller.abort();
  }, [context, provider, reference]);

  const available = hydrated?.state === "available" ? hydrated : null;
  const visibleLabel = available
    ? available.displayName
    : hydrated
      ? "Resource unavailable"
      : "Resource";

  return (
    <BuzzLinkChip
      href={href}
      icon={iconFor(reference.kind)}
      interactive={interactive}
      title={available?.secondaryLabel ?? visibleLabel}
      wrapping
      onOpenLink={() => {
        void provider.open({ reference, context });
      }}
    >
      {visibleLabel}
    </BuzzLinkChip>
  );
}

export const scrydonResourceReferenceExtension: ReferenceComponentExtension = {
  id: "scrydon.resource-reference.v1",
  matches: (reference) =>
    reference.version === 1 && RESOURCE_KINDS.has(reference.kind),
  component: ScrydonResourceReference,
};
