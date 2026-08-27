import { createElement, type ReactNode } from "react";

import { getClientProviders } from "./registry";
import { normalizeReferenceTarget } from "./referenceValidation";
import type { ClientExtensionEvent, ReferenceContext } from "./types";

export function resolveReferenceExtension(href: string) {
  const providers = getClientProviders();
  try {
    const parsed = providers.references.parseHref(href);
    const reference = parsed ? normalizeReferenceTarget(parsed) : null;
    if (!reference) return null;
    const component = providers.components.resolveReference(reference);
    return component
      ? { component, provider: providers.references, reference }
      : null;
  } catch {
    return null;
  }
}

export function resolveEventExtension(event: ClientExtensionEvent) {
  if (event.kind === undefined) return null;
  try {
    return getClientProviders().components.resolveEvent(event);
  } catch {
    return null;
  }
}

export function renderReferenceExtension(
  href: string,
  children: ReactNode,
  interactive: boolean,
  context?: Omit<ReferenceContext, "surface">,
): ReactNode | null {
  const extension = resolveReferenceExtension(href);
  return extension
    ? createElement(
        extension.component,
        {
          context: {
            ...context,
            surface: interactive ? "message" : "preview",
          },
          href,
          interactive,
          provider: extension.provider,
          reference: extension.reference,
        },
        children,
      )
    : null;
}

export function renderExtendedEvent(
  event: ClientExtensionEvent,
  fallback: ReactNode,
  channelId?: string | null,
): ReactNode {
  const extension = resolveEventExtension(event);
  const agentActions = getClientProviders().agentActions;
  return extension
    ? createElement(extension, {
        agentActions,
        channelId,
        event,
        fallback,
      })
    : fallback;
}
