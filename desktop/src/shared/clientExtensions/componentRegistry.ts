import type {
  ComponentExtensionRegistry,
  EventComponentExtension,
  ReferenceComponentExtension,
} from "./types";

function assertExtensionId(id: string): void {
  if (!/^[a-z0-9][a-z0-9._-]{0,127}$/i.test(id)) {
    throw new Error(`Invalid client component extension id: ${id}`);
  }
}

function assertEventKinds(kinds: readonly number[]): void {
  if (kinds.length === 0) {
    throw new Error("Client event extensions must declare at least one kind");
  }
  for (const kind of kinds) {
    if (!Number.isInteger(kind) || kind < 0 || kind > 65_535) {
      throw new Error(`Invalid client event extension kind: ${kind}`);
    }
  }
}

/** Boot-time registry. First matching renderer wins; duplicate IDs are rejected. */
export function createComponentExtensionRegistry(): ComponentExtensionRegistry {
  const events: EventComponentExtension[] = [];
  const references: ReferenceComponentExtension[] = [];
  const ids = new Set<string>();

  const register = <T extends { id: string }>(values: T[], extension: T) => {
    assertExtensionId(extension.id);
    if (ids.has(extension.id)) {
      throw new Error(
        `Duplicate client component extension id: ${extension.id}`,
      );
    }
    ids.add(extension.id);
    values.push(extension);
    let active = true;
    return () => {
      if (!active) return;
      active = false;
      const index = values.indexOf(extension);
      if (index >= 0) values.splice(index, 1);
      ids.delete(extension.id);
    };
  };

  return {
    registerEvent: (extension) => {
      assertEventKinds(extension.kinds);
      if (extension.channelTimelineKinds) {
        assertEventKinds(extension.channelTimelineKinds);
        if (
          extension.channelTimelineKinds.some(
            (kind) => !extension.kinds.includes(kind),
          )
        ) {
          throw new Error(
            "Client channel timeline kinds must be a subset of renderer kinds",
          );
        }
      }
      return register(events, extension);
    },
    registerReference: (extension) => register(references, extension),
    channelTimelineKinds: () => [
      ...new Set(
        events.flatMap((extension) => extension.channelTimelineKinds ?? []),
      ),
    ],
    supportsChannelTimelineKind: (kind) =>
      events.some((extension) =>
        extension.channelTimelineKinds?.includes(kind),
      ),
    resolveEvent: (event) =>
      events.find(
        (extension) =>
          event.kind !== undefined &&
          extension.kinds.includes(event.kind) &&
          extension.matches(event),
      )?.component ?? null,
    resolveReference: (reference) =>
      references.find((extension) => extension.matches(reference))?.component ??
      null,
  };
}
