import { openUrl } from "@tauri-apps/plugin-opener";
import { z } from "zod";

import type {
  ProductShellProvider,
  ReferenceContext,
  ReferenceProvider,
  ReferenceTarget,
} from "./types";

const CLIENT_PROTOCOL = "scrydon-collaboration-client/v1";
const RESOURCE_LINK_PREFIX = "/api/collaboration/resources/v1";
const RESOURCE_PATHS = {
  search: "/api/collaboration/client/v1/resources/search",
  hydrate: "/api/collaboration/client/v1/resources/hydrate",
} as const;
const RESOURCE_KINDS = [
  "data_source",
  "file",
  "knowledge_base",
  "table",
  "workflow",
] as const;
const UUID =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

const referenceSchema = z.strictObject({
  kind: z.enum(RESOURCE_KINDS),
  href: z.url().max(2_048),
});
const searchResponseSchema = z.strictObject({
  protocol: z.literal(CLIENT_PROTOCOL),
  result: z.discriminatedUnion("status", [
    z.strictObject({
      status: z.literal("available"),
      items: z
        .array(
          z.strictObject({
            reference: referenceSchema,
            displayLabel: z.string().min(1).max(256),
            subtitle: z.string().max(256).optional(),
            iconKey: z.string().max(64).optional(),
          }),
        )
        .max(50),
      nextCursor: z.string().max(256).optional(),
    }),
    z.strictObject({
      status: z.literal("unavailable"),
      failure: z.unknown(),
    }),
  ]),
});
const hydratedResourceSchema = z.discriminatedUnion("status", [
  z.strictObject({
    status: z.literal("available"),
    reference: referenceSchema,
    representation: z.strictObject({
      kind: z.literal("display"),
      displayLabel: z.string().min(1).max(256),
      subtitle: z.string().max(256).optional(),
      description: z.string().max(2_048).optional(),
      iconKey: z.string().max(64).optional(),
      navigationHref: z.url().max(2_048).optional(),
    }),
  }),
  z.strictObject({
    status: z.literal("unavailable"),
    reference: referenceSchema,
    reason: z.enum(["denied", "deleted", "not_found", "provider_unavailable"]),
  }),
]);
const hydrateResponseSchema = z.strictObject({
  protocol: z.literal(CLIENT_PROTOCOL),
  result: z.discriminatedUnion("status", [
    z.strictObject({
      status: z.literal("available"),
      resources: z.array(hydratedResourceSchema).max(50),
    }),
    z.strictObject({
      status: z.literal("unavailable"),
      failure: z.unknown(),
    }),
  ]),
});

type ScrydonDevice = {
  communityId: string;
  tenantHost: string;
  deviceRef: string;
  deviceClass: "desktop";
};

export type ScrydonResourceProviderOptions = {
  device: ScrydonDevice;
  navigationOrigins: readonly string[];
  productShell: ProductShellProvider;
  resourceOrigin: string;
  post: (path: string, body: unknown, signal?: AbortSignal) => Promise<unknown>;
  openExternal?: (href: string) => Promise<void>;
};

function wireReference(reference: ReferenceTarget) {
  return { kind: reference.kind, href: reference.href };
}

function currentChannel(context: ReferenceContext): string | null {
  return context.channelId?.trim() || null;
}

/** Strictly parses the opaque resource-link shape emitted by Scrydon. */
export function parseScrydonResourceHref(
  href: string,
  resourceOrigin?: string,
): ReferenceTarget | null {
  let parsed: URL;
  try {
    parsed = new URL(href);
  } catch {
    return null;
  }
  if (
    parsed.protocol !== "https:" ||
    (resourceOrigin !== undefined && parsed.origin !== resourceOrigin) ||
    parsed.username ||
    parsed.password ||
    parsed.search ||
    parsed.hash
  ) {
    return null;
  }
  const prefix = `${RESOURCE_LINK_PREFIX}/`;
  if (!parsed.pathname.startsWith(prefix)) return null;
  const segments = parsed.pathname.slice(prefix.length).split("/");
  if (segments.length !== 2) return null;
  const kind = z.enum(RESOURCE_KINDS).safeParse(segments[0]);
  let id: string;
  try {
    id = decodeURIComponent(segments[1] ?? "");
  } catch {
    return null;
  }
  if (!kind.success || !UUID.test(id)) return null;
  return { href: parsed.toString(), id, kind: kind.data, version: 1 };
}

function safeNavigation(
  value: string | undefined,
  navigationOrigins: ReadonlySet<string>,
  productShell: ProductShellProvider,
): string | null {
  if (!value) return null;
  try {
    const url = new URL(value);
    if (
      url.protocol !== "https:" ||
      url.username ||
      url.password ||
      url.search ||
      url.hash ||
      !navigationOrigins.has(url.origin) ||
      !productShell.allowsRoute(url.pathname)
    ) {
      return null;
    }
    return url.toString();
  } catch {
    return null;
  }
}

/** Session-bound Scrydon resource search/hydration; event links remain opaque. */
export function createScrydonResourceProvider(
  options: ScrydonResourceProviderOptions,
): ReferenceProvider {
  const navigationOrigins = new Set(options.navigationOrigins);

  async function hydrate(
    reference: ReferenceTarget,
    context: ReferenceContext,
    purpose: "render" | "navigate",
    signal?: AbortSignal,
  ) {
    const channelId = currentChannel(context);
    if (!channelId) return null;
    const parsed = parseScrydonResourceHref(
      reference.href,
      options.resourceOrigin,
    );
    if (
      !parsed ||
      parsed.id !== reference.id ||
      parsed.kind !== reference.kind
    ) {
      return null;
    }
    const decoded = hydrateResponseSchema.parse(
      await options.post(
        RESOURCE_PATHS.hydrate,
        {
          protocol: CLIENT_PROTOCOL,
          device: options.device,
          channelId,
          purpose,
          references: [wireReference(parsed)],
        },
        signal,
      ),
    );
    if (decoded.result.status !== "available") return null;
    const resource = decoded.result.resources[0];
    if (
      resource?.status !== "available" ||
      resource.reference.href !== parsed.href ||
      resource.reference.kind !== parsed.kind
    ) {
      return null;
    }
    return resource.representation;
  }

  const provider: ReferenceProvider = {
    id: "scrydon.resources.v1",
    async search(input) {
      const channelId = currentChannel(input.context);
      if (!channelId) return [];
      const decoded = searchResponseSchema.parse(
        await options.post(
          RESOURCE_PATHS.search,
          {
            protocol: CLIENT_PROTOCOL,
            device: options.device,
            channelId,
            query: input.query.trim().slice(0, 256),
            kinds: RESOURCE_KINDS,
            limit: Math.max(1, Math.min(50, Math.trunc(input.limit))),
          },
          input.signal,
        ),
      );
      if (decoded.result.status !== "available") return [];
      return decoded.result.items.flatMap((item) => {
        const reference = parseScrydonResourceHref(
          item.reference.href,
          options.resourceOrigin,
        );
        if (!reference || reference.kind !== item.reference.kind) return [];
        return [
          {
            reference,
            displayName: item.displayLabel,
            secondaryLabel: item.subtitle,
          },
        ];
      });
    },
    parseHref: (href) => parseScrydonResourceHref(href, options.resourceOrigin),
    async hydrate(input) {
      try {
        const representation = await hydrate(
          input.reference,
          input.context,
          "render",
          input.signal,
        );
        return representation
          ? {
              state: "available" as const,
              displayName: representation.displayLabel,
              secondaryLabel: representation.subtitle,
            }
          : { state: "unavailable" as const };
      } catch {
        return { state: "unavailable" };
      }
    },
    async open(input) {
      let representation: Awaited<ReturnType<typeof hydrate>>;
      try {
        representation = await hydrate(
          input.reference,
          input.context,
          "navigate",
        );
      } catch {
        return false;
      }
      const href = safeNavigation(
        representation?.navigationHref,
        navigationOrigins,
        options.productShell,
      );
      if (!href) return false;
      await (options.openExternal ?? openUrl)(href);
      return true;
    },
  };
  return Object.freeze(provider);
}
