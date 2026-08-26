import {
  type Bot,
  CircleAlert,
  CircleX,
  Loader2,
  UserRoundCheck,
} from "lucide-react";
import { z } from "zod";

import { Badge, type BadgeProps } from "@/shared/ui/badge";
import { Progress } from "@/shared/ui/progress";
import type {
  ClientExtensionEvent,
  EventComponentExtension,
  EventExtensionRendererProps,
} from "./types";
import { parseScrydonResourceHref } from "./scrydonResourceProvider";

export const SCRYDON_AGENT_PROJECTION_EVENT_KIND = 44_210;

const MAX_PROJECTION_BODY_CHARS = 128_000;
const SHA256_HEX = /^[a-f0-9]{64}$/;
const SAFE_CODE = /^[a-z][a-z0-9_.-]{1,63}$/;
const referenceSchema = z
  .strictObject({
    kind: z.enum([
      "workflow",
      "file",
      "knowledge_base",
      "table",
      "data_source",
    ]),
    href: z.url().max(2_048),
  })
  .superRefine((reference, context) => {
    const parsed = parseScrydonResourceHref(reference.href);
    if (!parsed || parsed.kind !== reference.kind) {
      context.addIssue({
        code: "custom",
        path: ["href"],
        message:
          "reference must use the canonical opaque Scrydon resource path",
      });
    }
  });
const commonFields = {
  version: z.literal(1),
  dispatchId: z.uuid(),
  agentId: z.string().min(1).max(256),
  agentRunRef: z.string().min(1).max(256),
  sequence: z.number().int().nonnegative().max(Number.MAX_SAFE_INTEGER),
  projectionSha256: z.string().regex(SHA256_HEX),
  references: z.array(referenceSchema).max(50).readonly(),
};
const projectionSchema = z.discriminatedUnion("state", [
  z.strictObject({
    ...commonFields,
    state: z.literal("running"),
    progressPercent: z.number().int().min(0).max(100),
    publicMessage: z.string().min(1).max(512).optional(),
  }),
  z.strictObject({
    ...commonFields,
    state: z.literal("waiting_for_human"),
    hitlRef: z.string().min(1).max(256),
    hitlProjectionSha256: z.string().regex(SHA256_HEX),
  }),
  z.strictObject({
    ...commonFields,
    state: z.literal("failed"),
    failureCode: z.string().regex(SAFE_CODE),
    publicMessage: z.string().min(1).max(512),
  }),
  z.strictObject({
    ...commonFields,
    state: z.literal("cancelled"),
    reasonCode: z.string().regex(SAFE_CODE),
  }),
]);

export type ScrydonAgentProjection = z.infer<typeof projectionSchema>;

function tagOutcome(state: ScrydonAgentProjection["state"]): string {
  return state === "running" ? "progress" : state;
}

/** Strictly decode the bounded Scrydon projection carried by kind 44210. */
export function parseScrydonAgentProjection(
  event: ClientExtensionEvent,
): ScrydonAgentProjection | null {
  if (
    event.kind !== SCRYDON_AGENT_PROJECTION_EVENT_KIND ||
    event.body.length > MAX_PROJECTION_BODY_CHARS ||
    !event.tags
  ) {
    return null;
  }

  let decoded: unknown;
  try {
    decoded = JSON.parse(event.body);
  } catch {
    return null;
  }
  const parsed = projectionSchema.safeParse(decoded);
  if (!parsed.success) return null;

  const channelTags = event.tags.filter((tag) => tag[0] === "h");
  const agentTags = event.tags.filter((tag) => tag[0] === "scrydon-agent");
  const channelTag = channelTags[0];
  const agentTag = agentTags[0];
  if (
    channelTags.length !== 1 ||
    !channelTag ||
    channelTag.length !== 2 ||
    !channelTag[1] ||
    channelTag[1].length > 256 ||
    !z.uuid().safeParse(channelTag[1]).success ||
    agentTags.length !== 1 ||
    !agentTag ||
    agentTag.length !== 4 ||
    agentTag[1] !== "1" ||
    agentTag[2] !== parsed.data.dispatchId ||
    agentTag[3] !== tagOutcome(parsed.data.state)
  ) {
    return null;
  }

  return parsed.data;
}

type Presentation = {
  badge: NonNullable<BadgeProps["variant"]>;
  description: string;
  label: string;
  icon: typeof Bot;
};

function presentation(projection: ScrydonAgentProjection): Presentation {
  switch (projection.state) {
    case "running":
      return {
        badge: "info",
        description:
          projection.publicMessage ?? "The managed agent is working.",
        label: "Agent working",
        icon: Loader2,
      };
    case "waiting_for_human":
      return {
        badge: "warning",
        description:
          "Human approval is required before the managed agent can continue.",
        label: "Approval required",
        icon: UserRoundCheck,
      };
    case "failed":
      return {
        badge: "destructive",
        description: projection.publicMessage,
        label: "Agent failed",
        icon: CircleAlert,
      };
    case "cancelled":
      return {
        badge: "secondary",
        description: "The managed agent run was cancelled.",
        label: "Agent cancelled",
        icon: CircleX,
      };
  }
}

function ScrydonAgentProjectionCard({
  event,
  fallback,
}: EventExtensionRendererProps) {
  const projection = parseScrydonAgentProjection(event);
  if (!projection) return fallback;

  const state = presentation(projection);
  const Icon = state.icon;
  return (
    <section
      aria-label={state.label}
      className="my-1.5 max-w-2xl rounded-xl border border-border/70 bg-muted/30 px-3.5 py-3"
      data-scrydon-agent-state={projection.state}
    >
      <div className="flex items-center gap-2">
        <Icon
          aria-hidden
          className={
            projection.state === "running"
              ? "h-4 w-4 animate-spin text-blue-600 dark:text-blue-400"
              : "h-4 w-4 text-muted-foreground"
          }
        />
        <Badge variant={state.badge}>{state.label}</Badge>
        <span className="truncate text-xs text-muted-foreground">
          Managed agent
        </span>
      </div>
      <p className="mt-2 text-sm leading-5 text-foreground">
        {state.description}
      </p>
      {projection.state === "running" ? (
        <div className="mt-2 flex items-center gap-2">
          <Progress
            aria-label="Agent progress"
            className="h-1.5"
            value={projection.progressPercent}
          />
          <span className="w-9 text-right text-xs tabular-nums text-muted-foreground">
            {projection.progressPercent}%
          </span>
        </div>
      ) : null}
    </section>
  );
}

export const scrydonAgentProjectionExtension: EventComponentExtension = {
  id: "scrydon.agent-projection.v1",
  kinds: [SCRYDON_AGENT_PROJECTION_EVENT_KIND],
  channelTimelineKinds: [SCRYDON_AGENT_PROJECTION_EVENT_KIND],
  matches: (event) => parseScrydonAgentProjection(event) !== null,
  component: ScrydonAgentProjectionCard,
};
