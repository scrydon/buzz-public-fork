import {
  type Bot,
  CircleAlert,
  CircleX,
  Loader2,
  UserRoundCheck,
} from "lucide-react";
import { useRef, useState } from "react";
import { z } from "zod";

import { Badge, type BadgeProps } from "@/shared/ui/badge";
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
  AlertDialogTrigger,
} from "@/shared/ui/alert-dialog";
import { Button } from "@/shared/ui/button";
import { Progress } from "@/shared/ui/progress";
import type {
  AgentActionInput,
  AgentActionProvider,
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

type ParsedProjectionEvent = {
  channelId: string;
  projection: ScrydonAgentProjection;
};

function tagOutcome(state: ScrydonAgentProjection["state"]): string {
  return state === "running" ? "progress" : state;
}

function parseProjectionEvent(
  event: ClientExtensionEvent,
): ParsedProjectionEvent | null {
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

  return { channelId: channelTag[1], projection: parsed.data };
}

/** Strictly decode the bounded Scrydon projection carried by kind 44210. */
export function parseScrydonAgentProjection(
  event: ClientExtensionEvent,
): ScrydonAgentProjection | null {
  return parseProjectionEvent(event)?.projection ?? null;
}

/** Builds only actions valid for the displayed immutable projection. */
export function scrydonAgentActionInput(
  projection: ScrydonAgentProjection,
  channelId: string,
  action: AgentActionInput["action"],
): AgentActionInput | null {
  if (!z.uuid().safeParse(channelId).success) return null;
  const binding = {
    dispatchId: projection.dispatchId,
    channelId,
    agentId: projection.agentId,
    agentRunRef: projection.agentRunRef,
    projectionSha256: projection.projectionSha256,
  };
  if (action === "cancel") {
    if (
      projection.state !== "running" &&
      projection.state !== "waiting_for_human"
    ) {
      return null;
    }
    return {
      ...binding,
      action,
      ...(projection.state === "waiting_for_human"
        ? { hitlRef: projection.hitlRef }
        : {}),
    };
  }
  return projection.state === "waiting_for_human"
    ? { ...binding, action, hitlRef: projection.hitlRef }
    : null;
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

type ActionFeedback =
  | { kind: "success"; message: string }
  | { kind: "error"; message: string };

function actionOutcomeMessage(
  outcome: Awaited<ReturnType<AgentActionProvider["execute"]>>["outcome"],
): string {
  switch (outcome) {
    case "submitted":
      return "The action was submitted.";
    case "awaiting_more_reviewers":
      return "Your approval was recorded. Waiting for the remaining reviewers.";
    case "resuming":
      return "Approved. The managed agent is resuming.";
    case "rejected":
      return "Rejected. The managed agent will not continue past this gate.";
    case "cancelled":
      return "The managed agent run was cancelled.";
    case "already_submitted":
      return "You already submitted a decision for this approval gate.";
  }
}

function ConfirmedActionButton({
  description,
  disabled,
  label,
  onConfirm,
  title,
}: {
  description: string;
  disabled: boolean;
  label: string;
  onConfirm: () => void;
  title: string;
}) {
  return (
    <AlertDialog>
      <AlertDialogTrigger asChild>
        <Button disabled={disabled} size="sm" type="button" variant="outline">
          {label}
        </Button>
      </AlertDialogTrigger>
      <AlertDialogContent>
        <AlertDialogHeader>
          <AlertDialogTitle>{title}</AlertDialogTitle>
          <AlertDialogDescription>{description}</AlertDialogDescription>
        </AlertDialogHeader>
        <AlertDialogFooter>
          <AlertDialogCancel asChild>
            <Button type="button" variant="outline">
              Go back
            </Button>
          </AlertDialogCancel>
          <AlertDialogAction asChild>
            <Button onClick={onConfirm} type="button" variant="destructive">
              {label}
            </Button>
          </AlertDialogAction>
        </AlertDialogFooter>
      </AlertDialogContent>
    </AlertDialog>
  );
}

function AgentActionControls({
  channelId,
  projection,
  provider,
}: {
  channelId: string;
  projection: ScrydonAgentProjection;
  provider: AgentActionProvider;
}) {
  const submitting = useRef(false);
  const [pendingAction, setPendingAction] = useState<
    AgentActionInput["action"] | null
  >(null);
  const [feedback, setFeedback] = useState<ActionFeedback | null>(null);
  const settled = feedback?.kind === "success";

  async function submit(action: AgentActionInput["action"]): Promise<void> {
    const input = scrydonAgentActionInput(projection, channelId, action);
    if (!input || submitting.current) return;
    submitting.current = true;
    setPendingAction(action);
    setFeedback(null);
    try {
      const result = await provider.execute(input);
      setFeedback({
        kind: "success",
        message: actionOutcomeMessage(result.outcome),
      });
    } catch (error) {
      setFeedback({
        kind: "error",
        message:
          error instanceof Error && error.message.trim()
            ? error.message.trim().slice(0, 512)
            : "The agent action could not be applied. Refresh and try again.",
      });
    } finally {
      submitting.current = false;
      setPendingAction(null);
    }
  }

  const disabled = pendingAction !== null || settled;
  return (
    <div className="mt-3 border-t border-border/60 pt-3">
      <div className="flex flex-wrap items-center gap-2">
        {projection.state === "waiting_for_human" ? (
          <>
            <Button
              disabled={disabled}
              onClick={() => void submit("approve")}
              size="sm"
              type="button"
            >
              Approve
            </Button>
            <ConfirmedActionButton
              description="This rejects the current approval gate and prevents the managed agent from continuing through it."
              disabled={disabled}
              label="Reject"
              onConfirm={() => void submit("reject")}
              title="Reject this agent decision?"
            />
          </>
        ) : null}
        <ConfirmedActionButton
          description="This terminates the current managed-agent execution and revokes its remaining run authority."
          disabled={disabled}
          label="Cancel run"
          onConfirm={() => void submit("cancel")}
          title="Cancel this agent run?"
        />
        {pendingAction ? (
          <span
            aria-live="polite"
            className="inline-flex items-center gap-1.5 text-xs text-muted-foreground"
          >
            <Loader2 aria-hidden className="h-3.5 w-3.5 animate-spin" />
            Applying {pendingAction}…
          </span>
        ) : null}
      </div>
      {feedback ? (
        <p
          aria-live="polite"
          className={
            feedback.kind === "error"
              ? "mt-2 text-xs text-destructive"
              : "mt-2 text-xs text-muted-foreground"
          }
          role={feedback.kind === "error" ? "alert" : "status"}
        >
          {feedback.message}
        </p>
      ) : null}
    </div>
  );
}

function ScrydonAgentProjectionCard({
  agentActions,
  channelId,
  event,
  fallback,
}: EventExtensionRendererProps) {
  const parsed = parseProjectionEvent(event);
  if (!parsed) return fallback;
  const { projection } = parsed;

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
      {agentActions.available &&
      channelId === parsed.channelId &&
      (projection.state === "running" ||
        projection.state === "waiting_for_human") ? (
        <AgentActionControls
          channelId={parsed.channelId}
          projection={projection}
          provider={agentActions}
        />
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
