import { z } from "zod";

import type { AgentActionInput, AgentActionProvider } from "./types";

const CLIENT_PROTOCOL = "scrydon-collaboration-client/v1";
const SHA256_HEX = /^[a-f0-9]{64}$/;

export const SCRYDON_AGENT_ACTION_PATH =
  "/api/collaboration/client/v1/agents/action";

const bindingFields = {
  dispatchId: z.uuid(),
  channelId: z.string().min(1).max(256),
  agentId: z.string().min(1).max(256),
  agentRunRef: z.string().min(1).max(256),
  projectionSha256: z.string().regex(SHA256_HEX),
};
const actionInputSchema = z.discriminatedUnion("action", [
  z.strictObject({
    ...bindingFields,
    action: z.literal("approve"),
    hitlRef: z.string().min(1).max(256),
  }),
  z.strictObject({
    ...bindingFields,
    action: z.literal("reject"),
    hitlRef: z.string().min(1).max(256),
  }),
  z.strictObject({
    ...bindingFields,
    action: z.literal("cancel"),
    hitlRef: z.string().min(1).max(256).optional(),
  }),
]);
const responseSchema = z.strictObject({
  protocol: z.literal(CLIENT_PROTOCOL),
  result: z.strictObject({
    status: z.literal("accepted"),
    action: z.enum(["approve", "reject", "cancel"]),
    dispatchId: z.uuid(),
    outcome: z.enum([
      "submitted",
      "awaiting_more_reviewers",
      "resuming",
      "rejected",
      "cancelled",
      "already_submitted",
    ]),
  }),
});

type ScrydonDevice = {
  communityId: string;
  tenantHost: string;
  deviceRef: string;
  deviceClass: "desktop";
};

export type CreateScrydonAgentActionProviderOptions = {
  device: ScrydonDevice;
  post: (path: string, body: unknown, signal?: AbortSignal) => Promise<unknown>;
  randomUuid: () => string;
};

/** Creates the Scrydon session-authenticated native agent action boundary. */
export function createScrydonAgentActionProvider(
  options: CreateScrydonAgentActionProviderOptions,
): AgentActionProvider {
  return {
    id: "scrydon.agent-actions.v1",
    available: true,
    async execute(input: AgentActionInput, requestOptions = {}) {
      const exactInput = actionInputSchema.parse(input);
      const decoded = await options.post(
        SCRYDON_AGENT_ACTION_PATH,
        {
          protocol: CLIENT_PROTOCOL,
          device: options.device,
          idempotencyKey: z.uuid().parse(options.randomUuid()),
          input: exactInput,
        },
        requestOptions.signal,
      );
      const response = responseSchema.safeParse(decoded);
      if (
        !response.success ||
        response.data.result.action !== exactInput.action ||
        response.data.result.dispatchId !== exactInput.dispatchId
      ) {
        throw new Error(
          "Scrydon collaboration returned an invalid agent action response.",
        );
      }
      return response.data.result;
    },
  };
}
