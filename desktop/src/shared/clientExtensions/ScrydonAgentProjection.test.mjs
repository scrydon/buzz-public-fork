import assert from "node:assert/strict";
import test from "node:test";

import {
  parseScrydonAgentProjection,
  SCRYDON_AGENT_PROJECTION_EVENT_KIND,
  scrydonAgentActionInput,
  scrydonAgentProjectionExtension,
} from "./ScrydonAgentProjection.tsx";

const DISPATCH_ID = "09ec1b2c-2f24-48f5-937c-a0d500101b71";
const CHANNEL_ID = "a73cd40a-17cb-4da9-807d-78da3b91e93b";
const REFERENCE_ID = "0c66ce99-ea19-4915-ab6f-7c72af9c8b72";

function event(content, overrides = {}) {
  return {
    id: "1".repeat(64),
    kind: SCRYDON_AGENT_PROJECTION_EVENT_KIND,
    body: JSON.stringify(content),
    createdAt: 1_700_000_000,
    pubkey: "2".repeat(64),
    tags: [
      ["h", CHANNEL_ID],
      [
        "scrydon-agent",
        "1",
        DISPATCH_ID,
        content.state === "running" ? "progress" : content.state,
      ],
    ],
    ...overrides,
  };
}

function common(state) {
  return {
    version: 1,
    dispatchId: DISPATCH_ID,
    agentId: "agent-analyst",
    agentRunRef: "run-1",
    sequence: 4,
    projectionSha256: "a".repeat(64),
    references: [
      {
        kind: "table",
        href: `https://app.example.test/api/collaboration/resources/v1/table/${REFERENCE_ID}`,
      },
    ],
    state,
  };
}

test("strictly accepts every Scrydon agent projection state", () => {
  const values = [
    {
      ...common("running"),
      progressPercent: 40,
      publicMessage: "Reviewing sources.",
    },
    {
      ...common("waiting_for_human"),
      hitlRef: "hitl-1",
      hitlProjectionSha256: "b".repeat(64),
    },
    {
      ...common("failed"),
      failureCode: "agent.execution_failed",
      publicMessage: "The managed agent could not finish.",
    },
    { ...common("cancelled"), reasonCode: "agent.cancelled" },
  ];

  for (const value of values) {
    const parsed = parseScrydonAgentProjection(event(value));
    assert.equal(parsed?.state, value.state);
  }
});

test("rejects malformed content, metadata mismatches, and non-opaque references", () => {
  const running = { ...common("running"), progressPercent: 40 };
  assert.equal(
    parseScrydonAgentProjection(event({ ...running, unexpected: true })),
    null,
  );
  assert.equal(
    parseScrydonAgentProjection(
      event(running, {
        tags: [
          ["h", CHANNEL_ID],
          ["scrydon-agent", "1", DISPATCH_ID, "failed"],
        ],
      }),
    ),
    null,
  );
  assert.equal(
    parseScrydonAgentProjection(
      event({
        ...running,
        references: [
          {
            kind: "table",
            href: `https://app.example.test/api/collaboration/resources/v1/workflow/${REFERENCE_ID}`,
          },
        ],
      }),
    ),
    null,
  );
  assert.equal(
    parseScrydonAgentProjection(
      event({
        ...running,
        references: [
          { kind: "table", href: "https://app.example.test/public/table" },
        ],
      }),
    ),
    null,
  );
  assert.equal(
    parseScrydonAgentProjection(event(running, { tags: undefined })),
    null,
  );
});

test("registers kind 44210 as a native channel timeline extension", () => {
  assert.deepEqual(scrydonAgentProjectionExtension.kinds, [44_210]);
  assert.deepEqual(
    scrydonAgentProjectionExtension.channelTimelineKinds,
    [44_210],
  );
  assert.equal(
    scrydonAgentProjectionExtension.matches(
      event({ ...common("running"), progressPercent: 10 }),
    ),
    true,
  );
});

test("builds actions from the exact immutable projection and channel binding", () => {
  const waiting = parseScrydonAgentProjection(
    event({
      ...common("waiting_for_human"),
      hitlRef: "hitl-1",
      hitlProjectionSha256: "b".repeat(64),
    }),
  );
  assert.ok(waiting);
  assert.deepEqual(scrydonAgentActionInput(waiting, CHANNEL_ID, "approve"), {
    action: "approve",
    dispatchId: DISPATCH_ID,
    channelId: CHANNEL_ID,
    agentId: "agent-analyst",
    agentRunRef: "run-1",
    hitlRef: "hitl-1",
    projectionSha256: "a".repeat(64),
  });
  assert.equal(
    scrydonAgentActionInput(waiting, "not-a-channel-id", "approve"),
    null,
  );

  const running = parseScrydonAgentProjection(
    event({ ...common("running"), progressPercent: 40 }),
  );
  assert.ok(running);
  assert.equal(scrydonAgentActionInput(running, CHANNEL_ID, "reject"), null);
  assert.deepEqual(scrydonAgentActionInput(running, CHANNEL_ID, "cancel"), {
    action: "cancel",
    dispatchId: DISPATCH_ID,
    channelId: CHANNEL_ID,
    agentId: "agent-analyst",
    agentRunRef: "run-1",
    projectionSha256: "a".repeat(64),
  });
});
