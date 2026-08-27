import assert from "node:assert/strict";
import { after, afterEach, before, test } from "node:test";

import { JSDOM } from "jsdom";

import {
  SCRYDON_AGENT_PROJECTION_EVENT_KIND,
  scrydonAgentProjectionExtension,
} from "./ScrydonAgentProjection.tsx";

const CHANNEL_ID = "a73cd40a-17cb-4da9-807d-78da3b91e93b";
const DISPATCH_ID = "09ec1b2c-2f24-48f5-937c-a0d500101b71";
const dom = new JSDOM("<!doctype html><html><body></body></html>", {
  url: "http://localhost",
});

before(() => {
  Object.assign(globalThis, {
    document: dom.window.document,
    Element: dom.window.Element,
    HTMLElement: dom.window.HTMLElement,
    IS_REACT_ACT_ENVIRONMENT: true,
    MutationObserver: dom.window.MutationObserver,
    Node: dom.window.Node,
    window: dom.window,
  });
});

afterEach(async () => {
  const { cleanup } = await import("@testing-library/react");
  cleanup();
});

after(() => dom.window.close());

function waitingEvent() {
  return {
    id: "1".repeat(64),
    kind: SCRYDON_AGENT_PROJECTION_EVENT_KIND,
    body: JSON.stringify({
      version: 1,
      dispatchId: DISPATCH_ID,
      agentId: "agent-analyst",
      agentRunRef: "run-1",
      sequence: 4,
      projectionSha256: "a".repeat(64),
      references: [],
      state: "waiting_for_human",
      hitlRef: "hitl-1",
      hitlProjectionSha256: "b".repeat(64),
    }),
    createdAt: 1_700_000_000,
    tags: [
      ["h", CHANNEL_ID],
      ["scrydon-agent", "1", DISPATCH_ID, "waiting_for_human"],
    ],
  };
}

test("renders governed HITL controls and submits the exact approval binding", async () => {
  const calls = [];
  const agentActions = {
    id: "test.agent-actions.v1",
    available: true,
    execute: async (input) => {
      calls.push(input);
      return {
        status: "accepted",
        action: input.action,
        dispatchId: input.dispatchId,
        outcome: "resuming",
      };
    },
  };
  const { createElement } = await import("react");
  const { fireEvent, render, screen, waitFor } = await import(
    "@testing-library/react"
  );
  render(
    createElement(scrydonAgentProjectionExtension.component, {
      agentActions,
      channelId: CHANNEL_ID,
      event: waitingEvent(),
      fallback: createElement("p", null, "fallback"),
    }),
  );

  assert.ok(screen.getByRole("button", { name: "Approve" }));
  assert.ok(screen.getByRole("button", { name: "Reject" }));
  assert.ok(screen.getByRole("button", { name: "Cancel run" }));
  fireEvent.click(screen.getByRole("button", { name: "Approve" }));
  await waitFor(() =>
    assert.ok(screen.queryByText("Approved. The managed agent is resuming.")),
  );
  assert.equal(calls.length, 1);
  assert.deepEqual(calls[0], {
    action: "approve",
    dispatchId: DISPATCH_ID,
    channelId: CHANNEL_ID,
    agentId: "agent-analyst",
    agentRunRef: "run-1",
    hitlRef: "hitl-1",
    projectionSha256: "a".repeat(64),
  });
});

test("keeps controls hidden outside the event's exact channel", async () => {
  const { createElement } = await import("react");
  const { render, screen } = await import("@testing-library/react");
  render(
    createElement(scrydonAgentProjectionExtension.component, {
      agentActions: {
        id: "test.agent-actions.v1",
        available: true,
        execute: async () => {
          throw new Error("must not execute");
        },
      },
      channelId: "ffffffff-ffff-4fff-8fff-ffffffffffff",
      event: waitingEvent(),
      fallback: null,
    }),
  );

  assert.equal(screen.queryByRole("button", { name: "Approve" }), null);
  assert.equal(screen.queryByRole("button", { name: "Reject" }), null);
  assert.equal(screen.queryByRole("button", { name: "Cancel run" }), null);
});
