import assert from "node:assert/strict";
import test from "node:test";

import {
  formatTimelineMessages,
  isTimelineContentEvent,
} from "@/features/messages/lib/formatTimelineMessages.ts";
import {
  buildChannelFilter,
  buildChannelHistoryFilter,
  getChannelEventKinds,
  getChannelTimelineContentKinds,
} from "@/shared/api/relayChannelFilters.ts";
import { getClientProviders } from "./registry.ts";

const EXTENSION_KIND = 50_001;

test("registered event kinds flow through live, history, and timeline rendering", () => {
  const ExtensionCard = () => null;
  const unregister = getClientProviders().components.registerEvent({
    id: "example.agent-progress.v1",
    kinds: [EXTENSION_KIND],
    channelTimelineKinds: [EXTENSION_KIND],
    matches: (event) => event.kind === EXTENSION_KIND,
    component: ExtensionCard,
  });

  try {
    assert.ok(getChannelEventKinds().includes(EXTENSION_KIND));
    assert.ok(getChannelTimelineContentKinds().includes(EXTENSION_KIND));
    assert.ok(
      buildChannelFilter("channel-1", 50).kinds.includes(EXTENSION_KIND),
    );
    assert.ok(
      buildChannelHistoryFilter("channel-1", 50).kinds.includes(EXTENSION_KIND),
    );

    const event = {
      id: "11".repeat(32),
      pubkey: "22".repeat(32),
      created_at: 1_700_000_000,
      kind: EXTENSION_KIND,
      tags: [["h", "channel-1"]],
      content: "Safe fallback",
      sig: "33".repeat(64),
    };
    assert.equal(isTimelineContentEvent(event), true);
    const messages = formatTimelineMessages([event], null, undefined, null);
    assert.equal(messages.length, 1);
    assert.equal(messages[0].kind, EXTENSION_KIND);
    assert.equal(messages[0].body, "Safe fallback");
  } finally {
    unregister();
  }

  assert.equal(getChannelEventKinds().includes(EXTENSION_KIND), false);
  assert.equal(isTimelineContentEvent({ kind: EXTENSION_KIND }), false);
});
