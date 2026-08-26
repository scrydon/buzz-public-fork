import assert from "node:assert/strict";
import test from "node:test";

import {
  mapReferenceMentions,
  mergeReferenceMentions,
} from "./referenceMentions.ts";

test("resource suggestions insert only opaque links and never Nostr recipients", () => {
  const href = "https://app.example.test/r/v1/table/opaque-123";
  const [suggestion] = mapReferenceMentions([
    {
      reference: { href, id: "opaque-123", kind: "table", version: 1 },
      displayName: "Restricted revenue table",
      secondaryLabel: "Table",
    },
  ]);

  assert.deepEqual(suggestion.reference, {
    href,
    id: "opaque-123",
    kind: "table",
    version: 1,
  });
  assert.equal(suggestion.insertText, `${href} `);
  assert.equal(suggestion.insertText.includes(suggestion.displayName), false);
  assert.equal(suggestion.pubkey, undefined);
  assert.equal(suggestion.personaId, undefined);
});

test("resource suggestions retain bounded space in a full people palette", () => {
  const people = Array.from({ length: 50 }, (_, index) => ({
    displayName: `Person ${index}`,
  }));
  const resources = Array.from({ length: 10 }, (_, index) => ({
    displayName: `Resource ${index}`,
    kind: "reference",
  }));
  const merged = mergeReferenceMentions(people, resources);

  assert.equal(merged.length, 50);
  assert.equal(merged[39].displayName, "Person 39");
  assert.equal(merged[40].displayName, "Resource 0");
});
