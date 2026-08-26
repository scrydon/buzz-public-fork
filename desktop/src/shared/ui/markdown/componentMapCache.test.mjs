import assert from "node:assert/strict";
import test from "node:test";

import { createMarkdownComponentMapCache } from "./componentMapCache.ts";

test("markdown component maps remain stable within an exact render variant", () => {
  let calls = 0;
  const getComponents = createMarkdownComponentMapCache(() => {
    calls += 1;
    return { p: () => null };
  });

  const first = getComponents(true, false, false, false);
  const again = getComponents(true, false, false, false);
  assert.equal(again, first);
  assert.equal(calls, 1);
  assert.equal(first.variant, "8:i");
});

test("every render flag partitions the component and parsed-node caches", () => {
  const getComponents = createMarkdownComponentMapCache(() => ({}));
  const variants = new Set([
    getComponents(false, false, false, false).variant,
    getComponents(true, false, false, false).variant,
    getComponents(false, true, false, false).variant,
    getComponents(false, false, true, false).variant,
    getComponents(false, false, false, true).variant,
  ]);
  assert.equal(variants.size, 5);
});
