import assert from "node:assert/strict";
import test from "node:test";

import { createComponentExtensionRegistry } from "./componentRegistry.ts";
import {
  normalizeReferenceSearchResults,
  normalizeReferenceTarget,
  referenceInsertionText,
} from "./referenceValidation.ts";
import { createClientProviderRegistry } from "./registry.ts";
import { createTauriClientProviders } from "./tauriDefaults.ts";
import {
  CLIENT_CAPABILITY_IDS,
  CLIENT_CAPABILITY_MANIFEST_VERSION,
} from "./types.ts";

function capabilityManifest(enabled = true) {
  return {
    version: CLIENT_CAPABILITY_MANIFEST_VERSION,
    capabilities: Object.fromEntries(
      CLIENT_CAPABILITY_IDS.map((id) => [id, enabled]),
    ),
  };
}

test("stock providers preserve Tauri identity, signing, relay, and shell behavior", async () => {
  const previousWindow = globalThis.window;
  const calls = [];
  let delivered = null;
  globalThis.window = {
    btoa: globalThis.btoa,
    __TAURI_INTERNALS__: {
      transformCallback: () => 41,
      unregisterCallback: () => {},
      invoke: async (command, args, options) => {
        calls.push({ command, args, options });
        if (command === "get_identity") {
          return {
            pubkey: "ab".repeat(32),
            display_name: "Buzz User",
            storage: "system-keyring",
          };
        }
        if (command === "sign_event" || command === "create_auth_event") {
          return JSON.stringify({
            id: command,
            pubkey: "ab".repeat(32),
            created_at: 1,
            kind: command === "sign_event" ? 9 : 22242,
            tags: [],
            content: "",
            sig: "cd".repeat(64),
          });
        }
        if (command === "get_relay_ws_url") return "wss://relay.example";
        if (command === "get_relay_http_url") return "https://relay.example";
        if (command === "get_media_proxy_port") return 43123;
        if (command === "plugin:websocket|connect") {
          delivered = args.onMessage;
          return 7;
        }
        if (command === "upload_media_bytes_raw") {
          return {
            url: "https://relay.example/media/1",
            sha256: "ef".repeat(32),
            size: 3,
            type: "text/plain",
            uploaded: 3,
          };
        }
        return undefined;
      },
    },
  };

  try {
    const providers = createTauriClientProviders();
    assert.equal(
      (await providers.identity.getIdentity()).displayName,
      "Buzz User",
    );
    assert.equal(
      (await providers.identity.signEvent({ kind: 9, content: "hi", tags: [] }))
        .id,
      "sign_event",
    );
    assert.equal(
      (
        await providers.identity.createAuthEvent({
          challenge: "nonce",
          relayUrl: "wss://relay.example",
        })
      ).id,
      "create_auth_event",
    );
    assert.equal(await providers.relay.getWsUrl(), "wss://relay.example");
    assert.equal(await providers.relay.getHttpUrl(), "https://relay.example");
    assert.equal(await providers.relay.getMediaProxyPort(), 43123);

    const deliveries = [];
    const connection = await providers.relay.connect({
      url: "wss://relay.example",
      onMessage: (value) => deliveries.push(value),
    });
    delivered.onmessage(["EOSE", "sub"]);
    await connection.send(["REQ", "sub", {}]);
    await connection.close("test complete");
    assert.deepEqual(deliveries, [["EOSE", "sub"]]);
    assert.deepEqual(
      calls.slice(-2).map(({ command }) => command),
      ["plugin:websocket|send", "plugin:websocket|disconnect"],
    );
    let dispatched = false;
    const uploaded = await providers.relay.uploadMediaFile({
      channelId: "3f5b5b2d-9406-4ba0-b6d5-5ce9e2f78cf8",
      file: {
        name: "note.txt",
        arrayBuffer: async () => new Uint8Array([1, 2, 3]).buffer,
      },
      onDispatch: () => {
        dispatched = true;
      },
    });
    assert.equal(uploaded.url, "https://relay.example/media/1");
    assert.equal(dispatched, true);
    assert.equal(calls.at(-1).command, "upload_media_bytes_raw");
    assert.equal(
      calls.at(-1).options.headers["x-buzz-filename"],
      "bm90ZS50eHQ",
    );
    assert.equal(
      calls.at(-1).options.headers["x-buzz-channel-id"],
      "M2Y1YjViMmQtOTQwNi00YmEwLWI2ZDUtNWNlOWUyZjc4Y2Y4",
    );
    assert.equal(providers.productShell.allowsRoute("/agents"), true);
    assert.equal(
      providers.productShell.capabilities.capabilities.remoteSigning,
      false,
    );
    assert.equal(
      providers.productShell.capabilities.capabilities.rawKeyAccess,
      true,
    );
    assert.equal(providers.agentActions.available, false);
    assert.deepEqual(await providers.references.search({}), []);
  } finally {
    globalThis.window = previousWindow;
  }
});

test("a fake enterprise provider replaces seams without mutating stock adapters", async () => {
  const defaults = createTauriClientProviders();
  const registry = createClientProviderRegistry(defaults);
  const signed = [];
  const enterpriseIdentity = {
    id: "example.remote-identity.v1",
    getIdentity: async () => ({ pubkey: "12".repeat(32), displayName: "Ada" }),
    getKeyStatus: async () => ({
      state: "ready",
      signingMode: "remote",
      rawKeyExportable: false,
    }),
    signEvent: async (input) => {
      signed.push(input);
      return { id: "signed-remotely" };
    },
    createAuthEvent: async () => ({ id: "enterprise-auth" }),
  };
  const enterpriseShell = {
    id: "example.product-shell.v1",
    branding: { productName: "Example" },
    capabilities: capabilityManifest(false),
    allowsRoute: (pathname) => pathname === "/",
  };
  const enterpriseRelay = {
    id: "example.browser-relay.v1",
    getWsUrl: async () => "wss://example.test/collaboration",
    getHttpUrl: async () => "https://example.test/collaboration",
    connect: async ({ onMessage }) => ({
      send: async (frame) => onMessage(frame),
      close: async () => {},
    }),
    uploadMediaFile: async () => ({
      url: "https://example.test/media/opaque",
      sha256: "34".repeat(32),
      size: 1,
      type: "application/octet-stream",
      uploaded: 1,
    }),
  };
  const reference = {
    href: "https://example.test/r/v1/table/opaque",
    id: "opaque",
    kind: "table",
    version: 1,
  };
  const enterpriseReferences = {
    id: "example.references.v1",
    search: async () => [{ reference, displayName: "Revenue" }],
    parseHref: (href) => (href === reference.href ? reference : null),
    hydrate: async () => ({ state: "available", displayName: "Revenue" }),
    open: async () => true,
  };
  const enterpriseComponents = createComponentExtensionRegistry();
  const ReferenceCard = () => null;
  enterpriseComponents.registerReference({
    id: "example.table-card.v1",
    matches: (target) => target.kind === "table",
    component: ReferenceCard,
  });

  registry.configure({
    identity: enterpriseIdentity,
    relay: enterpriseRelay,
    references: enterpriseReferences,
    components: enterpriseComponents,
    productShell: enterpriseShell,
  });

  assert.equal(
    (await registry.get().identity.getKeyStatus()).signingMode,
    "remote",
  );
  assert.equal(
    (await registry.get().identity.signEvent({ kind: 9 })).id,
    "signed-remotely",
  );
  assert.deepEqual(signed, [{ kind: 9 }]);
  assert.equal(registry.hasCapability("rawKeyAccess"), false);
  assert.equal(registry.get().productShell.allowsRoute("/agents"), false);
  assert.equal(
    await registry.get().relay.getWsUrl(),
    "wss://example.test/collaboration",
  );
  assert.equal(
    (await registry.get().references.search({}))[0].displayName,
    "Revenue",
  );
  assert.equal(
    registry.get().components.resolveReference(reference),
    ReferenceCard,
  );
});

test("component extensions are deterministic and preserve an empty fallback", () => {
  const registry = createComponentExtensionRegistry();
  const First = () => null;
  const Second = () => null;
  const unregister = registry.registerEvent({
    id: "example.agent-progress.v1",
    kinds: [30_001],
    matches: (event) => event.kind === 30_001,
    component: First,
  });
  registry.registerEvent({
    id: "example.agent-progress.catch-all",
    kinds: [30_001, 30_002, 30_002],
    channelTimelineKinds: [30_002, 30_002],
    matches: () => true,
    component: Second,
  });
  assert.deepEqual(registry.channelTimelineKinds(), [30_002]);
  assert.equal(registry.supportsChannelTimelineKind(30_002), true);
  assert.equal(
    registry.resolveEvent({ id: "1", kind: 30_001, body: "", createdAt: 1 }),
    First,
  );
  unregister();
  assert.deepEqual(registry.channelTimelineKinds(), [30_002]);
  assert.equal(
    registry.resolveEvent({ id: "1", kind: 30_001, body: "", createdAt: 1 }),
    Second,
  );
  assert.equal(
    createComponentExtensionRegistry().resolveEvent({
      id: "unknown",
      kind: 99,
      body: "fallback",
      createdAt: 1,
    }),
    null,
  );
  assert.throws(
    () =>
      registry.registerReference({
        id: "example.agent-progress.catch-all",
        matches: () => true,
        component: Second,
      }),
    /Duplicate/,
  );
  assert.throws(
    () =>
      createComponentExtensionRegistry().registerEvent({
        id: "example.invalid-kind.v1",
        kinds: [65_536],
        matches: () => true,
        component: First,
      }),
    /Invalid client event extension kind/,
  );
  assert.throws(
    () =>
      createComponentExtensionRegistry().registerEvent({
        id: "example.invalid-channel-kind.v1",
        kinds: [9],
        channelTimelineKinds: [50_001],
        matches: () => true,
        component: First,
      }),
    /subset of renderer kinds/,
  );
});

test("resource references persist only normalized opaque HTTPS links", () => {
  const valid = {
    href: "https://app.example.test/r/v1/table/opaque-123",
    id: "opaque-123",
    kind: "table",
    version: 1,
  };
  assert.deepEqual(normalizeReferenceTarget(valid), valid);
  assert.equal(referenceInsertionText(valid), `${valid.href} `);
  assert.equal(
    normalizeReferenceTarget({ ...valid, href: "http://example.test/r" }),
    null,
  );
  assert.equal(
    normalizeReferenceTarget({
      ...valid,
      href: "https://secret@example.test/r",
    }),
    null,
  );

  assert.deepEqual(
    normalizeReferenceSearchResults(
      [
        { reference: valid, displayName: " Revenue table " },
        { reference: valid, displayName: "Duplicate" },
        {
          reference: { ...valid, href: "javascript:alert(1)" },
          displayName: "Unsafe",
        },
      ],
      10,
    ),
    [
      {
        reference: valid,
        displayName: "Revenue table",
        secondaryLabel: null,
        iconUrl: null,
      },
    ],
  );
});

test("capability manifests are explicit and versioned", () => {
  const defaults = createTauriClientProviders();
  const independentDefaults = createTauriClientProviders();
  defaults.productShell.capabilities.capabilities.rawKeyAccess = false;
  assert.equal(
    independentDefaults.productShell.capabilities.capabilities.rawKeyAccess,
    true,
  );
  const registry = createClientProviderRegistry(defaults);
  assert.throws(
    () =>
      registry.configure({
        productShell: {
          ...defaults.productShell,
          capabilities: { version: 1, capabilities: {} },
        },
      }),
    /Missing client capability declaration/,
  );
  assert.equal(registry.get(), defaults);
  assert.throws(
    () =>
      registry.configure({
        productShell: {
          ...defaults.productShell,
          capabilities: { ...capabilityManifest(), version: 2 },
        },
      }),
    /Unsupported client capability manifest/,
  );
});
