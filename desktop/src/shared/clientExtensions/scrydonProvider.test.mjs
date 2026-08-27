import assert from "node:assert/strict";
import test from "node:test";

import {
  createScrydonClientProviderOverrides,
  scrydonClientProviderConfigFromEnvironment,
} from "./scrydonProvider.ts";
import { buildScrydonNativeAuthorizeUrl } from "./scrydonNativeSession.ts";
import {
  CLIENT_CAPABILITY_IDS,
  CLIENT_CAPABILITY_MANIFEST_VERSION,
} from "./types.ts";

const COMMUNITY_ID = "01981274-2f80-7c9e-889d-e78bb10c8fb5";
const PUBKEY = "ab".repeat(32);
const SIG = "cd".repeat(64);

function productShell() {
  return {
    id: "buzz.product-shell.v1",
    branding: { productName: "Buzz" },
    capabilities: {
      version: CLIENT_CAPABILITY_MANIFEST_VERSION,
      capabilities: Object.fromEntries(
        CLIENT_CAPABILITY_IDS.map((id) => [id, true]),
      ),
    },
    allowsRoute: () => true,
  };
}

function storage() {
  const values = new Map();
  return {
    values,
    getItem: (key) => values.get(key) ?? null,
    setItem: (key, value) => values.set(key, value),
  };
}

function json(body, status = 200, headers = {}) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json", ...headers },
  });
}

function signedEvent(kind, tags = [], content = "") {
  return {
    id: "12".repeat(32),
    pubkey: PUBKEY,
    created_at: 1_787_680_000,
    kind,
    tags,
    content,
    sig: SIG,
  };
}

function config() {
  return scrydonClientProviderConfigFromEnvironment({
    VITE_BUZZ_PROVIDER_PROFILE: "scrydon",
    VITE_SCRYDON_API_URL: "https://platform.example.test",
    VITE_SCRYDON_SSO_URL: "https://console.example.test/buzz-native",
    VITE_SCRYDON_COMMUNITY_ID: COMMUNITY_ID,
    VITE_SCRYDON_TENANT_HOST: "COLLABORATION.EXAMPLE.TEST",
    VITE_SCRYDON_RELAY_URL: "wss://collaboration.example.test",
    VITE_SCRYDON_PRODUCT_NAME: "Scrydon Collaboration",
    VITE_SCRYDON_RESOURCE_ORIGIN: "https://platform.example.test",
    VITE_SCRYDON_NAVIGATION_ORIGINS:
      "https://analytics.example.test,https://agentic.example.test",
  });
}

test("compiled profile parsing preserves stock and rejects unsafe tenant URLs", () => {
  assert.equal(scrydonClientProviderConfigFromEnvironment({}), null);
  assert.equal(
    scrydonClientProviderConfigFromEnvironment({
      VITE_BUZZ_PROVIDER_PROFILE: "stock",
    }),
    null,
  );
  assert.throws(
    () =>
      scrydonClientProviderConfigFromEnvironment({
        VITE_BUZZ_PROVIDER_PROFILE: "scrydon",
      }),
    /VITE_SCRYDON_TENANT_HOST is required/,
  );
  assert.throws(
    () =>
      scrydonClientProviderConfigFromEnvironment({
        VITE_BUZZ_PROVIDER_PROFILE: "scrydon",
        VITE_SCRYDON_API_URL: "http://platform.example.test",
        VITE_SCRYDON_COMMUNITY_ID: COMMUNITY_ID,
        VITE_SCRYDON_TENANT_HOST: "collaboration.example.test",
        VITE_SCRYDON_RELAY_URL: "wss://collaboration.example.test",
      }),
    /HTTPS origin/,
  );
  assert.throws(
    () =>
      scrydonClientProviderConfigFromEnvironment({
        VITE_BUZZ_PROVIDER_PROFILE: "scrydon",
        VITE_SCRYDON_API_URL: "https://platform.example.test",
        VITE_SCRYDON_SSO_URL: "https://console.example.test/buzz-native",
        VITE_SCRYDON_COMMUNITY_ID: COMMUNITY_ID,
        VITE_SCRYDON_TENANT_HOST: "collaboration.example.test",
        VITE_SCRYDON_RELAY_URL: "wss://other.example.test",
      }),
    /tenant-bound WSS URL/,
  );

  assert.deepEqual(config(), {
    apiBaseUrl: "https://platform.example.test",
    ssoAuthorizeUrl: "https://console.example.test/buzz-native",
    communityId: COMMUNITY_ID,
    navigationOrigins: [
      "https://agentic.example.test",
      "https://analytics.example.test",
    ],
    resourceOrigin: "https://platform.example.test",
    tenantHost: "collaboration.example.test",
    relayUrl: "wss://collaboration.example.test/",
    productName: "Scrydon Collaboration",
    allowInsecureDevelopmentUrls: false,
  });
});

test("native transport coalesces system-browser sign-in and retries once", async () => {
  let established = false;
  let establishCalls = 0;
  const posts = [];
  const nativeSession = {
    async establish(input) {
      establishCalls += 1;
      assert.equal(input.apiBaseUrl, "https://platform.example.test");
      assert.equal(
        input.authorizeUrl,
        "https://console.example.test/buzz-native",
      );
      await Promise.resolve();
      established = true;
    },
    async post(input) {
      posts.push(input);
      if (!established) {
        return json(
          {
            error: {
              code: "collaboration.native_session.required",
              message: "A live Scrydon session is required.",
              retryable: false,
            },
          },
          401,
        );
      }
      return json({
        protocol: "scrydon-collaboration-client/v1",
        identity: { pubkey: PUBKEY, displayName: "Ada" },
        keyStatus: {
          state: "ready",
          signingMode: "remote",
          rawKeyExportable: false,
        },
      });
    },
  };
  const provider = createScrydonClientProviderOverrides(
    config(),
    productShell(),
    {
      nativeSession,
      fetch: async () => {
        throw new Error("WebView fetch must not carry the native session");
      },
      storage: storage(),
      randomUuid: () => "01981274-2f80-7c9e-889d-e78bb10c8fb9",
    },
  );

  const [identity, keyStatus] = await Promise.all([
    provider.identity.getIdentity(),
    provider.identity.getKeyStatus(),
  ]);
  assert.equal(identity.pubkey, PUBKEY);
  assert.equal(keyStatus.state, "ready");
  assert.equal(establishCalls, 1);
  assert.equal(posts.length, 4);
  assert.ok(posts.every(({ path }) => path.endsWith("/identity")));
});

test("native authorization URL carries only the PKCE challenge and device binding", () => {
  const state = "A".repeat(43);
  const challenge = "C".repeat(43);
  const url = new URL(
    buildScrydonNativeAuthorizeUrl(
      "https://console.example.test/buzz-native",
      {
        communityId: COMMUNITY_ID,
        tenantHost: "collaboration.example.test",
        deviceRef: "desktop:01981274-2f80-7c9e-889d-e78bb10c8fb9",
        deviceClass: "desktop",
      },
      state,
      challenge,
    ),
  );
  assert.equal(url.searchParams.get("state"), state);
  assert.equal(url.searchParams.get("codeChallenge"), challenge);
  assert.equal(url.searchParams.get("codeChallengeMethod"), "S256");
  assert.equal(url.searchParams.has("codeVerifier"), false);
  assert.equal(url.searchParams.has("session"), false);
  assert.equal(url.searchParams.has("token"), false);
});

test("managed identity sends only session-bound device and unsigned event data", async () => {
  const calls = [];
  const deviceStorage = storage();
  const fetch = async (url, init) => {
    const body = JSON.parse(init.body);
    calls.push({ url: String(url), init, body });
    if (String(url).endsWith("/identity")) {
      return json({
        protocol: "scrydon-collaboration-client/v1",
        identity: { pubkey: PUBKEY, displayName: "Ada" },
        keyStatus: {
          state: "ready",
          signingMode: "remote",
          rawKeyExportable: false,
        },
      });
    }
    if (String(url).endsWith("/auth-event")) {
      return json({
        protocol: "scrydon-collaboration-client/v1",
        event: signedEvent(22_242, [
          ["relay", "wss://collaboration.example.test/"],
          ["challenge", body.challenge],
          ["assertion", "server-owned-single-use-token"],
        ]),
      });
    }
    return json({
      protocol: "scrydon-collaboration-client/v1",
      event: signedEvent(body.event.kind, body.event.tags, body.event.content),
    });
  };
  const overrides = createScrydonClientProviderOverrides(
    config(),
    productShell(),
    {
      fetch,
      storage: deviceStorage,
      randomUuid: () => "01981274-2f80-7c9e-889d-e78bb10c8fb9",
    },
  );

  assert.deepEqual(await overrides.identity.getIdentity(), {
    pubkey: PUBKEY,
    displayName: "Ada",
    lost: false,
  });
  assert.equal(
    (
      await overrides.identity.signEvent({
        kind: 9,
        content: "classified message",
        tags: [["h", "channel-1"]],
      })
    ).pubkey,
    PUBKEY,
  );
  assert.equal(
    (
      await overrides.identity.createAuthEvent({
        challenge: "relay-challenge",
        relayUrl: "wss://collaboration.example.test",
      })
    ).kind,
    22_242,
  );

  assert.equal(calls.length, 3);
  assert.ok(calls.every(({ init }) => init.credentials === "include"));
  assert.ok(calls.every(({ init }) => init.redirect === "error"));
  assert.deepEqual(
    calls.map(({ body }) => body.device.deviceRef),
    Array(3).fill("desktop:01981274-2f80-7c9e-889d-e78bb10c8fb9"),
  );
  assert.equal(calls[1].body.expectedPublicKey, PUBKEY);
  assert.equal(calls[2].body.expectedPublicKey, PUBKEY);
  assert.equal(calls[2].body.relayAssertion, undefined);
  assert.equal(JSON.stringify(calls).includes("privateKey"), false);
  assert.equal(
    JSON.stringify(calls).includes("server-owned-single-use-token"),
    false,
  );
  assert.equal(
    overrides.productShell.branding.productName,
    "Scrydon Collaboration",
  );
  assert.equal(
    overrides.productShell.capabilities.capabilities.remoteSigning,
    true,
  );
  assert.equal(
    overrides.productShell.capabilities.capabilities.rawKeyAccess,
    false,
  );
  assert.equal(
    overrides.productShell.capabilities.capabilities.identityImport,
    false,
  );
  assert.equal(deviceStorage.values.size, 1);
});

test("managed identity keeps server failures bounded and fails relay switching closed", async () => {
  const provider = createScrydonClientProviderOverrides(
    config(),
    productShell(),
    {
      fetch: async () =>
        json(
          {
            error: {
              code: "collaboration.signing.unauthenticated",
              message: "A live Scrydon session is required.",
              retryable: false,
            },
          },
          401,
        ),
      storage: storage(),
      randomUuid: () => "01981274-2f80-7c9e-889d-e78bb10c8fb9",
    },
  );

  await assert.rejects(
    provider.identity.getIdentity(),
    /A live Scrydon session is required/,
  );
  await assert.rejects(
    provider.identity.createAuthEvent({
      challenge: "challenge",
      relayUrl: "wss://other.example.test",
    }),
    /tenant-bound WSS URL/,
  );

  const oversized = createScrydonClientProviderOverrides(
    config(),
    productShell(),
    {
      fetch: async () => json({}, 200, { "content-length": "4750001" }),
      storage: storage(),
      randomUuid: () => "01981274-2f80-7c9e-889d-e78bb10c8fb9",
    },
  );
  await assert.rejects(oversized.identity.getIdentity(), /invalid response/);
});

test("resource references persist only opaque links and re-authorize navigation", async () => {
  const bindingId = "01981274-2f80-7c9e-889d-e78bb10c8fba";
  const href = `https://platform.example.test/api/collaboration/resources/v1/table/${bindingId}`;
  const calls = [];
  const opened = [];
  const overrides = createScrydonClientProviderOverrides(
    config(),
    productShell(),
    {
      fetch: async (url, init) => {
        const body = JSON.parse(init.body);
        calls.push({ url: String(url), body });
        if (String(url).endsWith("/resources/search")) {
          return json({
            protocol: "scrydon-collaboration-client/v1",
            result: {
              status: "available",
              items: [
                {
                  reference: { kind: "table", href },
                  displayLabel: "Customers",
                  subtitle: "12 rows",
                  iconKey: "table",
                },
              ],
            },
          });
        }
        return json({
          protocol: "scrydon-collaboration-client/v1",
          result: {
            status: "available",
            resources: [
              {
                status: "available",
                reference: { kind: "table", href },
                representation: {
                  kind: "display",
                  displayLabel: "Customers",
                  subtitle: "12 rows",
                  navigationHref:
                    "https://analytics.example.test/tables/table-1",
                },
              },
            ],
          },
        });
      },
      openExternal: async (url) => opened.push(url),
      storage: storage(),
      randomUuid: () => "01981274-2f80-7c9e-889d-e78bb10c8fb9",
    },
  );
  const context = {
    channelId: "channel-1",
    channelType: "stream",
    surface: "composer",
  };

  const results = await overrides.references.search({
    query: "cust",
    context,
    limit: 10,
  });
  assert.deepEqual(results, [
    {
      reference: { href, id: bindingId, kind: "table", version: 1 },
      displayName: "Customers",
      secondaryLabel: "12 rows",
    },
  ]);
  assert.deepEqual(
    await overrides.references.hydrate({
      reference: results[0].reference,
      context: { ...context, surface: "message" },
    }),
    {
      state: "available",
      displayName: "Customers",
      secondaryLabel: "12 rows",
    },
  );
  assert.equal(
    await overrides.references.open({
      reference: results[0].reference,
      context: { ...context, surface: "message" },
    }),
    true,
  );

  assert.equal(opened[0], "https://analytics.example.test/tables/table-1");
  assert.deepEqual(calls[0].body.kinds, [
    "data_source",
    "file",
    "knowledge_base",
    "table",
    "workflow",
  ]);
  assert.equal(calls[0].body.channelId, "channel-1");
  assert.equal(calls[1].body.purpose, "render");
  assert.equal(calls[2].body.purpose, "navigate");
  assert.equal(JSON.stringify(calls).includes("table-1"), false);
  assert.equal(
    overrides.references.parseHref(
      href.replace("platform.example.test", "attacker.example.test"),
    ),
    null,
  );
});

test("resource navigation rejects destinations outside the product allowlist", async () => {
  const bindingId = "01981274-2f80-7c9e-889d-e78bb10c8fba";
  const href = `https://platform.example.test/api/collaboration/resources/v1/workflow/${bindingId}`;
  let opened = false;
  const overrides = createScrydonClientProviderOverrides(
    config(),
    productShell(),
    {
      fetch: async () =>
        json({
          protocol: "scrydon-collaboration-client/v1",
          result: {
            status: "available",
            resources: [
              {
                status: "available",
                reference: { kind: "workflow", href },
                representation: {
                  kind: "display",
                  displayLabel: "Deploy",
                  navigationHref: "https://attacker.example.test/phish",
                },
              },
            ],
          },
        }),
      openExternal: async () => {
        opened = true;
      },
      storage: storage(),
      randomUuid: () => "01981274-2f80-7c9e-889d-e78bb10c8fb9",
    },
  );

  assert.equal(
    await overrides.references.open({
      reference: { href, id: bindingId, kind: "workflow", version: 1 },
      context: {
        channelId: "channel-1",
        channelType: "stream",
        surface: "message",
      },
    }),
    false,
  );
  assert.equal(opened, false);
});

test("native agent actions carry only the exact projection binding and managed device", async () => {
  const calls = [];
  const ids = [
    "01981274-2f80-7c9e-889d-e78bb10c8fb9",
    "01981274-2f80-7c9e-889d-e78bb10c8fba",
  ];
  const overrides = createScrydonClientProviderOverrides(
    config(),
    productShell(),
    {
      fetch: async (url, init) => {
        const body = JSON.parse(init.body);
        calls.push({ url: String(url), init, body });
        return json({
          protocol: "scrydon-collaboration-client/v1",
          result: {
            status: "accepted",
            action: body.input.action,
            dispatchId: body.input.dispatchId,
            outcome: "resuming",
          },
        });
      },
      storage: storage(),
      randomUuid: () => ids.shift(),
    },
  );
  const input = {
    action: "approve",
    dispatchId: "09ec1b2c-2f24-48f5-937c-a0d500101b71",
    channelId: "a73cd40a-17cb-4da9-807d-78da3b91e93b",
    agentId: "agent-analyst",
    agentRunRef: "run-1",
    hitlRef: "hitl-1",
    projectionSha256: "a".repeat(64),
  };

  assert.equal(overrides.agentActions.available, true);
  assert.deepEqual(await overrides.agentActions.execute(input), {
    status: "accepted",
    action: "approve",
    dispatchId: input.dispatchId,
    outcome: "resuming",
  });
  assert.equal(
    calls[0].url,
    "https://platform.example.test/api/collaboration/client/v1/agents/action",
  );
  assert.equal(calls[0].init.credentials, "include");
  assert.deepEqual(calls[0].body, {
    protocol: "scrydon-collaboration-client/v1",
    device: {
      communityId: COMMUNITY_ID,
      tenantHost: "collaboration.example.test",
      deviceRef: "desktop:01981274-2f80-7c9e-889d-e78bb10c8fb9",
      deviceClass: "desktop",
    },
    idempotencyKey: "01981274-2f80-7c9e-889d-e78bb10c8fba",
    input,
  });
  assert.equal(JSON.stringify(calls).includes("reason"), false);
});

test("native agent actions reject a mismatched server acknowledgement", async () => {
  const overrides = createScrydonClientProviderOverrides(
    config(),
    productShell(),
    {
      fetch: async () =>
        json({
          protocol: "scrydon-collaboration-client/v1",
          result: {
            status: "accepted",
            action: "reject",
            dispatchId: "09ec1b2c-2f24-48f5-937c-a0d500101b71",
            outcome: "rejected",
          },
        }),
      storage: storage(),
      randomUuid: () => "01981274-2f80-7c9e-889d-e78bb10c8fb9",
    },
  );

  await assert.rejects(
    overrides.agentActions.execute({
      action: "approve",
      dispatchId: "09ec1b2c-2f24-48f5-937c-a0d500101b71",
      channelId: "a73cd40a-17cb-4da9-807d-78da3b91e93b",
      agentId: "agent-analyst",
      agentRunRef: "run-1",
      hitlRef: "hitl-1",
      projectionSha256: "a".repeat(64),
    }),
    /invalid agent action response/,
  );
});
