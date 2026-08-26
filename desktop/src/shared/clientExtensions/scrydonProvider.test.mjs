import assert from "node:assert/strict";
import test from "node:test";

import {
  createScrydonClientProviderOverrides,
  scrydonClientProviderConfigFromEnvironment,
} from "./scrydonProvider.ts";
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
    VITE_SCRYDON_COMMUNITY_ID: COMMUNITY_ID,
    VITE_SCRYDON_TENANT_HOST: "COLLABORATION.EXAMPLE.TEST",
    VITE_SCRYDON_RELAY_URL: "wss://collaboration.example.test",
    VITE_SCRYDON_PRODUCT_NAME: "Scrydon Collaboration",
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
        VITE_SCRYDON_COMMUNITY_ID: COMMUNITY_ID,
        VITE_SCRYDON_TENANT_HOST: "collaboration.example.test",
        VITE_SCRYDON_RELAY_URL: "wss://other.example.test",
      }),
    /tenant-bound WSS URL/,
  );

  assert.deepEqual(config(), {
    apiBaseUrl: "https://platform.example.test",
    communityId: COMMUNITY_ID,
    tenantHost: "collaboration.example.test",
    relayUrl: "wss://collaboration.example.test/",
    productName: "Scrydon Collaboration",
    allowInsecureDevelopmentUrls: false,
  });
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
