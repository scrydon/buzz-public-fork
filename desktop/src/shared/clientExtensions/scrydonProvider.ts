import { z } from "zod";

import type { Identity } from "@/shared/api/identityTypes";
import type { RelayEvent } from "@/shared/api/types";
import { createComponentExtensionRegistry } from "./componentRegistry";
import type { ClientProviderOverrides } from "./registry";
import { scrydonAgentProjectionExtension } from "./ScrydonAgentProjection";
import { scrydonResourceReferenceExtension } from "./ScrydonResourceReference";
import { createScrydonAgentActionProvider } from "./scrydonAgentActionProvider";
import {
  defaultScrydonNativeSessionPort,
  type ScrydonNativeSessionPort,
} from "./scrydonNativeSession";
import { createScrydonResourceProvider } from "./scrydonResourceProvider";
import type {
  ComponentExtensionRegistry,
  IdentityBridge,
  ProductShellProvider,
  SignRelayEventInput,
} from "./types";

const SCRYDON_CLIENT_PROTOCOL = "scrydon-collaboration-client/v1";
const SCRYDON_CLIENT_ROUTE_PREFIX = "/api/collaboration/client/v1";
const SCRYDON_CLIENT_PATHS = {
  identity: `${SCRYDON_CLIENT_ROUTE_PREFIX}/identity`,
  sign: `${SCRYDON_CLIENT_ROUTE_PREFIX}/sign`,
  authEvent: `${SCRYDON_CLIENT_ROUTE_PREFIX}/auth-event`,
} as const;
const MAX_RESPONSE_BYTES = 4_750_000;
const REQUEST_TIMEOUT_MS = 15_000;
const DEVICE_STORAGE_VERSION = 1;
const HEX_32 = /^[a-f0-9]{64}$/;
const HEX_64 = /^[a-f0-9]{128}$/;

const deviceSchema = z.strictObject({
  communityId: z.uuid(),
  tenantHost: z.hostname().max(255),
  deviceRef: z
    .string()
    .min(1)
    .max(256)
    .regex(/^[A-Za-z0-9._:-]+$/),
  deviceClass: z.literal("desktop"),
});

const relayEventSchema = z.strictObject({
  id: z.string().regex(HEX_32),
  pubkey: z.string().regex(HEX_32),
  created_at: z.number().int().nonnegative(),
  kind: z.number().int().min(0).max(65_535),
  tags: z.array(z.array(z.string().max(8_192)).min(1).max(64)).max(4_096),
  content: z.string().max(4_500_000),
  sig: z.string().regex(HEX_64),
});

const identityResponseSchema = z.strictObject({
  protocol: z.literal(SCRYDON_CLIENT_PROTOCOL),
  identity: z.strictObject({
    pubkey: z.string().regex(HEX_32),
    displayName: z.string().min(1).max(256),
  }),
  keyStatus: z.strictObject({
    state: z.enum(["ready", "lost"]),
    signingMode: z.literal("remote"),
    rawKeyExportable: z.literal(false),
  }),
});

const signResponseSchema = z.strictObject({
  protocol: z.literal(SCRYDON_CLIENT_PROTOCOL),
  event: relayEventSchema,
});

const errorResponseSchema = z.strictObject({
  error: z.strictObject({
    code: z.string().min(1).max(256),
    message: z.string().min(1).max(1_024),
    retryable: z.boolean(),
  }),
});

/** Build-time, non-secret configuration for Scrydon's managed Buzz identity. */
export type ScrydonClientProviderConfig = {
  apiBaseUrl: string;
  ssoAuthorizeUrl: string;
  communityId: string;
  navigationOrigins: readonly string[];
  resourceOrigin: string;
  tenantHost: string;
  relayUrl: string;
  productName: string;
  allowInsecureDevelopmentUrls: boolean;
};

type StoragePort = Pick<Storage, "getItem" | "setItem">;

type ScrydonClientProviderDependencies = {
  components: ComponentExtensionRegistry;
  fetch: typeof globalThis.fetch;
  openExternal?: (href: string) => Promise<void>;
  storage: StoragePort;
  randomUuid: () => string;
  productShell: ProductShellProvider;
  nativeSession?: ScrydonNativeSessionPort;
};

class ScrydonClientRequestError extends Error {
  readonly status: number;
  readonly code: string;
  readonly retryable: boolean;

  constructor(
    status: number,
    code: string,
    message: string,
    retryable: boolean,
  ) {
    super(message);
    this.name = "ScrydonClientRequestError";
    this.status = status;
    this.code = code;
    this.retryable = retryable;
  }
}

function requiredEnvironmentString(
  environment: Record<string, unknown>,
  name: string,
): string {
  const value = environment[name];
  if (typeof value !== "string" || !value.trim()) {
    throw new Error(`${name} is required for the Scrydon Buzz provider`);
  }
  return value.trim();
}

function normalizedApiBaseUrl(value: string, allowInsecure: boolean): string {
  let parsed: URL;
  try {
    parsed = new URL(value);
  } catch {
    throw new Error("VITE_SCRYDON_API_URL must be an absolute URL");
  }
  if (
    (parsed.protocol !== "https:" &&
      !(allowInsecure && parsed.protocol === "http:")) ||
    parsed.username ||
    parsed.password ||
    parsed.pathname !== "/" ||
    parsed.search ||
    parsed.hash
  ) {
    throw new Error(
      "VITE_SCRYDON_API_URL must be a credential-free HTTPS origin",
    );
  }
  return parsed.origin;
}

function normalizedHttpsOrigin(value: string, name: string): string {
  let parsed: URL;
  try {
    parsed = new URL(value);
  } catch {
    throw new Error(`${name} must be an absolute URL`);
  }
  if (
    parsed.protocol !== "https:" ||
    parsed.username ||
    parsed.password ||
    parsed.pathname !== "/" ||
    parsed.search ||
    parsed.hash
  ) {
    throw new Error(`${name} must be a credential-free HTTPS origin`);
  }
  return parsed.origin;
}

function normalizedSsoAuthorizeUrl(
  value: string,
  allowInsecure: boolean,
): string {
  let parsed: URL;
  try {
    parsed = new URL(value);
  } catch {
    throw new Error("VITE_SCRYDON_SSO_URL must be an absolute URL");
  }
  const developmentHttp =
    allowInsecure &&
    parsed.protocol === "http:" &&
    (parsed.hostname === "localhost" ||
      parsed.hostname === "127.0.0.1" ||
      parsed.hostname === "[::1]");
  if (
    (parsed.protocol !== "https:" && !developmentHttp) ||
    parsed.username ||
    parsed.password ||
    parsed.pathname !== "/buzz-native" ||
    parsed.search ||
    parsed.hash
  ) {
    throw new Error(
      "VITE_SCRYDON_SSO_URL must be a credential-free HTTPS /buzz-native URL",
    );
  }
  return parsed.toString();
}

function defaultResourceOrigin(apiBaseUrl: string): string {
  const parsed = new URL(apiBaseUrl);
  parsed.protocol = "https:";
  return parsed.origin;
}

function normalizedNavigationOrigins(
  value: unknown,
  apiBaseUrl: string,
): readonly string[] {
  const candidates =
    typeof value === "string" && value.trim()
      ? value.split(",").map((origin) => origin.trim())
      : apiBaseUrl.startsWith("https:")
        ? [apiBaseUrl]
        : [];
  return [
    ...new Set(
      candidates
        .filter(Boolean)
        .map((origin) =>
          normalizedHttpsOrigin(origin, "VITE_SCRYDON_NAVIGATION_ORIGINS"),
        ),
    ),
  ]
    .sort()
    .slice(0, 16);
}

function normalizedRelayUrl(
  value: string,
  tenantHost: string,
  allowInsecure: boolean,
): string {
  let parsed: URL;
  try {
    parsed = new URL(value);
  } catch {
    throw new Error("VITE_SCRYDON_RELAY_URL must be an absolute URL");
  }
  if (
    (parsed.protocol !== "wss:" &&
      !(allowInsecure && parsed.protocol === "ws:")) ||
    parsed.hostname.toLowerCase() !== tenantHost ||
    parsed.username ||
    parsed.password ||
    parsed.search ||
    parsed.hash
  ) {
    throw new Error(
      "VITE_SCRYDON_RELAY_URL must be a credential-free tenant-bound WSS URL",
    );
  }
  return parsed.toString();
}

/**
 * Resolve the opt-in Scrydon provider profile from Vite's compiled environment.
 * An absent or `stock` profile preserves every upstream Buzz default.
 */
export function scrydonClientProviderConfigFromEnvironment(
  environment: Record<string, unknown>,
): ScrydonClientProviderConfig | null {
  const profile =
    typeof environment.VITE_BUZZ_PROVIDER_PROFILE === "string"
      ? environment.VITE_BUZZ_PROVIDER_PROFILE.trim().toLowerCase()
      : "";
  if (!profile || profile === "stock") return null;
  if (profile !== "scrydon") {
    throw new Error("VITE_BUZZ_PROVIDER_PROFILE must be stock or scrydon");
  }

  const allowInsecureDevelopmentUrls = environment.DEV === true;
  const tenantHost = z
    .hostname()
    .max(255)
    .parse(requiredEnvironmentString(environment, "VITE_SCRYDON_TENANT_HOST"))
    .toLowerCase();
  const communityId = z
    .uuid()
    .parse(requiredEnvironmentString(environment, "VITE_SCRYDON_COMMUNITY_ID"));
  const apiBaseUrl = normalizedApiBaseUrl(
    requiredEnvironmentString(environment, "VITE_SCRYDON_API_URL"),
    allowInsecureDevelopmentUrls,
  );
  const ssoAuthorizeUrl = normalizedSsoAuthorizeUrl(
    requiredEnvironmentString(environment, "VITE_SCRYDON_SSO_URL"),
    allowInsecureDevelopmentUrls,
  );
  const relayUrl = normalizedRelayUrl(
    requiredEnvironmentString(environment, "VITE_SCRYDON_RELAY_URL"),
    tenantHost,
    allowInsecureDevelopmentUrls,
  );
  const configuredProductName = environment.VITE_SCRYDON_PRODUCT_NAME;
  const productName =
    typeof configuredProductName === "string" && configuredProductName.trim()
      ? configuredProductName.trim().slice(0, 128)
      : "Scrydon";
  const configuredResourceOrigin = environment.VITE_SCRYDON_RESOURCE_ORIGIN;
  const resourceOrigin = normalizedHttpsOrigin(
    typeof configuredResourceOrigin === "string" &&
      configuredResourceOrigin.trim()
      ? configuredResourceOrigin.trim()
      : defaultResourceOrigin(apiBaseUrl),
    "VITE_SCRYDON_RESOURCE_ORIGIN",
  );
  const navigationOrigins = normalizedNavigationOrigins(
    environment.VITE_SCRYDON_NAVIGATION_ORIGINS,
    apiBaseUrl,
  );

  return {
    apiBaseUrl,
    ssoAuthorizeUrl,
    communityId,
    navigationOrigins,
    resourceOrigin,
    tenantHost,
    relayUrl,
    productName,
    allowInsecureDevelopmentUrls,
  };
}

function normalizedConfig(
  input: ScrydonClientProviderConfig,
): ScrydonClientProviderConfig {
  const tenantHost = z
    .hostname()
    .max(255)
    .parse(input.tenantHost)
    .toLowerCase();
  return {
    apiBaseUrl: normalizedApiBaseUrl(
      input.apiBaseUrl,
      input.allowInsecureDevelopmentUrls,
    ),
    ssoAuthorizeUrl: normalizedSsoAuthorizeUrl(
      input.ssoAuthorizeUrl,
      input.allowInsecureDevelopmentUrls,
    ),
    communityId: z.uuid().parse(input.communityId),
    navigationOrigins: [
      ...new Set(
        input.navigationOrigins.map((origin) =>
          normalizedHttpsOrigin(origin, "navigation origin"),
        ),
      ),
    ]
      .sort()
      .slice(0, 16),
    resourceOrigin: normalizedHttpsOrigin(
      input.resourceOrigin,
      "resource origin",
    ),
    tenantHost,
    relayUrl: normalizedRelayUrl(
      input.relayUrl,
      tenantHost,
      input.allowInsecureDevelopmentUrls,
    ),
    productName: z.string().min(1).max(128).parse(input.productName.trim()),
    allowInsecureDevelopmentUrls: input.allowInsecureDevelopmentUrls,
  };
}

function deviceStorageKey(config: ScrydonClientProviderConfig): string {
  return `scrydon.buzz.device.v${DEVICE_STORAGE_VERSION}:${config.communityId}:${config.tenantHost}`;
}

function resolveDevice(
  config: ScrydonClientProviderConfig,
  storage: StoragePort,
  randomUuid: () => string,
) {
  const storageKey = deviceStorageKey(config);
  const existing = storage.getItem(storageKey);
  if (existing !== null) {
    return deviceSchema.parse({
      communityId: config.communityId,
      tenantHost: config.tenantHost,
      deviceRef: existing,
      deviceClass: "desktop",
    });
  }

  const deviceRef = `desktop:${z.uuid().parse(randomUuid())}`;
  storage.setItem(storageKey, deviceRef);
  if (storage.getItem(storageKey) !== deviceRef) {
    throw new Error("The Scrydon Buzz device identity could not be persisted");
  }
  return deviceSchema.parse({
    communityId: config.communityId,
    tenantHost: config.tenantHost,
    deviceRef,
    deviceClass: "desktop",
  });
}

async function readBoundedJson(response: Response): Promise<unknown> {
  const declared = response.headers.get("content-length");
  if (
    declared &&
    /^\d+$/.test(declared) &&
    Number(declared) > MAX_RESPONSE_BYTES
  ) {
    throw new Error("The Scrydon collaboration response exceeded its limit");
  }
  if (!response.body) {
    throw new Error("The Scrydon collaboration response was empty");
  }

  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    while (true) {
      const next = await reader.read();
      if (next.done) break;
      if (!next.value || next.value.byteLength === 0) continue;
      if (next.value.byteLength > MAX_RESPONSE_BYTES - total) {
        await reader.cancel("response_too_large").catch(() => undefined);
        throw new Error(
          "The Scrydon collaboration response exceeded its limit",
        );
      }
      chunks.push(next.value);
      total += next.value.byteLength;
    }
  } finally {
    reader.releaseLock();
  }

  const bytes = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, offset);
    offset += chunk.byteLength;
  }
  try {
    return JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
  } catch {
    throw new Error("The Scrydon collaboration response was invalid");
  }
}

function scrydonProductShell(
  base: ProductShellProvider,
  productName: string,
): ProductShellProvider {
  return {
    ...base,
    id: "scrydon.product-shell.v1",
    branding: { ...base.branding, productName },
    capabilities: {
      ...base.capabilities,
      capabilities: {
        ...base.capabilities.capabilities,
        remoteSigning: true,
        rawKeyAccess: false,
        identityImport: false,
        identityExport: false,
      },
    },
  };
}

function parseSuccessResponse<T>(schema: z.ZodType<T>, value: unknown): T {
  const parsed = schema.safeParse(value);
  if (!parsed.success) {
    throw new ScrydonClientRequestError(
      503,
      "collaboration.signing.invalid_response",
      "Scrydon collaboration returned an invalid response.",
      true,
    );
  }
  return parsed.data;
}

/**
 * Create the Scrydon remote-identity override. Private signing material stays
 * in Scrydon's host-owned vault; the Buzz process receives signed events only.
 */
export function createScrydonClientProviderOverrides(
  input: ScrydonClientProviderConfig,
  productShell: ProductShellProvider,
  dependencyOverrides: Partial<ScrydonClientProviderDependencies> = {},
): ClientProviderOverrides {
  const config = normalizedConfig(input);
  const dependencies: ScrydonClientProviderDependencies = {
    components:
      dependencyOverrides.components ?? createComponentExtensionRegistry(),
    fetch: dependencyOverrides.fetch ?? window.fetch.bind(window),
    ...(dependencyOverrides.openExternal
      ? { openExternal: dependencyOverrides.openExternal }
      : {}),
    storage: dependencyOverrides.storage ?? window.localStorage,
    randomUuid: dependencyOverrides.randomUuid ?? (() => crypto.randomUUID()),
    productShell: dependencyOverrides.productShell ?? productShell,
    nativeSession:
      dependencyOverrides.nativeSession ?? defaultScrydonNativeSessionPort(),
  };
  const device = resolveDevice(
    config,
    dependencies.storage,
    dependencies.randomUuid,
  );
  let expectedPublicKey: string | undefined;
  let nativeSessionBootstrap: Promise<void> | undefined;
  let lastNativeSessionFailureAt = 0;

  async function ensureNativeSession(): Promise<void> {
    if (!dependencies.nativeSession) {
      throw new Error("Native Scrydon sign-in is unavailable");
    }
    if (Date.now() - lastNativeSessionFailureAt < 5_000) {
      throw new Error("Native Scrydon sign-in is cooling down");
    }
    if (!nativeSessionBootstrap) {
      nativeSessionBootstrap = dependencies.nativeSession
        .establish({
          apiBaseUrl: config.apiBaseUrl,
          authorizeUrl: config.ssoAuthorizeUrl,
          device,
        })
        .catch((error) => {
          lastNativeSessionFailureAt = Date.now();
          throw error;
        })
        .finally(() => {
          nativeSessionBootstrap = undefined;
        });
    }
    await nativeSessionBootstrap;
  }

  async function post(
    path: string,
    body: unknown,
    options: {
      errorPrefix?:
        | "collaboration.agent_action"
        | "collaboration.resource"
        | "collaboration.signing";
      resetIdentityOnConflict?: boolean;
      retryNativeSession?: boolean;
      signal?: AbortSignal;
    } = {},
  ): Promise<unknown> {
    const errorPrefix = options.errorPrefix ?? "collaboration.signing";
    let response: Response;
    try {
      const signal = options.signal
        ? AbortSignal.any([
            options.signal,
            AbortSignal.timeout(REQUEST_TIMEOUT_MS),
          ])
        : AbortSignal.timeout(REQUEST_TIMEOUT_MS);
      response = dependencies.nativeSession
        ? await dependencies.nativeSession.post({
            apiBaseUrl: config.apiBaseUrl,
            path,
            device,
            body,
            signal,
          })
        : await dependencies.fetch(new URL(path, config.apiBaseUrl), {
            method: "POST",
            headers: {
              accept: "application/json",
              "content-type": "application/json",
            },
            body: JSON.stringify(body),
            cache: "no-store",
            credentials: "include",
            redirect: "error",
            referrerPolicy: "no-referrer",
            signal,
          });
    } catch {
      throw new ScrydonClientRequestError(
        503,
        `${errorPrefix}.unavailable`,
        "Scrydon collaboration is temporarily unavailable.",
        true,
      );
    }

    let decoded: unknown;
    try {
      decoded = await readBoundedJson(response);
    } catch {
      throw new ScrydonClientRequestError(
        503,
        `${errorPrefix}.invalid_response`,
        "Scrydon collaboration returned an invalid response.",
        true,
      );
    }
    if (
      response.status === 401 &&
      dependencies.nativeSession &&
      options.retryNativeSession !== false
    ) {
      try {
        await ensureNativeSession();
      } catch {
        throw new ScrydonClientRequestError(
          401,
          "collaboration.native_session.incomplete",
          "Scrydon sign-in was not completed.",
          false,
        );
      }
      return post(path, body, { ...options, retryNativeSession: false });
    }
    if (!response.ok) {
      if (
        options.resetIdentityOnConflict !== false &&
        (response.status === 401 || response.status === 409)
      ) {
        expectedPublicKey = undefined;
      }
      const parsed = errorResponseSchema.safeParse(decoded);
      if (parsed.success) {
        throw new ScrydonClientRequestError(
          response.status,
          parsed.data.error.code,
          parsed.data.error.message,
          parsed.data.error.retryable,
        );
      }
      throw new ScrydonClientRequestError(
        response.status,
        `${errorPrefix}.request_failed`,
        "The Scrydon collaboration request was refused.",
        response.status >= 500,
      );
    }
    return decoded;
  }

  async function loadIdentity() {
    const response = parseSuccessResponse(
      identityResponseSchema,
      await post(SCRYDON_CLIENT_PATHS.identity, {
        protocol: SCRYDON_CLIENT_PROTOCOL,
        device,
      }),
    );
    expectedPublicKey = response.identity.pubkey;
    return response;
  }

  function acceptSignedEvent(event: RelayEvent): RelayEvent {
    if (expectedPublicKey && event.pubkey !== expectedPublicKey) {
      expectedPublicKey = undefined;
      throw new ScrydonClientRequestError(
        409,
        "collaboration.signing.key_changed",
        "The managed collaboration key changed; refresh the client identity.",
        false,
      );
    }
    expectedPublicKey = event.pubkey;
    return event;
  }

  const identity: IdentityBridge = {
    id: "scrydon.remote-identity.v1",
    async getIdentity(): Promise<Identity> {
      const response = await loadIdentity();
      return {
        pubkey: response.identity.pubkey,
        displayName: response.identity.displayName,
        lost: response.keyStatus.state === "lost",
      };
    },
    async getKeyStatus() {
      try {
        const response = await loadIdentity();
        return {
          state: response.keyStatus.state,
          signingMode: response.keyStatus.signingMode,
          rawKeyExportable: response.keyStatus.rawKeyExportable,
        };
      } catch (error) {
        if (
          error instanceof ScrydonClientRequestError &&
          error.code === "collaboration.signing.key_lost"
        ) {
          return {
            state: "lost",
            signingMode: "remote",
            rawKeyExportable: false,
          };
        }
        throw error;
      }
    },
    async signEvent(event: SignRelayEventInput) {
      const response = parseSuccessResponse(
        signResponseSchema,
        await post(SCRYDON_CLIENT_PATHS.sign, {
          protocol: SCRYDON_CLIENT_PROTOCOL,
          device,
          ...(expectedPublicKey ? { expectedPublicKey } : {}),
          targetRelayUrl: config.relayUrl,
          event,
        }),
      );
      return acceptSignedEvent(response.event);
    },
    async createAuthEvent({ challenge, relayUrl }) {
      if (
        normalizedRelayUrl(
          relayUrl,
          config.tenantHost,
          config.allowInsecureDevelopmentUrls,
        ) !== config.relayUrl
      ) {
        throw new ScrydonClientRequestError(
          400,
          "collaboration.signing.relay_mismatch",
          "The active Buzz relay does not match the Scrydon tenant.",
          false,
        );
      }
      const response = parseSuccessResponse(
        signResponseSchema,
        await post(SCRYDON_CLIENT_PATHS.authEvent, {
          protocol: SCRYDON_CLIENT_PROTOCOL,
          device,
          ...(expectedPublicKey ? { expectedPublicKey } : {}),
          targetRelayUrl: config.relayUrl,
          challenge,
        }),
      );
      return acceptSignedEvent(response.event);
    },
  };

  const scrydonShell = scrydonProductShell(
    dependencies.productShell,
    config.productName,
  );
  const agentActions = createScrydonAgentActionProvider({
    device,
    randomUuid: dependencies.randomUuid,
    post: (path, body, signal) =>
      post(path, body, {
        errorPrefix: "collaboration.agent_action",
        resetIdentityOnConflict: false,
        ...(signal ? { signal } : {}),
      }),
  });
  const references = createScrydonResourceProvider({
    device,
    navigationOrigins: config.navigationOrigins,
    productShell: scrydonShell,
    resourceOrigin: config.resourceOrigin,
    post: (path, body, signal) =>
      post(path, body, {
        errorPrefix: "collaboration.resource",
        resetIdentityOnConflict: false,
        ...(signal ? { signal } : {}),
      }),
    ...(dependencies.openExternal
      ? { openExternal: dependencies.openExternal }
      : {}),
  });
  dependencies.components.registerEvent(scrydonAgentProjectionExtension);
  dependencies.components.registerReference(scrydonResourceReferenceExtension);

  return {
    agentActions,
    components: dependencies.components,
    identity,
    productShell: scrydonShell,
    references,
  };
}
