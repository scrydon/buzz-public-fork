import { isTauri } from "@tauri-apps/api/core";
import { listen, type UnlistenFn } from "@tauri-apps/api/event";
import { openUrl } from "@tauri-apps/plugin-opener";
import { z } from "zod";

import { invokeTauri } from "@/shared/api/tauriInvoke";

const NATIVE_SESSION_PROTOCOL = "scrydon-collaboration-native-session/v1";
const CLIENT_PROTOCOL = "scrydon-collaboration-client/v1";
const AUTH_CALLBACK_TIMEOUT_MS = 5 * 60_000;

const base64Url32Schema = z
  .string()
  .length(43)
  .regex(/^[A-Za-z0-9_-]+$/);

const pendingAuthSchema = z.strictObject({
  id: z.uuid(),
  code: base64Url32Schema,
  state: base64Url32Schema,
});

const nativePostResponseSchema = z.strictObject({
  status: z.number().int().min(100).max(599),
  body: z.unknown(),
});

const establishedSchema = z.strictObject({
  established: z.literal(true),
  expiresAt: z.iso.datetime({ offset: true }),
});

export type ScrydonNativeDevice = {
  communityId: string;
  tenantHost: string;
  deviceRef: string;
  deviceClass: "desktop";
};

export type ScrydonNativeSessionPort = {
  post(input: {
    apiBaseUrl: string;
    path: string;
    device: ScrydonNativeDevice;
    body: unknown;
    signal?: AbortSignal;
  }): Promise<Response>;
  establish(input: {
    apiBaseUrl: string;
    authorizeUrl: string;
    device: ScrydonNativeDevice;
  }): Promise<void>;
};

type AuthorizationCallbackWaiter = {
  promise: Promise<{ code: string; state: string }>;
  cancel(reason: Error): void;
};

function randomBase64Url32(): string {
  const bytes = crypto.getRandomValues(new Uint8Array(32));
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary)
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");
}

async function sha256Base64Url(value: string): Promise<string> {
  const digest = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(value),
  );
  let binary = "";
  for (const byte of new Uint8Array(digest)) {
    binary += String.fromCharCode(byte);
  }
  return btoa(binary)
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");
}

export function buildScrydonNativeAuthorizeUrl(
  authorizeUrl: string,
  device: ScrydonNativeDevice,
  state: string,
  codeChallenge: string,
): string {
  const url = new URL(authorizeUrl);
  url.searchParams.set("protocol", NATIVE_SESSION_PROTOCOL);
  url.searchParams.set("clientProtocol", CLIENT_PROTOCOL);
  url.searchParams.set("communityId", device.communityId);
  url.searchParams.set("tenantHost", device.tenantHost);
  url.searchParams.set("deviceRef", device.deviceRef);
  url.searchParams.set("deviceClass", device.deviceClass);
  url.searchParams.set("state", base64Url32Schema.parse(state));
  url.searchParams.set("codeChallenge", base64Url32Schema.parse(codeChallenge));
  url.searchParams.set("codeChallengeMethod", "S256");
  return url.toString();
}

async function createAuthorizationCallbackWaiter(
  expectedState: string,
): Promise<AuthorizationCallbackWaiter> {
  let unlisten: UnlistenFn | undefined;
  let timeout: ReturnType<typeof setTimeout> | undefined;
  let settled = false;
  let drainRunning = false;
  let drainRequested = false;
  let resolvePromise!: (value: { code: string; state: string }) => void;
  let rejectPromise!: (reason: Error) => void;
  const promise = new Promise<{ code: string; state: string }>(
    (resolve, reject) => {
      resolvePromise = resolve;
      rejectPromise = reject;
    },
  );

  const finish = (result: { code: string; state: string } | Error): void => {
    if (settled) return;
    settled = true;
    if (timeout) clearTimeout(timeout);
    unlisten?.();
    if (result instanceof Error) rejectPromise(result);
    else resolvePromise(result);
  };

  const drain = (): void => {
    drainRequested = true;
    if (drainRunning || settled) return;
    drainRunning = true;
    void (async () => {
      try {
        while (drainRequested && !settled) {
          drainRequested = false;
          while (!settled) {
            const raw = await invokeTauri<unknown>(
              "take_pending_scrydon_auth_deep_link",
            );
            if (raw === null) break;
            const parsed = pendingAuthSchema.safeParse(raw);
            if (!parsed.success) {
              throw new Error(
                "Buzz received an invalid Scrydon sign-in callback",
              );
            }
            const acknowledged = await invokeTauri<boolean>(
              "acknowledge_pending_scrydon_auth_deep_link",
              { id: parsed.data.id },
            );
            if (!acknowledged) continue;
            if (parsed.data.state === expectedState) {
              finish({ code: parsed.data.code, state: parsed.data.state });
            }
          }
        }
      } catch (error) {
        finish(
          error instanceof Error
            ? error
            : new Error("Buzz could not receive the Scrydon sign-in callback"),
        );
      } finally {
        drainRunning = false;
        if (drainRequested && !settled) drain();
      }
    })();
  };

  unlisten = await listen("deep-link-scrydon-auth", drain);
  timeout = setTimeout(
    () => finish(new Error("Scrydon sign-in timed out")),
    AUTH_CALLBACK_TIMEOUT_MS,
  );
  drain();
  return { promise, cancel: finish };
}

async function establishNativeSession(input: {
  apiBaseUrl: string;
  authorizeUrl: string;
  device: ScrydonNativeDevice;
}): Promise<void> {
  const state = randomBase64Url32();
  const codeVerifier = randomBase64Url32();
  const codeChallenge = await sha256Base64Url(codeVerifier);
  const waiter = await createAuthorizationCallbackWaiter(state);
  try {
    await openUrl(
      buildScrydonNativeAuthorizeUrl(
        input.authorizeUrl,
        input.device,
        state,
        codeChallenge,
      ),
    );
    const callback = await waiter.promise;
    establishedSchema.parse(
      await invokeTauri("scrydon_exchange_native_session", {
        apiBaseUrl: input.apiBaseUrl,
        request: {
          protocol: NATIVE_SESSION_PROTOCOL,
          clientProtocol: CLIENT_PROTOCOL,
          device: input.device,
          code: callback.code,
          state: callback.state,
          codeVerifier,
        },
      }),
    );
  } catch (error) {
    waiter.cancel(
      error instanceof Error
        ? error
        : new Error("Scrydon sign-in could not be completed"),
    );
    await waiter.promise.catch(() => undefined);
    throw error;
  }
}

const nativeSessionPort: ScrydonNativeSessionPort = {
  async post(input) {
    input.signal?.throwIfAborted();
    const response = nativePostResponseSchema.parse(
      await invokeTauri("scrydon_client_post", {
        apiBaseUrl: input.apiBaseUrl,
        path: input.path,
        device: input.device,
        body: input.body,
      }),
    );
    input.signal?.throwIfAborted();
    return new Response(JSON.stringify(response.body), {
      status: response.status,
      headers: { "content-type": "application/json" },
    });
  },
  establish: establishNativeSession,
};

export function defaultScrydonNativeSessionPort():
  | ScrydonNativeSessionPort
  | undefined {
  return isTauri() ? nativeSessionPort : undefined;
}
