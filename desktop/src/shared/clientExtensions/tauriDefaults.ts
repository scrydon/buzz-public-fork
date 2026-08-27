import { Channel, invoke } from "@tauri-apps/api/core";

import type { Identity } from "@/shared/api/identityTypes";
import { invokeTauri } from "@/shared/api/tauriInvoke";
import type { RelayEvent } from "@/shared/api/types";
import { createComponentExtensionRegistry } from "./componentRegistry";
import {
  CLIENT_CAPABILITY_IDS,
  CLIENT_CAPABILITY_MANIFEST_VERSION,
  type AgentActionProvider,
  type ClientCapabilityManifest,
  type ClientProviders,
  type IdentityBridge,
  type ReferenceProvider,
  type RelayBridge,
} from "./types";

function decodeIdentity(raw: {
  pubkey: string;
  display_name: string;
  storage?: Identity["storage"];
  lost?: boolean;
  locked?: boolean;
  reset_failed?: boolean;
}): Identity {
  return {
    pubkey: raw.pubkey,
    displayName: raw.display_name,
    storage: raw.storage,
    lost: raw.lost === true,
    locked: raw.locked === true,
    resetFailed: raw.reset_failed === true,
  };
}

function decodeRelayEvent(value: string): RelayEvent {
  return JSON.parse(value) as RelayEvent;
}

const tauriIdentityBridge: IdentityBridge = {
  id: "buzz.tauri.identity.v1",
  async getIdentity() {
    return decodeIdentity(await invokeTauri("get_identity"));
  },
  async getKeyStatus() {
    const identity = await tauriIdentityBridge.getIdentity();
    return {
      state: identity.locked ? "locked" : identity.lost ? "lost" : "ready",
      signingMode: "local",
      rawKeyExportable: !identity.locked && !identity.lost,
    };
  },
  async signEvent(input) {
    return decodeRelayEvent(await invokeTauri<string>("sign_event", input));
  },
  async createAuthEvent(input) {
    return decodeRelayEvent(
      await invokeTauri<string>("create_auth_event", input),
    );
  },
};

function encodeRawIpcHeader(value: string): string {
  const bytes = new TextEncoder().encode(value);
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return window
    .btoa(binary)
    .replaceAll("+", "-")
    .replaceAll("/", "_")
    .replace(/=+$/, "");
}

const tauriRelayBridge: RelayBridge = {
  id: "buzz.tauri.relay.v1",
  getWsUrl: () => invokeTauri<string>("get_relay_ws_url"),
  getHttpUrl: () => invokeTauri<string>("get_relay_http_url"),
  getMediaProxyPort: () => invoke<number>("get_media_proxy_port"),
  async connect({ url, onMessage }) {
    const channel = new Channel<unknown>(onMessage);
    const id = await invoke<number>("plugin:websocket|connect", {
      url,
      onMessage: channel,
      config: {},
    });
    return {
      async send(frame) {
        await invoke("plugin:websocket|send", {
          id,
          message: { type: "Text", data: JSON.stringify(frame) },
        });
      },
      async close(reason) {
        try {
          await invoke("plugin:websocket|disconnect", { id });
        } catch (error) {
          console.debug(`Relay close (${reason}) rejected:`, error);
        }
      },
    };
  },
  async uploadMediaFile({ file, channelId, progressId, signal, onDispatch }) {
    const headers: Record<string, string> = {
      "x-buzz-filename": encodeRawIpcHeader(file.name),
    };
    if (progressId) {
      headers["x-buzz-progress-id"] = encodeRawIpcHeader(progressId);
    }
    if (channelId) {
      headers["x-buzz-channel-id"] = encodeRawIpcHeader(channelId);
    }
    if (signal?.aborted) throw new Error("upload cancelled");
    const bytes = new Uint8Array(await file.arrayBuffer());
    if (signal?.aborted) throw new Error("upload cancelled");
    onDispatch?.();
    return invoke("upload_media_bytes_raw", bytes, { headers });
  },
};

const emptyReferenceProvider: ReferenceProvider = {
  id: "buzz.references.none.v1",
  search: async () => [],
  parseHref: () => null,
  hydrate: async () => ({ state: "unavailable" }),
  open: async () => false,
};

const emptyAgentActionProvider: AgentActionProvider = {
  id: "buzz.agent-actions.none.v1",
  available: false,
  async execute() {
    throw new Error(
      "Native agent actions are not available in this Buzz profile",
    );
  },
};

function createStockCapabilities(): ClientCapabilityManifest {
  const capabilities = Object.fromEntries(
    CLIENT_CAPABILITY_IDS.map((id) => [id, true]),
  ) as ClientCapabilityManifest["capabilities"];
  capabilities.remoteSigning = false;
  return { version: CLIENT_CAPABILITY_MANIFEST_VERSION, capabilities };
}

export function createTauriClientProviders(): ClientProviders {
  return {
    agentActions: emptyAgentActionProvider,
    identity: tauriIdentityBridge,
    relay: tauriRelayBridge,
    references: emptyReferenceProvider,
    components: createComponentExtensionRegistry(),
    productShell: {
      id: "buzz.product-shell.v1",
      branding: { productName: "Buzz" },
      capabilities: createStockCapabilities(),
      allowsRoute: () => true,
    },
  };
}
