import type { ComponentType, ReactNode } from "react";

import type { Identity } from "@/shared/api/identityTypes";
import type { ChannelType, RelayEvent } from "@/shared/api/types";

export const CLIENT_CAPABILITY_MANIFEST_VERSION = 1 as const;

export const CLIENT_CAPABILITY_IDS = [
  "collaboration",
  "mediaUpload",
  "notifications",
  "remoteSigning",
  "rawKeyAccess",
  "identityImport",
  "identityExport",
  "nativeFilePicker",
  "localAgentRuntime",
  "localRepositories",
  "desktopUpdater",
  "systemTray",
  "huddlePresentation",
] as const;

export type ClientCapabilityId = (typeof CLIENT_CAPABILITY_IDS)[number];

/** Explicit runtime support. Unsupported surfaces must be hidden before use. */
export type ClientCapabilityManifest = {
  version: typeof CLIENT_CAPABILITY_MANIFEST_VERSION;
  capabilities: Record<ClientCapabilityId, boolean>;
};

export type IdentityKeyStatus = {
  state: "ready" | "locked" | "lost";
  signingMode: "local" | "remote";
  rawKeyExportable: boolean;
};

export type SignRelayEventInput = {
  kind: number;
  content: string;
  createdAt?: number;
  tags: string[][];
};

/** Identity and signing boundary. Implementations may sign locally or remotely. */
export interface IdentityBridge {
  readonly id: string;
  getIdentity(): Promise<Identity>;
  getKeyStatus(): Promise<IdentityKeyStatus>;
  signEvent(input: SignRelayEventInput): Promise<RelayEvent>;
  /** Build NIP-42 AUTH, including any implementation-owned relay assertion. */
  createAuthEvent(input: {
    challenge: string;
    relayUrl: string;
  }): Promise<RelayEvent>;
}

export type ClientMediaDescriptor = {
  url: string;
  sha256: string;
  size: number;
  type: string;
  uploaded: number;
  dim?: string;
  blurhash?: string;
  thumb?: string;
  duration?: number;
  image?: string;
  filename?: string;
};

/** A transport-neutral live relay connection used by Buzz protocol clients. */
export interface RelayConnection {
  send(frame: readonly unknown[]): Promise<void>;
  close(reason: string): Promise<void>;
}

/**
 * Runtime bridge beneath Buzz's query, subscribe, publish, and reconnect logic.
 * Implementations also own the governed media-upload transport.
 */
export interface RelayBridge {
  readonly id: string;
  getWsUrl(): Promise<string>;
  getHttpUrl(): Promise<string>;
  /** Native webview proxy port; browser transports omit this capability. */
  getMediaProxyPort?(): Promise<number | null>;
  connect(input: {
    url: string;
    onMessage: (delivery: unknown) => void;
  }): Promise<RelayConnection>;
  uploadMediaFile(input: {
    file: File;
    channelId?: string;
    progressId?: string;
    signal?: AbortSignal;
    onDispatch?: () => void;
  }): Promise<ClientMediaDescriptor>;
}

export type ReferenceContext = {
  channelId?: string | null;
  channelType?: ChannelType | null;
  surface: "composer" | "message" | "preview";
};

/** Opaque, non-authoritative address safe to persist in an ordinary event. */
export type ReferenceTarget = {
  href: string;
  id: string;
  kind: string;
  version: number;
};

export type ReferenceSearchResult = {
  reference: ReferenceTarget;
  displayName: string;
  secondaryLabel?: string | null;
  iconUrl?: string | null;
};

export type HydratedReference =
  | {
      state: "available";
      displayName: string;
      secondaryLabel?: string | null;
      iconUrl?: string | null;
    }
  | { state: "unavailable" };

/** Authorized search, hydration, and navigation for opaque resource links. */
export interface ReferenceProvider {
  readonly id: string;
  search(input: {
    query: string;
    context: ReferenceContext;
    signal?: AbortSignal;
    limit: number;
  }): Promise<readonly ReferenceSearchResult[]>;
  parseHref(href: string): ReferenceTarget | null;
  hydrate(input: {
    reference: ReferenceTarget;
    context: ReferenceContext;
    signal?: AbortSignal;
  }): Promise<HydratedReference>;
  /** Return true when navigation was handled inside the product shell. */
  open(input: {
    reference: ReferenceTarget;
    context: ReferenceContext;
  }): Promise<boolean>;
}

export type AgentActionBinding = {
  dispatchId: string;
  channelId: string;
  agentId: string;
  agentRunRef: string;
  projectionSha256: string;
};

/** Exact immutable agent projection on which a native human action is taken. */
export type AgentActionInput =
  | (AgentActionBinding & {
      action: "approve" | "reject";
      hitlRef: string;
    })
  | (AgentActionBinding & {
      action: "cancel";
      hitlRef?: string;
    });

export type AgentActionResult = {
  status: "accepted";
  action: AgentActionInput["action"];
  dispatchId: string;
  outcome:
    | "submitted"
    | "awaiting_more_reviewers"
    | "resuming"
    | "rejected"
    | "cancelled"
    | "already_submitted";
};

/** Host-owned execution boundary for approve, reject, and cancel actions. */
export interface AgentActionProvider {
  readonly id: string;
  readonly available: boolean;
  execute(
    input: AgentActionInput,
    options?: { signal?: AbortSignal },
  ): Promise<AgentActionResult>;
}

export type ClientExtensionEvent = {
  id: string;
  kind?: number;
  body: string;
  createdAt: number;
  pubkey?: string;
  tags?: string[][];
};

export type EventExtensionRendererProps = {
  agentActions: AgentActionProvider;
  channelId?: string | null;
  event: ClientExtensionEvent;
  fallback: ReactNode;
};

export type ReferenceExtensionRendererProps = {
  children?: ReactNode;
  context: ReferenceContext;
  href: string;
  interactive: boolean;
  provider: ReferenceProvider;
  reference: ReferenceTarget;
};

export type EventComponentExtension = {
  id: string;
  /** Nostr kinds this renderer can consume when another Buzz surface supplies them. */
  kinds: readonly number[];
  /** Additional non-recipient-gated kinds that belong in channel timeline reads. */
  channelTimelineKinds?: readonly number[];
  matches(event: ClientExtensionEvent): boolean;
  component: ComponentType<EventExtensionRendererProps>;
};

export type ReferenceComponentExtension = {
  id: string;
  matches(reference: ReferenceTarget): boolean;
  component: ComponentType<ReferenceExtensionRendererProps>;
};

export interface ComponentExtensionRegistry {
  registerEvent(extension: EventComponentExtension): () => void;
  registerReference(extension: ReferenceComponentExtension): () => void;
  channelTimelineKinds(): readonly number[];
  supportsChannelTimelineKind(kind: number): boolean;
  resolveEvent(
    event: ClientExtensionEvent,
  ): ComponentType<EventExtensionRendererProps> | null;
  resolveReference(
    reference: ReferenceTarget,
  ): ComponentType<ReferenceExtensionRendererProps> | null;
}

export type ProductBranding = {
  productName: string;
  cssVariables?: Readonly<Record<string, string>>;
};

/** Product navigation, branding, and deploy-time capability policy. */
export interface ProductShellProvider {
  readonly id: string;
  readonly branding: ProductBranding;
  readonly capabilities: ClientCapabilityManifest;
  allowsRoute(pathname: string): boolean;
}

export type ClientProviders = {
  agentActions: AgentActionProvider;
  identity: IdentityBridge;
  relay: RelayBridge;
  references: ReferenceProvider;
  components: ComponentExtensionRegistry;
  productShell: ProductShellProvider;
};
