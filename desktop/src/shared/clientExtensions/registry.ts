import { createTauriClientProviders } from "./tauriDefaults";
import {
  CLIENT_CAPABILITY_IDS,
  CLIENT_CAPABILITY_MANIFEST_VERSION,
  type ClientCapabilityId,
  type ClientProviders,
} from "./types";

export type ClientProviderOverrides = Partial<ClientProviders>;

function assertProviderId(provider: { id: string }, name: string): void {
  if (!provider.id.trim()) {
    throw new Error(`${name} provider must declare a stable id`);
  }
}

function validateProviders(providers: ClientProviders): void {
  assertProviderId(providers.agentActions, "AgentActionProvider");
  assertProviderId(providers.identity, "IdentityBridge");
  assertProviderId(providers.relay, "RelayBridge");
  assertProviderId(providers.references, "ReferenceProvider");
  assertProviderId(providers.productShell, "ProductShellProvider");
  const manifest = providers.productShell.capabilities;
  if (manifest.version !== CLIENT_CAPABILITY_MANIFEST_VERSION) {
    throw new Error(
      `Unsupported client capability manifest v${manifest.version}`,
    );
  }
  for (const id of CLIENT_CAPABILITY_IDS) {
    if (typeof manifest.capabilities[id] !== "boolean") {
      throw new Error(`Missing client capability declaration: ${id}`);
    }
  }
}

export function createClientProviderRegistry(
  defaults: ClientProviders = createTauriClientProviders(),
) {
  let providers = defaults;
  validateProviders(providers);
  return {
    configure(overrides: ClientProviderOverrides): ClientProviders {
      const next = { ...providers, ...overrides };
      validateProviders(next);
      providers = next;
      return providers;
    },
    get(): ClientProviders {
      return providers;
    },
    hasCapability(id: ClientCapabilityId): boolean {
      return providers.productShell.capabilities.capabilities[id];
    },
  };
}

const clientProviders = createClientProviderRegistry();

/** Install compiled runtime adapters before the first React render. */
export function configureClientProviders(
  overrides: ClientProviderOverrides,
): ClientProviders {
  return clientProviders.configure(overrides);
}

export function getClientProviders(): ClientProviders {
  return clientProviders.get();
}

export function hasClientCapability(id: ClientCapabilityId): boolean {
  return clientProviders.hasCapability(id);
}

export function getClientExtensionChannelTimelineKinds(): readonly number[] {
  return getClientProviders().components.channelTimelineKinds();
}

export function isClientExtensionChannelTimelineKind(kind: number): boolean {
  return getClientProviders().components.supportsChannelTimelineKind(kind);
}
