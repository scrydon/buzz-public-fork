export { createComponentExtensionRegistry } from "./componentRegistry";
export { ClientCapabilityGate } from "./ClientCapabilityGate";
export {
  configureClientProviders,
  createClientProviderRegistry,
  getClientExtensionChannelTimelineKinds,
  getClientProviders,
  hasClientCapability,
  isClientExtensionChannelTimelineKind,
} from "./registry";
export {
  normalizeReferenceSearchResults,
  normalizeReferenceTarget,
  referenceInsertionText,
} from "./referenceValidation";
export {
  renderExtendedEvent,
  renderReferenceExtension,
  resolveEventExtension,
  resolveReferenceExtension,
} from "./resolution";
export * from "./types";
