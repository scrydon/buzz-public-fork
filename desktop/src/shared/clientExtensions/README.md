# Client extension contracts

Buzz keeps its existing desktop feature code while runtime-specific identity,
transport, references, rendering, and product policy live behind five boot-time
contracts:

| Contract | Boundary |
| --- | --- |
| `IdentityBridge` | Identity lookup, key status, event signing, and NIP-42 AUTH |
| `RelayBridge` | WebSocket transport, relay URLs, reconnectable sessions, and media upload |
| `ReferenceProvider` | Authorized search, parsing, hydration, and navigation for opaque HTTPS references |
| `ComponentExtensionRegistry` | Reference and event renderers with stock fallback for unknown content |
| `ProductShellProvider` | Versioned capabilities, route policy, and branding |

`createTauriClientProviders()` supplies the stock behavior. A compiled distribution
may call `configureClientProviders()` before the first React render and replace only
the contracts it owns. Configuration is process-local; no provider, credential, or
policy is discovered from message content or an untrusted runtime global.

Resource autocomplete results are normalized before they reach the composer. Only an
opaque HTTPS address is inserted into the event. Display names, icons, authorization
facts, and hydrated metadata remain viewer-local, and references never become Nostr
recipients or `p` tags.

Component registration is ordered and rejects duplicate stable IDs. A renderer that
does not match—or any unknown event/reference—continues through Buzz's existing
fallback. Event renderers declare their bounded matching kinds separately from the
non-recipient-gated kinds that belong in channel live/history queries, so a global or
recipient-gated card cannot accidentally broaden or invalidate channel reads.
Registering an event kind only enables client querying and rendering; it never grants
publication authority or bypasses the relay's admission and policy providers.
Product capability manifests are explicit and versioned so browser builds can remove
native-only surfaces before they invoke Tauri APIs.
