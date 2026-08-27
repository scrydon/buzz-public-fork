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

## Scrydon managed identity

Scrydon distributions opt in at compile time with
`VITE_BUZZ_PROVIDER_PROFILE=scrydon`. The adapter replaces only identity,
signing, and the related capability declarations; stock builds continue to use
the Tauri keyring and every other upstream provider unchanged.

The Scrydon profile requires these non-secret build values:

- `VITE_SCRYDON_API_URL` — credential-free HTTPS origin for API Platform.
- `VITE_SCRYDON_SSO_URL` — credential-free Platform URL ending in `/buzz-native` for system-browser SSO.
- `VITE_SCRYDON_COMMUNITY_ID` — the configured Scrydon collaboration UUID.
- `VITE_SCRYDON_TENANT_HOST` — canonical relay tenant hostname.
- `VITE_SCRYDON_RELAY_URL` — tenant-bound WSS URL used by the native relay client.
- `VITE_SCRYDON_PRODUCT_NAME` — optional product label; defaults to `Scrydon`.

Browser builds send their live WebView session with `credentials: include`.
Packaged desktop builds use the system browser for the same SSO/MFA flow, accept
only the fixed `buzz://scrydon-auth` PKCE callback, and exchange its one-time code
inside Rust. The resulting Better Auth session is held only in the OS keyring;
renderer JavaScript receives neither the token nor a command that can read it.
Native API calls are limited to the exact collaboration client paths and lose
the stored session on a `401` response.

The adapter never receives, stores, imports, or exports a Nostr private key. A
random, non-secret device reference is persisted in local storage and bound
server-side to the Better Auth session, organization, tenant, and managed public
key. Insecure SSO/API HTTP and relay WS URLs are accepted only by development
builds, with native HTTP further limited to loopback hosts.
