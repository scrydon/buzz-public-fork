# Scrydon governed media

The opt-in Scrydon provider profile replaces Buzz's media-object lifecycle with
Scrydon's centrally governed storage and scanning boundary. Stock Buzz remains
unchanged when `BUZZ_PROVIDER_PROFILE` is not `scrydon`.

```mermaid
sequenceDiagram
    participant Client as Buzz client
    participant Relay as buzz-relay
    participant Dapr as Local Dapr sidecar
    participant API as Scrydon API Platform
    participant Store as Scrydon media storage
    participant Scan as Governed scanner
    participant DB as Buzz PostgreSQL

    Client->>Relay: PUT /upload + Blossom auth + hash + channel
    Relay->>Relay: Verify signer, membership, bytes, MIME, and channel policy
    Relay->>Dapr: media.allocate envelope
    Dapr->>API: M2M invocation with workload identity
    API-->>Relay: allocation + one-shot upload stream token
    Relay->>Dapr: Exact bounded bytes
    Dapr->>API: /media/upload/{allocation}
    API->>Store: Store exact object
    Relay->>Dapr: media.scan envelope
    API->>Scan: Scan exact stored object
    Scan-->>API: clean or blocked evidence
    Relay->>Dapr: media.release envelope
    API-->>Relay: Clean release + viewer-bound stream token
    Relay->>DB: Store allocation locator and immutable metadata only
    Relay-->>Client: Same-origin /media/{hash}.{ext}?object={allocation}

    Client->>Relay: Authenticated GET or HEAD of same-origin URL
    Relay->>DB: Resolve allocation and authoritative channel
    Relay->>Dapr: Fresh viewer-specific media.release
    Relay->>Dapr: Read exact bytes with one-shot token
    Dapr->>API: /media/read/{allocation}
    API->>Store: Read released object
    Relay->>Relay: Verify length, MIME, and SHA-256
    Relay-->>Client: private, no-store response
```

## Ownership boundary

| Data | Authority |
|---|---|
| Channels, messages, reactions, threads, and collaboration search metadata | Buzz PostgreSQL |
| Allocation state, scan evidence, release decisions, and governed object bytes | Scrydon control plane and storage |
| Opaque allocation locator, channel, hash, MIME, size, filename, and scan evidence reference | `scrydon_buzz.governed_media_index` in Buzz PostgreSQL |
| Identity, membership, classification, authorization, DLP, audit, Agentic, and HITL state | Scrydon |

Buzz's S3 media path is never called while the governed lifecycle provider is
installed. The chart can still require object storage for unrelated Buzz
features such as Git/CAS.

## Relay and client contract

Governed uploads retain Blossom's signed exact-hash authorization and add two
headers:

- `X-Buzz-Media-Channel-Id`: the destination channel UUID;
- `X-Buzz-Media-Filename`: the sanitized display filename encoded as unpadded
  URL-safe base64.

The relay accepts at most 100 MiB, derives the MIME type from validated bytes,
and sends the exact canonical bytes to Scrydon. The returned media URL is
same-origin and carries only an opaque allocation UUID in its `object` query
parameter. It never exposes a Scrydon storage URL or stream token.

Every `GET` and `HEAD` requires fresh Blossom authentication, resolves the
stored channel before policy evaluation, and requests a new viewer-bound
release from Scrydon. Denials are returned as not found so protected object
metadata is not disclosed. Successful responses use `private, no-store`; range
responses are capped to 16 MiB per request.

Desktop message, forum, DM, agent-snapshot send, link-preview, poster, and
deferred attachment flows pass their final destination channel. Mobile message,
forum, DM, thread, image, video, poster, and generic attachment flows do the
same. Jobs and cached link-preview media are channel-scoped, including DMs
created during send.

Profile/avatar uploads, custom emoji, feedback attachments, and standalone
"copy link" snapshot uploads do not yet have a channel resource. They therefore
fail closed under the Scrydon profile until Scrydon defines a dedicated governed
asset/share scope; stock Buzz behavior is unaffected.

## Migration and startup

`buzz-admin migrate` applies the ordinary Buzz migrations and, when
`BUZZ_PROVIDER_PROFILE=scrydon`, both adapter-owned additive migrations. The
regulated Helm pre-install/pre-upgrade job sets that profile explicitly. The
serving relay verifies the governed-media table and migration identity before
opening listeners; `BUZZ_AUTO_MIGRATE=true` applies the same extension migration
for non-Helm environments.

The adapter schema never alters an upstream Buzz table. An allocation UUID is
the primary key so retries converge on Scrydon's idempotent allocation while a
new policy projection cannot silently alias an older object.

## Failure and security behavior

- Missing channel context or authoritative resource projection fails closed.
- Oversized, empty, hash-mismatched, malformed, active-content, executable, or
  scanner-blocked uploads are never published.
- Only a clean scan can be released and inserted into the local locator index.
- Reads recheck the current principal, channel policy, classification, release
  token, MIME type, length, and SHA-256 digest.
- Local Buzz object-store paths return not found while the governed provider is
  active, preventing an internal route from bypassing Scrydon.
- Dapr service invocation supplies workload identity and the purpose-specific
  API token; raw byte routes repeat the authoritative tenant binding and use
  one-shot allocation/read stream tokens.
