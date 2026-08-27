# Scrydon Buzz distribution

This repository is the Scrydon-maintained distribution of
[Block Buzz](https://github.com/block/buzz). It preserves the complete upstream Git
history and remains licensed under Apache-2.0. “Buzz” and Block names remain the
property of their respective owners; “Scrydon Buzz” identifies this downstream
integration and does not imply Block endorsement.

## Repository contract

- `block/buzz:main` is the upstream authority.
- `scrydon/buzz:upstream-main` is an exact fast-forward mirror. Force-push and
  deletion are disabled.
- `scrydon/buzz:main` is the reviewed deployable distribution.
- Scrydon work lands through focused signed-off pull requests. Automation may open or
  refresh a pull request but never merges or deploys one.
- `.scrydon/patch-ledger.yaml` is the source of record for every downstream patch,
  its owner, upstreamability, touched surface, removal condition, and evidence.

Configure a checkout with the fork as `origin` and Block as `upstream`:

```bash
git remote set-url origin git@github.com:scrydon/buzz.git
git remote add upstream https://github.com/block/buzz.git
git fetch --all --prune
```

## Upstream synchronization

The scheduled/manual `Scrydon upstream sync` workflow:

1. fetches `block/buzz:main`;
2. fast-forwards the protected `upstream-main` mirror;
3. produces a deterministic change and patch-overlap report;
4. creates a signed merge commit on an immutable `sync/upstream-<sha>` branch; and
5. opens a pull request against downstream `main`.

It never auto-merges or auto-deploys. A non-fast-forward upstream rewrite, merge
conflict, patch-budget breach, migration/auth/crypto/protocol change, or failed CI
requires explicit review.

Run the report and its fixture-driven contract test locally from an activated Hermit
environment:

```bash
. ./bin/activate-hermit
scripts/scrydon/upstream-report.sh origin/main upstream/main
scripts/test-scrydon-upstream-foundation.sh
```

Production advances only through a paired Scrydon release manifest containing the
fork SHA, `scrydon/main` SHA, image digests, migration heads, contract version,
compatibility result, SBOM, and provenance.

The Scrydon media lifecycle is documented in
[docs/scrydon-governed-media.md](docs/scrydon-governed-media.md). It keeps object
bytes, scanning, and viewer-specific releases in Scrydon while Buzz stores only
an adapter-owned opaque locator index; the ordinary Buzz media path remains the
default when the profile is disabled.

## Security and vulnerability intake

Upstream vulnerabilities should follow Block's process in [SECURITY.md](SECURITY.md).
Vulnerabilities in the Scrydon adapter, identity/policy integration, deployment, or
downstream-only behavior must use GitHub private vulnerability reporting for
`scrydon/buzz`; never include security details in a public issue or pull request.

Scrydon triages both the upstream advisory stream and GitHub dependency alerts before
promoting a fork release. A passing upstream sync is not an authorization to deploy.

## Build and contribution rules

All upstream instructions in [AGENTS.md](AGENTS.md), [CONTRIBUTING.md](CONTRIBUTING.md),
and [TESTING.md](TESTING.md) continue to apply. In particular:

- activate Hermit before Git, hooks, or build commands;
- use `git commit -s` for every commit;
- introduce no production `unsafe`, `unwrap()`, or `expect()`;
- preserve default upstream behavior when Scrydon providers are not configured; and
- run `just ci`, plus `just test` for relay/database/auth changes, before requesting
  review.
