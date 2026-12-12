# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

`larder-server` is the self-hosted household sync server for the Larder app. The app lives in a sibling repository, `../larder-app`, and both are developed together (see [Working with larder-app](#working-with-larder-app)). The server is a single Rust binary built on axum and tokio, with an embedded SQLite database through sqlx. It speaks HTTPS only, with a self-signed certificate that the app pins by fingerprint.

`README.md` (configuration, CLI commands, security notes, API table) and `docs/DECISIONS.md` (why each choice was made) are detailed and current. Several decisions record a first version that was replaced and why, so read the relevant one before reworking that area, and update the docs when a change makes them wrong. The README's Status section separates what has been verified from what has only been built. Keep that distinction when you update it.

## Commands

CI (`.github/workflows/ci.yml`) runs these. Run them before calling work done:

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
```

CI also builds the container image and checks `/health` over HTTPS. To do the same locally, run `docker build -t larder-server .` (or `podman`). Both images in the `Dockerfile` are pinned by digest.

Single crate or single test (crate names: `larder-api-types`, `larder-server-domain`, `larder-server-application`, `larder-server-infrastructure`, `larder-server`):

```sh
cargo test -p larder-server --test api <name>       # HTTP API end to end; also --test cli, --test tls
cargo test -p larder-server-infrastructure db::     # SQL against in-memory SQLite
```

Run it:

```sh
cargo run -p larder-server                          # https://0.0.0.0:8080, prints the certificate fingerprint
curl -k https://127.0.0.1:8080/health
LARDER_DATABASE=/tmp/larder-dev.db cargo run -p larder-server -- fingerprint
```

The database file is created in the current directory unless `LARDER_DATABASE` names another. Only running the server creates a database. The subcommands (`fingerprint`, `revoke-sessions <user>`, `backup <file>`, `new-generation`, `reset-certificate`) refuse to work when the file does not exist. The other settings are `LARDER_BIND` and `LARDER_ALLOW_REGISTRATION` (see `.env.example`).

## Architecture

Clean architecture, dependencies pointing inward, the same layering as the app:

- `crates/api-types`: the HTTP contract shared with the app. It contains types only and depends on `serde` and `uuid` alone. Its module doc holds the route table.
- `crates/domain`: validation and limits (`MAX_BATCH`, payload and pull-page sizes, `MAX_FUTURE_MS`), invite codes, `incoming_wins`, the lockout schedule (`lockout.rs`) and session lifetime (`session.rs`). The server never parses what it syncs. A record is `(household, kind, id, updated_at, deleted, payload)`, and the payload is opaque JSON (DECISIONS §4), so a change to an app entity needs no server change.
- `crates/application`: `AuthService` (with in-memory sign-in throttling in `throttle.rs`), `HouseholdService` and `SyncService`, plus the port traits. Unit tests use the in-memory fakes in `testing.rs`.
- `crates/infrastructure`: `Db`, which implements every repository port, with all SQL in `db.rs`. Also `Argon2Hasher`, random ids and tokens, and `TlsIdentity` (certificate and key stored in the `meta` table).
- `crates/server`: `AppState::new` in `lib.rs` is the composition root. `routes.rs` maps DTOs to domain types and `ServerError` to HTTP status codes. `main.rs` is the CLI, `tls.rs` the HTTPS listener and `config.rs` the environment.

### Cross-cutting things to know

- **Last write wins** lives in two places that must agree. One is `incoming_wins` in the domain. The other is the `ON CONFLICT … WHERE excluded.updated_at > records.updated_at` clause in `Db::store_newer`, which keeps the check and the write in one statement. A test in `db.rs` asserts that they agree. A tie keeps the stored version, so resending a record is harmless.
- **Change numbers:** record writes begin with `BEGIN IMMEDIATE`, so `seq` is handed out in commit order. The last number given out is stored in `meta` under `seq` and never recomputed from `MAX(seq)`. `meta.generation` names the database; `backup` and `new-generation` change it, and devices that see a new name sync from scratch (DECISIONS §5).
- **Migrations:** SQL files in `migrations/`, embedded with `sqlx::migrate!("../../migrations")`. Add a new numbered file and never edit one that has been released, because sqlx refuses to start when an applied migration's checksum changes. Queries use runtime `sqlx::query*`, tested against in-memory SQLite. Do not use the `query!` macros, which need a database at build time (DECISIONS §3).
- **Request limits** (`routes.rs`): every route except `/sync/push` has an 8 KiB body limit. Push allows 16 MiB and at most 4 pushes at once. Every route times out with a 408 after 60 s. `ServerError::Internal` details are logged and never sent to the client.
- **Auth invariants** (DECISIONS §6–8):
  - An unknown username is checked against a dummy hash, so response timing does not reveal which accounts exist.
  - A failed attempt is counted before hashing and taken back on success, so a burst of simultaneous attempts is limited too.
  - A semaphore caps concurrent Argon2 hashes at two.
  - Session tokens are stored only as SHA-256.
  - Throttling counts live in memory and reset on restart.
- **Tests:**
  - `tests/api.rs` drives the real router with `tower::ServiceExt::oneshot` on `Db::in_memory()`.
  - `tests/cli.rs` runs the built binary.
  - `tests/tls.rs` starts the real HTTPS listener.
  - Use `Argon2Hasher::insecure_fast()` in tests; a real hash takes about 0.15 s.

## Working with larder-app

- **Contract versioning:** the app depends on `crates/api-types` through a git dependency pinned to a tag of this repo (`v0.3.0` at the time of writing). Tags are `v` plus `[workspace.package] version` from the root `Cargo.toml`. To release a contract change:
  1. Change `api-types` and the server.
  2. Bump the workspace version.
  3. Tag `v<version>` and push the tag.
  4. In the app, bump the tag in its root `Cargo.toml` and fix whatever stops compiling.

  While working on both, the app can point at the local copy with a git-ignored `.cargo/config.toml` `[patch]` to `../larder-server/crates/api-types` (see the app's README).
- **Compatibility:** phones and servers are upgraded independently. New contract fields get `#[serde(default)]` and a doc line "Absent from servers before X.Y.Z" (see `PushResponse::superseded` and `PullResponse::generation`). `EntityKind` has no catch-all variant, and the app deserializes a pull response as a whole. A new kind would therefore make older apps fail every pull that contains one. Adding a kind also means updating `RecordKind` in the domain, the mappings in `routes.rs`, and the app's mapping in `crates/infrastructure/src/server.rs`.
- **Batch sizes:** the app pushes at most 200 records or 4 MiB per request. That stays within this server's 1000 records (`MAX_BATCH`) and 16 MiB. A pull returns at most 500 records or 8 MiB.
- **The two halves of sync:** this repo decides which version wins and numbers the changes. The app's `docs/ARCHITECTURE.md` ("Sync model") describes the device side: dirty rows, cursors, taking superseded versions, and starting over on a new generation.
- **End-to-end check:** with this server running, from `../larder-app` run `LARDER_TEST_SERVER=https://127.0.0.1:8080 cargo test -p larder-infrastructure --test server_e2e -- --ignored`. This syncs two simulated devices and checks certificate pinning.
