# memory

The `memory` module's **logic service**: it serves
`yadgar.memoryapi.v1.MemoryService` over gRPC. The gateway calls it; it calls
`memory-db` (its `-db` twin, D4) and `tag` (D51). It holds no store: no sqlx and
no `yadgar-store` in its dependency tree.

Decisions in [`yadgarhq/docs`](https://github.com/yadgarhq/docs): D4 (the twin
as connection concentrator), D51 (every tagged write resolves through `tag`),
D67 (telemetry), D70 (how the protos get here), D87 (the memory module),
ADR-1019 (each inner call takes the lesser of its ceiling and the caller's
remaining time), ADR-1643 (the `memory:<key>` tag key), ADR-1644 (a tagged
write fails closed), ADR-1796 (records store tag ids), ADR-1799 (reads name tag
ids and fail open). The build plan is `plans/the-memory-module.md`.

## What this release serves

Stage M5 of the plan: the six `MemoryService` RPCs, M15's `AdjustHeat`,
M27's `ListHeatTargets`, and the queued create of queue QU7: `SubmitMemory`
and `WriteSinkService.ApplyQueuedWrite`.

| RPC                 | memory-db call                | tag call                                                        |
| ------------------- | ----------------------------- | --------------------------------------------------------------- |
| `CreateMemory`      | `CreateMemory`                | `ResolveTags` when the request has tags                         |
| `EditMemory`        | `UpdateMemory`                | `ResolveTags` when the mask holds `tags`                        |
| `RemoveMemory`      | `DeleteMemory`                | none                                                            |
| `ReadMemory`        | `GetMemory`                   | one `BatchGetTags` when the record has tags, fail open          |
| `BatchReadMemories` | `BatchGetMemories`            | one `BatchGetTags` over the distinct ids, fail open             |
| `FindMemories`      | `ListMemories`                | one `BatchGetTags` over the distinct ids of the page, fail open |
| `AdjustHeat`        | `AdjustHeat`                  | none                                                            |
| `ListHeatTargets`   | `ListHeatTargets`             | none                                                            |
| `SubmitMemory`      | none (`queue` `EnqueueWrite`) | none                                                            |
| `ApplyQueuedWrite`  | `CreateMemory`                | `ResolveTags` when the payload has tags                         |

- **A tagged write** calls `ResolveTags` with the submitted names,
  `reject_unknown = false` and key `memory:<key>`. memory-db receives the
  returned ids, distinct, in first-occurrence order, and the caller's key
  unchanged. When `ResolveTags` fails, the write answers its status and
  memory-db is not called.
- **A read** answers OK when `BatchGetTags` fails: the records keep their tag
  ids, `tag_rows` is empty, and `warnings` holds
  `TAG_NAMES_UNAVAILABLE: <code>`.
- **memory refuses**, with `INVALID_ARGUMENT` and before any upstream call: an
  empty idempotency key on a write, a key over 255 characters, an
  `anchor_reason` over 1,024 bytes, an edit mask naming `heat` or `stability`,
  and a negative `page_size` on `FindMemories`.
- **`AdjustHeat` and `ListHeatTargets` admit the heat module only**
  (ADR-1834, M27). Both verbs use the same constant. The caller's
  verified client certificate must have the common name `heat-caller`, a code
  constant and not a chart value. Every other caller, the gateway included,
  and a caller with no certificate or no common name, gets
  `PERMISSION_DENIED` before any other check and before any upstream call.
  Each refusal counts once on `yadgar_memory_caller_refused_total{caller}`.
- **`ListHeatTargets` adds no check after the gate.** memory sends memory-db
  the request as given and returns the page as given. The page bounds, the
  token and every refusal are memory-db's.
- **`SubmitMemory` admits the gateway only** (`gateway-caller`). It runs the
  request-only checks (the key, `anchor_reason`, non-empty `content`, the
  visibility and the team rule) and the secret scan over `content`,
  `anchor_reason`, each tag, `source_path` and `provenance_agent`, seals the
  job, and calls `queue` `EnqueueWrite` with target `MEMORY_CREATE`. It
  answers `{idempotency_key, job_id}`. `queue`'s `RESOURCE_EXHAUSTED` and
  `INVALID_ARGUMENT` pass through; every other failure is `UNAVAILABLE`.
- **`ApplyQueuedWrite` admits `write` only** (`write-caller`), and no name is
  a refusal. It verifies the seal first (`INVALID_ARGUMENT`
  `SEAL_INVALID:`, counted on `yadgar_memory_seal_refused_total`), decodes
  the payload as `CreateMemoryRequest`, replaces its `scope` and key with the
  job's, and runs the `CreateMemory` path. A replay of a job is a D9 replay
  at memory-db. The server decodes a request up to 4,259,840 bytes, so a job
  at queue-db's 4 MiB payload bound applies (#1256).
- **The seal** is one key-id byte and HMAC-SHA256 over the length-prefixed
  canonical `Scope` (every field), the key and the payload. The keys come
  from the Secret `sealKey.secretName`: `current` and, after a rotation,
  `previous`, each `<id>:<hex>`. Until the key is set, both verbs answer
  `UNAVAILABLE`.
- **Every other refusal** from memory-db or tag reaches the caller unchanged,
  code and message.

## Configuration

Every knob is required, with no compiled-in default (ADR-0569). The chart
renders each one.

| Variable                            | Chart value                      | Notes                                |
| ----------------------------------- | -------------------------------- | ------------------------------------ |
| `MEMORY_DB_HOST`, `MEMORY_DB_PORT`  | `memoryDb.host`, `memoryDb.port` | the headless Service (D23)           |
| `MEMORY_DB_REQUEST_TIMEOUT_SECONDS` | `memoryDb.requestTimeoutSeconds` | 14..=59, default 14                  |
| `MEMORY_DB_TLS_*`                   | `memoryDb.tls.*`                 | `ENABLED` is exactly `1` or `0`      |
| `TAG_HOST`, `TAG_PORT`              | `tag.host`, `tag.port`           |                                      |
| `TAG_REQUEST_TIMEOUT_SECONDS`       | `tag.requestTimeoutSeconds`      | chart 15..=59 (ADR-1006), default 15 |
| `TAG_TLS_*`                         | `tag.tls.*`                      | `ENABLED` is exactly `1` or `0`      |
| `QUEUE_HOST`, `QUEUE_PORT`          | `queue.host`, `queue.port`       | default `queue`, 50052               |
| `QUEUE_REQUEST_TIMEOUT_SECONDS`     | `queue.requestTimeoutSeconds`    | 14..=59, default 14                  |
| `QUEUE_TLS_*`                       | `queue.tls.*`                    | `ENABLED` is exactly `1` or `0`      |
| `MEMORY_SEAL_KEY_DIR`               | `sealKey.secretName`             | not yet required (ADR-1851)          |
| `LISTEN`, `METRICS_LISTEN`          | rendered                         | gRPC on 50052, metrics on 9090       |
| `LISTEN_TLS_*`, `LISTEN_*` limits   | `tls.*`, `server.limits.*`       | from `yadgar-lifecycle`              |

The NetworkPolicy is on by default, ingress-only, and admits the gateway
(`networkPolicy.clients`). Add recall, heat and the seeder there when they
call `memory`. `memory-db` and `tag` admit `memory` in their own
charts.

## Development

```sh
make proto   # refresh proto/ from PROTO_VERSION (D70)
cargo test   # the suites in tests/ and the unit tests in src/
pre-commit run --all-files
```

The tests run the real handlers over an in-process fake `memory-db` and the
D51 `TagStub` from `yadgar-tag-contract` (a dev-dependency pinned by a tag of
`yadgarhq/tag`). `tests/tag_contract.rs` is the D51 contract test.
