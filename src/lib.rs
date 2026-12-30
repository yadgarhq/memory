//! `memory` — the memory module's logic service (plans/the-memory-module.md, M5).
//!
//! **It holds no store, and that absence is the design (D4).** There is no sqlx
//! and no `yadgar-store` in this crate's dependency tree: a logic service reaches
//! its data only over the `-db` API (`memory-db`), which is what makes the twin
//! a connection concentrator rather than merely a boundary.
//!
//! What `memory` adds in front of `memory-db` is the tag flow (D51,
//! ADR-1796): every tagged write resolves its names through `tag` first and
//! stores the returned ids, and every read maps the stored ids back to names
//! with `BatchGetTags` (one call per 500 ids), failing open (ADR-1799). It also makes the few
//! refusals the plan gives the logic tier (`service`), and runs the shared
//! secret scan on every write before any upstream call (`scan`, M23). Every
//! other answer, and every refusal `memory-db` or `tag` makes, reaches the
//! caller unchanged.
//!
//! It is also memory's retrieval provider (`provider`, M12): recall's
//! `RetrievalProviderService.Search`, answered from memory-db's BM25 arm.

#![forbid(unsafe_code)]

pub mod embedding;
pub mod provider;
pub mod rotate;
pub mod scan;
pub mod serve;
pub mod service;
pub mod upstream;

/// Generated from the vendored contract (D16, D70). The module tree mirrors the
/// protobuf package path — generated cross-package references are emitted as
/// `super::super::common::v1::Meta`, so a flattened tree fails to compile.
///
/// **`clippy::doc_lazy_continuation` IS ALLOWED FOR THE GENERATED FILES AND
/// NOTHING ELSE**, as `yadgarhq/tag` allows it: the contract documents its
/// rules with wrapped bulleted lists, and `prost` re-emits each comment line
/// with one leading space, which the lint reads as an unindented continuation.
pub mod pb {
    pub mod yadgar {
        pub mod common {
            #[allow(clippy::doc_lazy_continuation)]
            pub mod v1 {
                tonic::include_proto!("yadgar.common.v1");
            }
        }
        pub mod embed {
            #[allow(clippy::doc_lazy_continuation)]
            pub mod v1 {
                tonic::include_proto!("yadgar.embed.v1");
            }
        }
        pub mod memory {
            #[allow(clippy::doc_lazy_continuation)]
            pub mod v1 {
                tonic::include_proto!("yadgar.memory.v1");
            }
        }
        pub mod memoryapi {
            #[allow(clippy::doc_lazy_continuation)]
            pub mod v1 {
                tonic::include_proto!("yadgar.memoryapi.v1");
            }
        }
        pub mod queue {
            #[allow(clippy::doc_lazy_continuation)]
            pub mod v1 {
                tonic::include_proto!("yadgar.queue.v1");
            }
        }
        pub mod queueapi {
            #[allow(clippy::doc_lazy_continuation)]
            pub mod v1 {
                tonic::include_proto!("yadgar.queueapi.v1");
            }
        }
        pub mod recall {
            #[allow(clippy::doc_lazy_continuation)]
            pub mod v1 {
                tonic::include_proto!("yadgar.recall.v1");
            }
        }
        pub mod tag {
            #[allow(clippy::doc_lazy_continuation)]
            pub mod v1 {
                tonic::include_proto!("yadgar.tag.v1");
            }
        }
        pub mod tagapi {
            #[allow(clippy::doc_lazy_continuation)]
            pub mod v1 {
                tonic::include_proto!("yadgar.tagapi.v1");
            }
        }
    }
}
