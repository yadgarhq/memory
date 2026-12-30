//! Splitting one `ListEmbeddingWork` answer into `Embed` calls (yaadgaar
//! #1345).
//!
//! `embed` accepts 1 to 64 texts per call and decodes a request up to tonic's
//! default 4 MiB. One `ListEmbeddingWork` answer may itself be close to 4 MiB,
//! and one row's content may be close to 4 MiB (memory content has no byte
//! cap of its own). So each batch is capped by count AND by encoded bytes. A
//! text that alone passes the byte cap is cut to the longest UTF-8 prefix
//! that fits: `embed` cuts every text at the model's sequence limit anyway
//! (`Embedding.truncated`), so the cut loses nothing the vector would hold.

use prost::encoding::encoded_len_varint;
use prost::Message;

use crate::pb::yadgar::common::v1::Scope;
use crate::pb::yadgar::embed::v1::{EmbedKind, EmbedRequest};
use crate::pb::yadgar::memory::v1::EmbeddingWork;

/// The most texts one `Embed` call carries: `EmbedRequest.texts` allows 1 to
/// 64.
pub const MAX_BATCH_TEXTS: usize = 64; // ADR-0569-EXCEPTION(CB): contract bound, embed.proto's text count.

/// The largest encoded `EmbedRequest` the worker sends: `embed`'s decode
/// limit (tonic's default, 4,194,304 bytes) less 65,536 bytes of headroom for
/// the gRPC envelope.
pub const MAX_BATCH_BYTES: usize = 4_194_304 - 65_536; // ADR-0569-EXCEPTION(CB): contract bound, embed's decode limit less headroom (#1345).

/// The encoded length one text adds to an `EmbedRequest`: the field tag, the
/// length prefix and the bytes.
fn text_len(text: &str) -> usize {
    1 + encoded_len_varint(text.len() as u64) + text.len()
}

/// The longest prefix of `text` of at most `max` bytes that ends on a UTF-8
/// character boundary.
pub fn cut(text: &str, max: usize) -> &str {
    if text.len() <= max {
        return text;
    }
    let mut end = max;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

/// One `Embed` call's rows, and the text sent for each (cut when needed).
#[derive(Debug)]
pub struct Batch {
    pub rows: Vec<EmbeddingWork>,
    pub request: EmbedRequest,
}

fn empty(scope: &Scope) -> EmbedRequest {
    EmbedRequest {
        scope: Some(scope.clone()),
        kind: EmbedKind::Document.into(),
        texts: Vec::new(),
    }
}

/// Split `work`, in order, into `EMBED_KIND_DOCUMENT` calls under `scope`,
/// each at most [`MAX_BATCH_TEXTS`] texts and [`MAX_BATCH_BYTES`] encoded.
pub fn batches(work: Vec<EmbeddingWork>, scope: &Scope) -> Vec<Batch> {
    let base = empty(scope).encoded_len();
    // The room one text may take alone: the cap less the request's own
    // fields, the tag and the longest length prefix a 4 MiB text needs.
    let room = MAX_BATCH_BYTES - base - 1 - encoded_len_varint(MAX_BATCH_BYTES as u64);
    let mut out: Vec<Batch> = Vec::new();
    let mut size = base;
    for row in work {
        let text = cut(&row.content, room).to_string();
        let len = text_len(&text);
        let full = out
            .last()
            .is_none_or(|b| b.rows.len() == MAX_BATCH_TEXTS || size + len > MAX_BATCH_BYTES);
        if full {
            out.push(Batch {
                rows: Vec::new(),
                request: empty(scope),
            });
            size = base;
        }
        let batch = out.last_mut().expect("a batch was just pushed");
        batch.request.texts.push(text);
        batch.rows.push(row);
        size += len;
    }
    out
}

#[cfg(test)]
mod tests;
