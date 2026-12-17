//! Resolved, nonsecret context carried through the shared write-intent ladder.
//!
//! A catalog-derived COPY must keep its source authority and session while using
//! exactly the same authorization, confirmation and audit path as raw writes.

use crate::local_store::WriteConfirmationTarget;
use crate::query_options::{QueryTagPolicy, SessionOverrides};

#[derive(Clone, Default)]
#[cfg_attr(not(feature = "live"), allow(dead_code))]
pub(crate) struct WriteContext {
    pub(crate) session: SessionOverrides,
    pub(crate) query_tag_policy: Option<QueryTagPolicy>,
    pub(crate) catalog_profile_fingerprint: Option<String>,
    /// Exact semantic COPY identity, included in the keyed confirmation digest.
    pub(crate) confirmation_context: Option<String>,
    /// Redacted source/plan metadata; never contains SQL or bound values.
    pub(crate) receipt_context: Option<serde_json::Value>,
    pub(crate) progress: bool,
    pub(crate) result_row_cap: Option<usize>,
    pub(crate) result_byte_cap: Option<u64>,
    pub(crate) server_copy: bool,
}

impl WriteContext {
    #[cfg_attr(not(feature = "live"), allow(dead_code))]
    pub(crate) fn command_ids(&self) -> (&'static str, &'static str) {
        if self.server_copy {
            ("export.copy", "fsnow.export.copy.v1")
        } else {
            ("query.write", "fsnow.query.write.v1")
        }
    }

    pub(crate) fn confirmation_target(&self, profile: &str) -> WriteConfirmationTarget {
        let mut target = crate::write_confirmation_target(profile);
        for (resolved, explicit) in [
            (&mut target.database, &self.session.database),
            (&mut target.schema, &self.session.schema),
            (&mut target.role, &self.session.role),
            (&mut target.warehouse, &self.session.warehouse),
        ] {
            if let Some(value) = explicit {
                *resolved = Some(value.clone());
            }
        }
        target
    }
}
