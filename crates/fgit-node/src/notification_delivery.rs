//! Plan §24.4 outbound notification delivery engine (`frankengit-fg045-issues-notifications-n70.1`, NB-09).
//!
//! Composes:
//! - [`NotificationRouteStore`] and [`NotificationDeadLetterQueue`] for local
//!   operator-owned route registrations and dead-letter diagnostics (not authority);
//! - Pure-Rust authenticated SMTP (`AUTH PLAIN`) and HMAC-SHA256 HTTP push-digest
//!   transports with strict SSRF and `TlsTransportNotAdmitted` guards;
//! - [`NotificationDispatchTransport`] wired directly into [`OneNode::dispatch_forge_outbox_in`]
//!   so every outbound notification evaluates CURRENT canonical hidden-ref policy
//!   and recipient preferences BEFORE rendering, and settles delivery receipts
//!   canonically through the repository outbox.

mod dispatch;
mod push_digest;
mod smtp;
mod store;

pub use dispatch::{
    NotificationDispatchConfig, NotificationDispatchReport, NotificationRouteObservation,
    current_unix_millis,
};
pub use store::{NotificationDeadLetterQueue, NotificationRouteStore};

impl crate::OneNode {
    /// Opens the local operator-owned outbound notification route and
    /// dead-letter store under `<storage-root>/notifications/`.
    ///
    /// This store holds local transport credentials and diagnostic dead-letter
    /// records; canonical delivery obligations and settlement receipts remain
    /// exclusively inside repository authority.
    pub fn notification_route_store(&self) -> Result<NotificationRouteStore, String> {
        NotificationRouteStore::open(self.storage_root().join("notifications"))
    }
}
