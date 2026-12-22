//! Native plane reads pinned to one authenticated canonical authority basis.

use fgit_admission::merge::native::{
    accounts, plane_channel as admission_plane, principal_lifecycle,
};
use fgit_authority::key_recovery::RequestRecovery;
use fgit_forge::event::account::{AccountIdentityKey, AccountSnapshot, MAX_ACCOUNT_SESSIONS};
use fgit_forge::event::principal_lifecycle::PrincipalLifecycleStatus;

use crate::{LoopbackReceiveSession, NodeRequestContext, OneNode};

use super::{
    PLANE_QUERY_RESPONSE_SCHEMA, PlaneChannelRefusal, PlaneKeyRing, PlaneQuery, VerifiedPlaneQuery,
    hex_32, json_quote, verify_signed_query_frame,
};

/// A bounded response containing only account identity and recovery metadata.
/// All u64 values are decimal strings so browser clients retain exactness.
#[derive(Clone, Debug)]
pub struct PlaneQueryReceipt {
    json: String,
}

impl PlaneQueryReceipt {
    #[must_use]
    pub fn response_json(&self) -> &str {
        &self.json
    }
}

impl OneNode {
    /// Authenticate a read query without staging, sealing or advancing sender
    /// sequence. Identical valid frames may be repeated after restart.
    pub async fn query_plane_frame_in(
        &self,
        request: &NodeRequestContext,
        raw_frame: &[u8],
        keyring: &PlaneKeyRing,
        now_epoch_secs: u64,
    ) -> Result<PlaneQueryReceipt, PlaneChannelRefusal> {
        let verified = verify_signed_query_frame(raw_frame, keyring, now_epoch_secs)?;
        self.read_verified_plane_query_in(request, &verified).await
    }

    /// Read every returned canonical field at one selected head. The caller
    /// cannot construct a verified query or choose its own authority basis.
    pub async fn read_verified_plane_query_in(
        &self,
        request: &NodeRequestContext,
        verified: &VerifiedPlaneQuery,
    ) -> Result<PlaneQueryReceipt, PlaneChannelRefusal> {
        if verified.message.tenant_id != self.tenant_id
            || verified.message.repository_id != self.repository_id
        {
            return Err(PlaneChannelRefusal::WrongKey {
                claimed_key_id: verified.message.key_id.clone(),
            });
        }
        let basis = self
            .select_head_basis_in(request, None)
            .await
            .map_err(unavailable)?;
        let cancelled = || !request.is_live();
        let latest = admission_plane::read_latest_message_at(
            &self.authority,
            request.authority(),
            &basis,
            &verified.message.key_id,
            &cancelled,
        )
        .await
        .map_err(unavailable)?;
        let sender = match latest {
            None => format!(
                "{{\"key_id\":{},\"high_water\":null,\"last_message_sha256\":null,\"last_intent_kind\":null}}",
                json_quote(&verified.message.key_id),
            ),
            Some((_, record)) => format!(
                "{{\"key_id\":{},\"high_water\":{},\"last_message_sha256\":{},\"last_intent_kind\":{}}}",
                json_quote(&verified.message.key_id),
                decimal(record.sequence),
                json_quote(&hex_32(&record.message_sha256)),
                json_quote(&record.intent_kind),
            ),
        };
        let result = match &verified.query {
            PlaneQuery::LookupAccountIdentity(query) => {
                // Existing canonical replay bounds apply (event/byte/deadline
                // ceilings); this introduces no secondary identity directory.
                let all =
                    accounts::read_all_at(&self.authority, request.authority(), &basis, &cancelled)
                        .await
                        .map_err(unavailable)?;
                let mut matches = all.into_iter().filter(|account| {
                    matches!(&account.identity, AccountIdentityKey::ExternalNumericId {
                        provider, external_id, ..
                    } if provider == &query.provider && *external_id == query.external_id)
                });
                let account = matches.next();
                if matches.next().is_some() {
                    return Err(unavailable("canonical identity matched multiple accounts"));
                }
                let account = match account {
                    None => "null".to_owned(),
                    Some(account) => {
                        let lifecycle = principal_lifecycle::read_snapshot_at(
                            &self.authority,
                            request.authority(),
                            &basis,
                            account.principal,
                            &cancelled,
                        )
                        .await
                        .map_err(unavailable)?;
                        let status = lifecycle
                            .map_or(PrincipalLifecycleStatus::Active, |snapshot| snapshot.status);
                        account_json(
                            &account,
                            status,
                            query.session_id,
                            verified.message.issued_at,
                        )
                    }
                };
                format!("\"account\":{account}")
            }
            PlaneQuery::ResolveOwnOutcome(query) => {
                let key = admission_plane::plane_channel_idempotency_key(
                    &verified.message.key_id,
                    query.original_sequence,
                    &query.original_body_sha256,
                )
                .map_err(unavailable)?;
                let session = LoopbackReceiveSession::authenticated(query.original_actor, key);
                // Recovery validates immutable binding/seal scope. Its outcome
                // may have selected a newer head and is deliberately ignored.
                // Only the exact query basis below may establish a decision.
                let recovered = self
                    .recover_transaction_in(request, &session)
                    .await
                    .map_err(unavailable)?;
                let mut committed = None;
                if let RequestRecovery::Recovered(recovered) = recovered {
                    if admission_plane::read_committed_message_at(
                        &self.authority,
                        request.authority(),
                        &basis,
                        recovered.seal(),
                        &verified.message.key_id,
                        query.original_sequence,
                        &query.original_message_sha256,
                        &cancelled,
                    )
                    .await
                    .map_err(unavailable)?
                    {
                        committed = Some(recovered.tx_id());
                    }
                }
                // A refusal seal retains a digest, not its semantic entries;
                // it cannot prove this supplied frame hash. Until that evidence
                // is retained, refusals remain unknown, never fabricated aborts.
                match committed {
                    Some(tx) => format!(
                        "\"outcome\":{{\"status\":\"committed\",\"tx_id\":{},\"refusal_code\":null}}",
                        json_quote(&tx.to_string()),
                    ),
                    None => {
                        "\"outcome\":{\"status\":\"unknown\",\"tx_id\":null,\"refusal_code\":null}"
                            .to_owned()
                    }
                }
            }
        };
        if cancelled() {
            return Err(unavailable("plane query cancelled"));
        }
        Ok(PlaneQueryReceipt {
            json: format!(
                concat!(
                    "{{\"schema\":{},\"query_kind\":{},\"query_sha256\":{},",
                    "\"tenant_id\":{},\"repository_id\":{},\"repository_incarnation_id\":{},",
                    "\"source_head\":{},\"head_generation\":{},\"sender\":{},{}}}"
                ),
                json_quote(PLANE_QUERY_RESPONSE_SCHEMA),
                json_quote(verified.kind.wire_name()),
                json_quote(&hex_32(&verified.query_sha256)),
                json_quote(&self.tenant_id.to_string()),
                json_quote(&self.repository_id.to_string()),
                json_quote(&self.repository_incarnation_id().to_string()),
                json_quote(&basis.id().to_string()),
                decimal(basis.generation().get()),
                sender,
                result,
            ),
        })
    }
}

fn account_json(
    account: &AccountSnapshot,
    status: PrincipalLifecycleStatus,
    session_id: Option<u64>,
    capacity_at: u64,
) -> String {
    let AccountIdentityKey::ExternalNumericId {
        provider,
        external_id,
        login,
    } = &account.identity
    else {
        unreachable!("lookup selects external numeric identities only")
    };
    let selected = session_id
        .and_then(|id| account.sessions.get(&id))
        .map_or_else(
            || "null".to_owned(),
            |session| {
                format!(
                    "{{\"session_id\":{},\"issued_at\":{},\"expires_at\":{},\"revoked\":{}}}",
                    decimal(session.session_id),
                    decimal(session.issued_at),
                    decimal(session.expires_at),
                    session.revoked,
                )
            },
        );
    format!(
        concat!(
            "{{\"account_number\":{},\"principal_id\":{},\"version\":{},\"next_session_id\":{},",
            "\"active_sessions\":{},\"session_limit\":{},",
            "\"kind\":{},\"lifecycle\":{},\"principal_status\":{},",
            "\"identity\":{{\"kind\":\"external_numeric_id\",\"provider\":{},\"external_id\":{},\"login\":{}}},",
            "\"selected_session\":{}}}"
        ),
        decimal(account.number.get()),
        json_quote(&account.principal.to_string()),
        decimal(account.version.get()),
        account
            .next_session_id()
            .map_or_else(|| "null".to_owned(), decimal),
        // This is the canonical StartSession quota filter, including future-
        // issued sessions. The signed query timestamp makes the count explicit
        // and reproducible; current wall-clock reads cannot change this basis.
        decimal(account.unexpired_session_count_at(capacity_at) as u64),
        decimal(MAX_ACCOUNT_SESSIONS as u64),
        json_quote(account.kind.as_str()),
        json_quote(account.lifecycle.as_str()),
        json_quote(status.as_str()),
        json_quote(provider),
        decimal(*external_id),
        json_quote(login),
        selected,
    )
}

fn decimal(value: u64) -> String {
    json_quote(&value.to_string())
}

fn unavailable(error: impl std::fmt::Display) -> PlaneChannelRefusal {
    PlaneChannelRefusal::Unavailable {
        detail: error.to_string(),
    }
}
