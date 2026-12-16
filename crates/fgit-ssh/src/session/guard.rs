//! Read-only protocol validation before any session or channel state changes.
//!
//! SSH packet integrity is not permission to use a different protocol phase,
//! replace a running command, or address a channel that was never opened.

use super::{SessionPhase, SshServerSession, SshSessionError, msg};
use crate::handlers::{MAX_EXT_INFO_ENTRIES, MAX_EXT_INFO_FIELD_BYTES};
use crate::wire::WireReader;

fn require(condition: bool, reason: &'static str) -> Result<(), SshSessionError> {
    if condition {
        Ok(())
    } else {
        Err(SshSessionError::ProtocolViolation {
            reason: reason.to_owned(),
        })
    }
}

impl SshServerSession {
    /// Validate the entire supported message before the dispatcher's first
    /// mutation. Unknown methods/requests have opaque payloads and are denied
    /// by the dispatcher; they never reach a supported operation accidentally.
    pub(super) fn validate_packet(&self, payload: &[u8]) -> Result<(), SshSessionError> {
        require(
            !matches!(
                self.phase,
                SessionPhase::Identification | SessionPhase::Closed
            ),
            "SSH packet outside a live identified session",
        )?;
        let mut reader = WireReader::new(payload);
        let kind = reader.read_u8()?;
        // After the peer's KEXINIT, application traffic must wait for its
        // NEWKEYS, even for an already authenticated principal. While waiting
        // for a reply to our own KEXINIT, earlier in-flight traffic is legal.
        require(
            !self.rekey.blocks_input()
                || ((1..50).contains(&kind)
                    && !matches!(
                        kind,
                        msg::SERVICE_REQUEST | msg::SERVICE_ACCEPT | msg::EXT_INFO
                    )),
            "application message between peer KEXINIT and NEWKEYS",
        )?;
        if kind >= 80 {
            self.require_authenticated_connection()?;
        }
        // RFC 4252 sections 5.1/5.3: successful authentication is final.
        // Ignore subsequent authentication messages instead of replacing the
        // identity underneath already authorized channels.
        if (50..80).contains(&kind) && self.authenticated {
            return Ok(());
        }
        match kind {
            msg::EXT_INFO => {
                require(
                    self.ext_info.has(super::ExtInfoFlags::PEER_ALLOWED)
                        && self.rekey.phase == super::RekeyPhase::Idle
                        && self.phase == SessionPhase::UserAuth
                        && self.inbound_cipher.is_some()
                        && self.outbound_cipher.is_some()
                        && self.pending_inbound_key.is_none()
                        && !self.userauth_service_accepted
                        && !self.ext_info.has(super::ExtInfoFlags::PEER_RECEIVED),
                    "EXT_INFO is only valid once immediately after initial NEWKEYS",
                )?;
                let count = reader.read_u32()? as usize;
                require(
                    count <= MAX_EXT_INFO_ENTRIES,
                    "EXT_INFO extension count exceeds limit",
                )?;
                for _ in 0..count {
                    let name = reader.read_utf8()?;
                    let value = reader.read_utf8()?;
                    require(
                        !name.is_empty()
                            && name.len() <= MAX_EXT_INFO_FIELD_BYTES
                            && value.len() <= MAX_EXT_INFO_FIELD_BYTES,
                        "EXT_INFO extension entry exceeds bounds",
                    )?;
                }
            }
            msg::KEXINIT => {
                require(
                    (self.phase == SessionPhase::KeyExchange
                        && self.session_id.is_none()
                        && self.client_kexinit_payload.is_none()
                        && self.server_kexinit_payload.is_some()
                        && self.client_ident.is_some())
                        || self.can_start_rekey()
                        || self.rekey.phase == super::RekeyPhase::AwaitKexinit,
                    "duplicate KEXINIT or incomplete key exchange",
                )?;
                // Negotiation is parsed by the KEXINIT handler. Rekey must
                // not reset authentication or reuse the initial transcript.
                return Ok(());
            }
            msg::KEX_ECDH_INIT => {
                require(
                    ((self.phase == SessionPhase::KeyExchange && self.session_id.is_none())
                        || self.rekey.phase == super::RekeyPhase::AwaitEcdh)
                        && self.ephemeral_kex.is_some()
                        && self.client_kexinit_payload.is_some()
                        && self.server_kexinit_payload.is_some()
                        && self.client_ident.is_some()
                        && self.pending_inbound_key.is_none(),
                    "ECDH_INIT without a negotiated key exchange",
                )?;
                reader.read_string()?;
            }
            msg::NEWKEYS => {
                require(
                    ((self.phase == SessionPhase::UserAuth && self.inbound_cipher.is_none())
                        || (self.rekey.phase == super::RekeyPhase::AwaitNewkeys
                            && self.inbound_cipher.is_some()))
                        && self.pending_inbound_key.is_some()
                        && self.outbound_cipher.is_some(),
                    "NEWKEYS without a pending key exchange",
                )?;
            }
            msg::SERVICE_REQUEST => {
                self.require_userauth_transport()?;
                require(
                    !self.userauth_service_accepted,
                    "authentication service already accepted",
                )?;
                require(
                    reader.read_utf8()? == "ssh-userauth",
                    "unsupported SSH service",
                )?;
            }
            msg::USERAUTH_REQUEST => {
                self.require_userauth_transport()?;
                require(
                    self.userauth_service_accepted,
                    "authentication service was not requested",
                )?;
                reader.read_utf8()?; // username is signed / passed to auth handler
                require(
                    reader.read_utf8()? == "ssh-connection",
                    "unsupported authenticated service",
                )?;
                let method = reader.read_utf8()?;
                match method {
                    "publickey" => {
                        let signed = reader.read_bool()?;
                        reader.read_utf8()?; // algorithm checked before signature verification
                        reader.read_string()?;
                        if signed {
                            reader.read_string()?;
                        }
                    }
                    "password" if self.user_auth.is_some() => {
                        let change = reader.read_bool()?;
                        reader.read_string()?;
                        if change {
                            reader.read_string()?;
                        }
                    }
                    "none" if self.user_auth.is_some() => {}
                    _ => return Ok(()), // unsupported or custom method handled by dispatcher
                }
            }
            msg::GLOBAL_REQUEST => {
                let name = reader.read_utf8()?;
                reader.read_bool()?;
                match name {
                    "keepalive@openssh.com" => {}
                    "tcpip-forward" | "cancel-tcpip-forward"
                        if self.connection_handler.is_some() =>
                    {
                        reader.read_utf8()?;
                        reader.read_u32()?;
                    }
                    _ => return Ok(()), // Refused or custom requests may carry opaque fields.
                }
            }
            msg::CHANNEL_OPEN => {
                let channel_type = reader.read_utf8()?;
                reader.read_u32()?; // sender's channel, not our local channel
                reader.read_u32()?; // window may legitimately start at zero
                reader.read_u32()?;
                match channel_type {
                    "session" => {}
                    "direct-tcpip" | "forwarded-tcpip" if self.connection_handler.is_some() => {
                        reader.read_utf8()?;
                        reader.read_u32()?;
                        reader.read_utf8()?;
                        reader.read_u32()?;
                    }
                    _ => return Ok(()), // unknown/custom channel types carry opaque fields
                }
            }
            msg::CHANNEL_REQUEST => {
                let local_id = self.validate_channel(&mut reader)?;
                let slot = &self.channels[&local_id];
                require(!slot.teardown.close_sent, "request after channel close")?;
                let request = reader.read_utf8()?;
                reader.read_bool()?;
                if self.connection_handler.is_some() {
                    return Ok(());
                }
                match request {
                    "exec" => {
                        reader.read_utf8()?;
                    }
                    "env" => {
                        reader.read_utf8()?;
                        reader.read_string()?;
                    }
                    _ => return Ok(()), // unsupported request; no state mutation
                }
            }
            msg::CHANNEL_DATA => {
                let local_id = self.validate_channel(&mut reader)?;
                let slot = &self.channels[&local_id];
                require(
                    !slot.teardown.eof_received && !slot.teardown.close_sent,
                    "channel data after EOF or close",
                )?;
                let data = reader.read_string()?;
                require(
                    data.len() <= slot.server_max_packet as usize,
                    "channel data exceeds the advertised maximum packet size",
                )?;
                require(
                    data.len() <= slot.server_window_size as usize,
                    "client sent channel data beyond the advertised window",
                )?;
            }
            msg::CHANNEL_WINDOW_ADJUST => {
                let local_id = self.validate_channel(&mut reader)?;
                let slot = &self.channels[&local_id];
                let increment = reader.read_u32()?;
                require(
                    slot.client_window_size.checked_add(increment).is_some(),
                    "channel window adjustment overflows uint32",
                )?;
            }
            msg::CHANNEL_EOF | msg::CHANNEL_CLOSE => {
                self.validate_channel(&mut reader)?;
            }
            // DISCONNECT and transport-extension messages cannot grant a
            // principal or start a command. Strict KEX has its own allowlist.
            _ => return Ok(()),
        }
        require(reader.remaining() == 0, "trailing bytes in SSH message")
    }

    fn require_userauth_transport(&self) -> Result<(), SshSessionError> {
        require(
            self.phase == SessionPhase::UserAuth
                && self.inbound_cipher.is_some()
                && self.outbound_cipher.is_some()
                && self.pending_inbound_key.is_none()
                && self.session_id.is_some(),
            "user authentication requires completed encrypted key exchange",
        )
    }

    fn require_authenticated_connection(&self) -> Result<(), SshSessionError> {
        require(
            matches!(
                self.phase,
                SessionPhase::ChannelReady | SessionPhase::ActiveChannel
            ) && self.authenticated
                && self.inbound_cipher.is_some()
                && self.outbound_cipher.is_some(),
            "SSH connection message before authentication",
        )
    }

    fn validate_channel(&self, reader: &mut WireReader<'_>) -> Result<u32, SshSessionError> {
        self.require_authenticated_connection()?;
        let local_id = reader.read_u32()?;
        require(
            self.channels.contains_key(&local_id),
            "SSH message addressed to an unknown local channel",
        )?;
        Ok(local_id)
    }
}
