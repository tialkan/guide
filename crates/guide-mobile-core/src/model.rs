//! FFI records, enums, errors and events. Ids cross the boundary as UUID strings.

use guide_client::localstore::{OutgoingStatus, SenderTrust, StoredMessage, TransferMeta};
use guide_client::profile::TrustStatus;
use guide_client::{ChatSummary, ClientError, PendingTrust, Progress, Surface};
use guide_contracts::{ConversationKind, DirectoryEntry, MeView, MemberRole, TransferView};
use uuid::Uuid;

#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum CoreError {
    /// Any client/edge failure. `code` is stable (`NETWORK`, `KEYSTORE_UNAVAILABLE`, edge codes...),
    /// `suggestion` is a Turkish next step worded for a GUI.
    #[error("{message}")]
    Failed {
        code: String,
        message: String,
        suggestion: String,
    },
    /// The listed devices' fingerprints must be shown to and confirmed by the user; repeat the
    /// call with their `(device_id, fingerprint)` as approvals.
    #[error("parmak izi onayı gerekli ({} cihaz)", pending.len())]
    TrustRequired { pending: Vec<PendingDevice> },
    #[error("önce giriş yapın")]
    NotLoggedIn,
    #[error("geçersiz girdi: {message}")]
    Invalid { message: String },
}

impl From<ClientError> for CoreError {
    fn from(e: ClientError) -> Self {
        match e {
            ClientError::TrustRequired(p) => Self::TrustRequired {
                pending: p.into_iter().map(PendingDevice::from).collect(),
            },
            // Receiving: the sender's confirmed key changed. Same prompt, then `accept_transfer`.
            ClientError::SenderKeyChanged(p) => Self::TrustRequired {
                pending: vec![PendingDevice::from(*p)],
            },
            ClientError::NotLoggedIn => Self::NotLoggedIn,
            e => Self::Failed {
                code: e.code(),
                message: e.to_string(),
                suggestion: e.suggestion_for(Surface::Gui).into(),
            },
        }
    }
}

pub(crate) fn uuid(s: &str) -> Result<Uuid, CoreError> {
    s.parse().map_err(|_| CoreError::Invalid {
        message: format!("UUID değil: {s}"),
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum SetupStep {
    /// Edge address + CA.
    Institution,
    /// Enrollment code, user, password.
    Enroll,
    /// CSR enrollment sent; waiting for the administrator (poll).
    Awaiting,
    /// Certificate installed: sign in.
    Login,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct ProfileStatus {
    pub step: SetupStep,
    pub edge_url: Option<String>,
    pub username: Option<String>,
    pub device_id: Option<String>,
    /// Public device key fingerprint (read aloud to the administrator), grouped by 4.
    pub device_fingerprint: Option<String>,
    pub logged_in: bool,
    pub keystore: String,
    /// Always false on mobile (ADR 0011): transfers go through the edge.
    pub p2p_enabled: bool,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct EnrollInfo {
    pub device_id: String,
    pub status: String,
    pub device_fingerprint: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum EnrollmentPoll {
    Pending,
    /// Certificate installed; continue with `login`.
    Approved,
    Rejected,
    /// No CSR enrollment waiting in this profile.
    NotPending,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct Me {
    pub user_id: String,
    pub username: String,
    pub display_name: String,
    pub device_id: Option<String>,
}

impl From<MeView> for Me {
    fn from(m: MeView) -> Self {
        Self {
            user_id: m.user_id.to_string(),
            username: m.username,
            display_name: m.display_name,
            device_id: m.device_id.map(|d| d.to_string()),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum Trust {
    /// Confirmed earlier (or own device).
    Known,
    /// First time seen: confirm the fingerprint.
    New,
    /// Differs from the confirmed one: warn, confirm again.
    Changed,
}

impl From<TrustStatus> for Trust {
    fn from(t: TrustStatus) -> Self {
        match t {
            TrustStatus::Known => Self::Known,
            TrustStatus::New => Self::New,
            TrustStatus::Changed => Self::Changed,
        }
    }
}

impl From<SenderTrust> for Trust {
    fn from(t: SenderTrust) -> Self {
        match t {
            SenderTrust::Known => Self::Known,
            SenderTrust::New => Self::New,
            SenderTrust::Changed => Self::Changed,
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct Contact {
    pub user_id: String,
    pub display_name: String,
    pub device_id: String,
    pub device_name: String,
    pub fingerprint: String,
    pub trust: Trust,
}

impl Contact {
    pub(crate) fn new(e: DirectoryEntry, trust: Trust) -> Self {
        Self {
            user_id: e.user_id.to_string(),
            display_name: e.display_name,
            device_id: e.device_id.to_string(),
            device_name: e.device_name,
            fingerprint: e.fingerprint,
            trust,
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct PendingDevice {
    pub contact: Contact,
    /// Previously confirmed fingerprint when `contact.trust == Changed`.
    pub stored_fingerprint: Option<String>,
}

impl From<PendingTrust> for PendingDevice {
    fn from(p: PendingTrust) -> Self {
        Self {
            contact: Contact::new(p.entry, p.status.into()),
            stored_fingerprint: p.stored,
        }
    }
}

/// The user's confirmation of one device fingerprint (bound to the exact fingerprint shown).
#[derive(Debug, Clone, uniffi::Record)]
pub struct Approval {
    pub device_id: String,
    pub fingerprint: String,
}

pub(crate) fn approvals(a: &[Approval]) -> Result<Vec<(Uuid, String)>, CoreError> {
    a.iter()
        .map(|x| Ok((uuid(&x.device_id)?, x.fingerprint.clone())))
        .collect()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum Direction {
    Incoming,
    Outgoing,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct TransferInfo {
    pub transfer_id: String,
    pub direction: Direction,
    /// `PREPARING`, `UPLOADING`, `QUEUED`, `DOWNLOADING`, `DELIVERED`, `EXPIRED`, `CANCELLED`, `REJECTED`, `FAILED`
    /// (`NEGOTIATING`, `DIRECT` when the other side is a desktop).
    pub state: String,
    pub terminal: bool,
    pub size_bytes: u64,
    pub created_at: String,
    pub expires_at: String,
    pub reason: Option<String>,
    pub sender_user_id: String,
    pub sender_device_id: String,
    pub recipient_user_id: String,
    pub recipient_device_id: String,
    /// Local-only metadata (never sent to the edge); None when this device did not record it.
    pub file_name: Option<String>,
    pub peer_name: Option<String>,
}

impl TransferInfo {
    pub(crate) fn new(v: TransferView, direction: Direction, meta: Option<&TransferMeta>) -> Self {
        Self {
            transfer_id: v.transfer_id.to_string(),
            direction,
            state: v.state.as_str().into(),
            terminal: v.state.is_terminal(),
            size_bytes: v.size_bytes,
            created_at: v.created_at,
            expires_at: v.expires_at,
            reason: v.reason,
            sender_user_id: v.sender_user_id.to_string(),
            sender_device_id: v.sender_device_id.to_string(),
            recipient_user_id: v.recipient_user_id.to_string(),
            recipient_device_id: v.recipient_device_id.to_string(),
            file_name: meta.map(|m| m.file_name.clone()),
            peer_name: meta.and_then(|m| m.peer_name.clone()),
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct TransferLists {
    pub inbox: Vec<TransferInfo>,
    pub outbox: Vec<TransferInfo>,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct ReceivedFile {
    pub transfer_id: String,
    pub path: String,
    pub receipt_sent: bool,
    pub status: String,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct SharedFile {
    pub message: Message,
    /// Text for the user when the file did not reach some devices.
    pub missed_note: Option<String>,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct ChatMember {
    pub user_id: String,
    pub display_name: String,
    pub owner: bool,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct Chat {
    pub conversation_id: String,
    pub group: bool,
    pub title: Option<String>,
    pub members: Vec<ChatMember>,
    pub version: u64,
    pub last_message_at: Option<String>,
    pub unread: u64,
    pub last_text: Option<String>,
}

impl Chat {
    pub(crate) fn new(v: guide_contracts::ConversationView, unread: u64, last_text: Option<String>) -> Self {
        Self {
            conversation_id: v.conversation_id.to_string(),
            group: v.kind == ConversationKind::Group,
            title: v.title,
            members: v
                .members
                .into_iter()
                .map(|m| ChatMember {
                    user_id: m.user_id.to_string(),
                    display_name: m.display_name,
                    owner: m.role == MemberRole::Owner,
                })
                .collect(),
            version: v.version,
            last_message_at: v.last_message_at,
            unread,
            last_text,
        }
    }
}

impl From<ChatSummary> for Chat {
    fn from(c: ChatSummary) -> Self {
        Self::new(c.view, c.unread, c.last_text)
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct Message {
    pub message_id: String,
    pub conversation_id: String,
    pub sender_user_id: String,
    pub sender_device_id: String,
    pub sent_at: String,
    pub received_at: String,
    pub text: String,
    pub reply_to: Option<String>,
    pub transfer_ids: Vec<String>,
    pub outgoing: bool,
    pub sender_trust: Trust,
    pub delivered_devices: u64,
    pub recipient_devices: u64,
    /// Outgoing only: other members that read it, of `recipient_users` (members when sent).
    pub read_count: u64,
    pub recipient_users: u64,
    pub read_by_all: bool,
    /// Outgoing bubble state: one tick, two ticks, two coloured ticks.
    pub status: MessageStatus,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum MessageStatus {
    Sent,
    Delivered,
    Read,
}

/// Read receipts: own preference and the organisation policy. Both on: read state is sent and
/// shown. Turning it off also hides others' read state (WhatsApp rule, enforced by the edge).
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Record)]
pub struct ReadReceipts {
    pub enabled: bool,
    pub organization_enabled: bool,
}

impl From<guide_contracts::ReadReceiptsSetting> for ReadReceipts {
    fn from(s: guide_contracts::ReadReceiptsSetting) -> Self {
        Self {
            enabled: s.enabled,
            organization_enabled: s.organization_enabled,
        }
    }
}

impl From<StoredMessage> for Message {
    fn from(m: StoredMessage) -> Self {
        let status = match m.status() {
            OutgoingStatus::Sent => MessageStatus::Sent,
            OutgoingStatus::Delivered => MessageStatus::Delivered,
            OutgoingStatus::Read => MessageStatus::Read,
        };
        let read_by_all = m.read_by_all();
        Self {
            read_count: m.read_users,
            recipient_users: m.recipient_users,
            read_by_all,
            status,
            message_id: m.message_id.to_string(),
            conversation_id: m.conversation_id.to_string(),
            sender_user_id: m.sender_user_id.to_string(),
            sender_device_id: m.sender_device_id.to_string(),
            sent_at: m.sent_at,
            received_at: m.received_at,
            text: m.text,
            reply_to: m.reply_to.map(|u| u.to_string()),
            transfer_ids: m.transfer_ids.iter().map(Uuid::to_string).collect(),
            outgoing: m.outgoing,
            sender_trust: m.sender_trust.into(),
            delivered_devices: m.delivered_devices,
            recipient_devices: m.recipient_devices,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum Phase {
    Sealing,
    Uploading,
    Downloading,
}

/// Everything that happens in the background (progress, realtime hints, session end). Called on
/// a Rust worker thread: hop to the main thread before touching UI.
#[derive(Debug, Clone, uniffi::Enum)]
pub enum CoreEvent {
    TransferProgress {
        transfer_id: String,
        phase: Phase,
        done: u64,
        total: u64,
    },
    TransferState {
        transfer_id: String,
        state: String,
        route: String,
    },
    SendStarted {
        transfer_id: String,
        file_name: String,
        recipient: String,
    },
    /// File verified and written to its final path.
    FileSaved {
        transfer_id: String,
        path: String,
    },
    ReceiptSent {
        transfer_id: String,
    },
    /// Saved, but the delivery receipt could not be sent yet (retried on next login).
    ReceiptPending {
        transfer_id: String,
        error: String,
    },
    ReceiveFailed {
        transfer_id: String,
        code: String,
        suggestion: String,
    },
    /// Realtime hint from the edge (e.g. `transfer.available`): refresh the related list.
    Realtime {
        kind: String,
        transfer_id: Option<String>,
    },
    Reconnecting {
        attempt: u32,
        delay_ms: u64,
    },
    MessagesSynced {
        new_messages: Vec<String>,
        conversations: Vec<String>,
        failed: u64,
    },
    MessageSent {
        conversation_id: String,
        message_id: String,
    },
    ConversationChanged {
        conversation_id: Option<String>,
    },
    /// Delivery or read state of own messages changed: reload the open chat's messages.
    ReceiptsChanged {
        conversation_id: String,
    },
    /// The realtime connection ended (`error` None: after logout).
    SessionEnded {
        error: Option<String>,
    },
    /// A background step failed (resume of an earlier transfer, ...). `message` is a Turkish next
    /// step worded for a GUI, like `CoreError::Failed::suggestion`.
    BackgroundError {
        code: String,
        message: String,
    },
}

pub(crate) fn event(p: &Progress) -> Option<CoreEvent> {
    let s = |u: &Uuid| u.to_string();
    Some(match p {
        Progress::Sealing {
            transfer_id,
            done,
            total,
        } => CoreEvent::TransferProgress {
            transfer_id: s(transfer_id),
            phase: Phase::Sealing,
            done: *done,
            total: *total,
        },
        Progress::Uploading {
            transfer_id,
            done,
            total,
        } => CoreEvent::TransferProgress {
            transfer_id: s(transfer_id),
            phase: Phase::Uploading,
            done: *done,
            total: *total,
        },
        Progress::Downloading {
            transfer_id,
            done,
            total,
        } => CoreEvent::TransferProgress {
            transfer_id: s(transfer_id),
            phase: Phase::Downloading,
            done: *done,
            total: *total,
        },
        Progress::State {
            transfer_id,
            state,
            route,
        } => CoreEvent::TransferState {
            transfer_id: s(transfer_id),
            state: state.as_str().into(),
            route: format!("{route:?}").to_uppercase(),
        },
        Progress::SendStarted {
            transfer_id,
            file_name,
            recipient,
        } => CoreEvent::SendStarted {
            transfer_id: s(transfer_id),
            file_name: file_name.clone(),
            recipient: recipient.clone(),
        },
        Progress::Published { transfer_id, path } => CoreEvent::FileSaved {
            transfer_id: s(transfer_id),
            path: path.display().to_string(),
        },
        Progress::ReceiptSent { transfer_id } => CoreEvent::ReceiptSent {
            transfer_id: s(transfer_id),
        },
        Progress::ReceiptPending { transfer_id, error } => CoreEvent::ReceiptPending {
            transfer_id: s(transfer_id),
            error: error.clone(),
        },
        Progress::ReceiveFailed {
            transfer_id,
            code,
            suggestion,
        } => CoreEvent::ReceiveFailed {
            transfer_id: s(transfer_id),
            code: code.clone(),
            suggestion: (*suggestion).into(),
        },
        Progress::Event { kind, transfer_id } => CoreEvent::Realtime {
            kind: kind.clone(),
            transfer_id: transfer_id.as_ref().map(s),
        },
        Progress::Reconnecting { attempt, delay_ms } => CoreEvent::Reconnecting {
            attempt: *attempt,
            delay_ms: *delay_ms,
        },
        Progress::MessagesSynced {
            new,
            conversations,
            failed,
        } => CoreEvent::MessagesSynced {
            new_messages: new.iter().map(s).collect(),
            conversations: conversations.iter().map(s).collect(),
            failed: *failed as u64,
        },
        Progress::MessageSent {
            conversation_id,
            message_id,
        } => CoreEvent::MessageSent {
            conversation_id: s(conversation_id),
            message_id: s(message_id),
        },
        Progress::ConversationChanged { conversation_id } => CoreEvent::ConversationChanged {
            conversation_id: conversation_id.as_ref().map(s),
        },
        Progress::ReceiptsChanged { conversation_id } => CoreEvent::ReceiptsChanged {
            conversation_id: s(conversation_id),
        },
        // Fallback notices and direct-path evidence: P2P is off on mobile (ADR 0011).
        Progress::RouteFallback { .. } | Progress::DirectPath { .. } => return None,
    })
}

/// Implemented on the platform side to receive [`CoreEvent`]s.
#[uniffi::export(with_foreign)]
pub trait EventListener: Send + Sync {
    fn on_event(&self, event: CoreEvent);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_changed_sender_key_opens_the_fingerprint_prompt() {
        let pending = PendingTrust {
            entry: DirectoryEntry {
                user_id: Uuid::nil(),
                display_name: "Ayşe".into(),
                device_id: Uuid::nil(),
                device_name: "Mac".into(),
                key_version: 1,
                sign_public_key: String::new(),
                wrap_public_key: String::new(),
                fingerprint: "yeni".into(),
            },
            status: TrustStatus::Changed,
            stored: Some("eski".into()),
            stored_name: None,
            known_devices_of_user: 0,
            new_member: false,
        };
        let e = CoreError::from(ClientError::SenderKeyChanged(Box::new(pending)));
        let CoreError::TrustRequired { pending } = e else {
            panic!("{e:?}")
        };
        assert_eq!(pending[0].contact.trust, Trust::Changed);
        assert_eq!(pending[0].contact.fingerprint, "yeni");
        assert_eq!(pending[0].stored_fingerprint.as_deref(), Some("eski"));
    }
}
