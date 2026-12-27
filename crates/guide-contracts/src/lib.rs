//! GUIDE wire contracts (A1). Single source of truth for API bodies, events,
//! envelope and receipt shapes. Binary fields are unpadded base64url strings,
//! hashes are SHA-256, integers are unsigned. Unknown fields are rejected.

use serde::{Deserialize, Serialize};
use uuid::Uuid;

pub const PROTOCOL_VERSION: u32 = 1;
pub const API_BASE: &str = "/api/v1";
/// Application chunk size: 1 MiB.
pub const CHUNK_SIZE: u64 = 1_048_576;
/// Maximum file size: 1 GB (decimal).
pub const MAX_FILE_BYTES: u64 = 1_000_000_000;
/// AES-GCM tag length.
pub const TAG_LEN: u64 = 16;
/// Envelope / manifest upper bound: 256 KiB.
pub const MAX_ENVELOPE_BYTES: usize = 262_144;
/// Data-channel message upper bound including header: 16 KiB.
pub const MAX_FRAME_BYTES: usize = 16_384;
pub const MIN_TTL_SECS: u64 = 5 * 60;
pub const MAX_TTL_SECS: u64 = 7 * 24 * 3600;
pub const DIRECT_SETUP_SECS: u64 = 10;
pub const DIRECT_STALL_SECS: u64 = 15;
pub const LEASE_SECS: u64 = 15;
pub const LEASE_RENEW_SECS: u64 = 5;
pub const ACCESS_TOKEN_SECS: u64 = 600;
pub const REFRESH_TOKEN_SECS: u64 = 8 * 3600;
pub const ENVELOPE_KIND: &str = "guide.envelope.v1";
pub const RECEIPT_KIND: &str = "guide.receipt.v1";

/// Number of 1 MiB chunks for a file size (0 for an empty file).
pub fn chunk_count(size: u64) -> u64 {
    size.div_ceil(CHUNK_SIZE)
}

/// Plain length of chunk `index` (1-based) for a file size.
pub fn plain_chunk_len(size: u64, index: u64) -> u64 {
    let n = chunk_count(size);
    assert!(index >= 1 && index <= n, "chunk index out of range");
    if index < n {
        CHUNK_SIZE
    } else {
        size - CHUNK_SIZE * (n - 1)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum TransferState {
    Preparing,
    Negotiating,
    Direct,
    Uploading,
    Queued,
    Downloading,
    Delivered,
    Expired,
    Cancelled,
    Rejected,
    Failed,
}

impl TransferState {
    pub fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::Delivered | Self::Expired | Self::Cancelled | Self::Rejected | Self::Failed
        )
    }
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Preparing => "PREPARING",
            Self::Negotiating => "NEGOTIATING",
            Self::Direct => "DIRECT",
            Self::Uploading => "UPLOADING",
            Self::Queued => "QUEUED",
            Self::Downloading => "DOWNLOADING",
            Self::Delivered => "DELIVERED",
            Self::Expired => "EXPIRED",
            Self::Cancelled => "CANCELLED",
            Self::Rejected => "REJECTED",
            Self::Failed => "FAILED",
        }
    }
    pub fn parse(s: &str) -> Option<Self> {
        serde_json::from_value(serde_json::Value::String(s.to_owned())).ok()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Route {
    None,
    P2p,
    Tcp,
    Store,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum RouteReason {
    DirectReady,
    ConnectFailed,
    ProgressTimeout,
    RecipientOffline,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LeaseKind {
    Direct,
    Download,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Role {
    User,
    Admin,
    Service,
}

/// Immutable transfer header. Bound into every AEAD AAD and the envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Header {
    pub protocol: u32,
    pub transfer_id: Uuid,
    pub sender_user_id: Uuid,
    pub sender_device_id: Uuid,
    pub sender_key_version: u32,
    pub recipient_user_id: Uuid,
    pub recipient_device_id: Uuid,
    pub recipient_key_version: u32,
    pub size_bytes: u64,
    pub chunk_count: u64,
    /// RFC 3339 UTC.
    pub expires_at: String,
    /// 8 random bytes, base64url.
    pub nonce_prefix: String,
}

/// Secret manifest, encrypted as record 0.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Manifest {
    pub file_name: String,
    /// base64url SHA-256 of each plain chunk, index 1..=n.
    pub plain_hashes: Vec<String>,
    /// base64url SHA-256 of the whole plain file.
    pub file_hash: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EnvelopeBody {
    pub header: Header,
    /// RSA-OAEP(SHA-256) wrapped 32-byte DEK, base64url.
    pub wrapped_key: String,
    /// AES-256-GCM sealed manifest (record 0), ciphertext||tag, base64url.
    pub sealed_manifest: String,
    /// base64url SHA-256 of each sealed chunk (ciphertext||tag), index 1..=n.
    pub cipher_hashes: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Envelope {
    pub body: EnvelopeBody,
    /// base64url SHA-256(UTF8(JCS(body))).
    pub envelope_hash: String,
    /// Ed25519 signature over UTF8(JCS({kind:"guide.envelope.v1",envelopeHash})), base64url.
    pub signature: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReceiptBody {
    pub kind: String,
    pub transfer_id: Uuid,
    pub envelope_hash: String,
    pub recipient_device_id: Uuid,
    pub saved_at: String,
    pub result: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Receipt {
    pub body: ReceiptBody,
    /// Ed25519 over UTF8(JCS(body)), base64url.
    pub signature: String,
}

// ---------- API bodies ----------

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CreateTransferRequest {
    pub recipient_device_id: Uuid,
    pub size_bytes: u64,
    pub recipient_key_version: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TransferView {
    pub transfer_id: Uuid,
    pub state: TransferState,
    pub route: Route,
    pub version: u64,
    pub sender_user_id: Uuid,
    pub sender_device_id: Uuid,
    pub sender_key_version: u32,
    pub recipient_user_id: Uuid,
    pub recipient_device_id: Uuid,
    pub recipient_key_version: u32,
    pub size_bytes: u64,
    pub chunk_count: u64,
    pub created_at: String,
    pub expires_at: String,
    pub reason: Option<String>,
    /// 1-based chunk indexes the edge has stored and verified.
    #[serde(default)]
    pub stored_chunks: Vec<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RouteRequest {
    pub expected_version: u64,
    pub reason: RouteReason,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LeaseRequest {
    pub kind: LeaseKind,
    pub expected_version: u64,
    pub lease_id: Option<Uuid>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LeaseView {
    pub lease_id: Uuid,
    pub kind: LeaseKind,
    pub expires_at: String,
    pub version: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct VersionRequest {
    pub expected_version: u64,
}

/// Why the recipient ends a transfer. Both outcomes are terminal; no fallback path starts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum RejectReason {
    /// The user declined the file → REJECTED / RECIPIENT_REJECTED (default when absent).
    RecipientRejected,
    /// Client-side verification (hash, AEAD tag, signature, envelope) failed → FAILED / INTEGRITY_FAILED.
    IntegrityFailed,
}

/// `POST /transfers/{id}/reject`. `{"expectedVersion":n}` alone stays valid.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RejectRequest {
    pub expected_version: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<RejectReason>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DirectoryEntry {
    pub user_id: Uuid,
    pub display_name: String,
    pub device_id: Uuid,
    pub device_name: String,
    pub key_version: u32,
    /// Ed25519 public key, base64url (32 bytes).
    pub sign_public_key: String,
    /// RSA-3072 public key, SPKI DER, base64url.
    pub wrap_public_key: String,
    /// base64url SHA-256 over sign||wrap public keys.
    pub fingerprint: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EnrollRequest {
    pub code: String,
    pub username: String,
    pub password: String,
    pub device_name: String,
    pub sign_public_key: String,
    pub wrap_public_key: String,
    pub challenge_id: Uuid,
    /// Ed25519 signature over UTF8(JCS({kind:"guide.enroll.v1",challenge,certFingerprint})).
    /// In the CSR flow `certFingerprint` is the CSR fingerprint (base64url SHA-256 of CSR DER).
    pub challenge_signature: String,
    /// ADR 0005: PKCS#10 PEM. Without it the edge uses the manual flow (client certificate
    /// required). With it no client certificate is needed; the edge assigns the subject
    /// (CN = device id) and only the public key is used.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub csr: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChallengeView {
    pub challenge_id: Uuid,
    pub challenge: String,
    pub expires_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LoginRequest {
    pub username: String,
    pub password: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TokenPair {
    pub access_token: String,
    pub refresh_token: String,
    pub access_expires_at: String,
    pub refresh_expires_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RefreshRequest {
    pub refresh_token: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MeView {
    pub user_id: Uuid,
    pub username: String,
    pub display_name: String,
    pub roles: Vec<Role>,
    pub device_id: Option<Uuid>,
    pub device_status: Option<String>,
    /// F-27 / ADR 0009: organisation P2P policy. Absent (older edge): the client does not try P2P.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub p2p_policy: Option<P2pPolicy>,
    /// Read receipts (ADR 0003 ek). Absent (older edge): the client shows no read state.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub read_receipts: Option<ReadReceiptsSetting>,
}

/// The user's read-receipt preference and the organisation policy over it. Read state is sent
/// and shown only when both are on (a user who turns it off also stops seeing others').
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReadReceiptsSetting {
    pub enabled: bool,
    pub organization_enabled: bool,
}

impl ReadReceiptsSetting {
    pub fn effective(&self) -> bool {
        self.enabled && self.organization_enabled
    }
}

/// `PATCH /me/preferences` → ReadReceiptsSetting.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PreferencesPatch {
    pub read_receipts: bool,
}

/// ADR 0006 private default: RFC 1918, IPv6 unique-local and loopback.
pub const DEFAULT_PRIVATE_CIDRS: &[&str] = &[
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "127.0.0.0/8",
    "fc00::/7",
    "::1/128",
];

/// Organisation P2P policy (ADR 0009). Both ends of the selected candidate pair must lie in
/// `allowed_cidrs`, otherwise the attempt ends with CONNECT_FAILED and the transfer uses TCP.
/// An empty list disables P2P. The client still applies its own private-address and
/// tunnel-interface filters, so the policy can only narrow, never widen.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct P2pPolicy {
    pub allowed_cidrs: Vec<String>,
    pub allow_mdns: bool,
    /// Settings version the policy was taken from; `policy.changed` carries the new one.
    pub version: i64,
}

/// Recipient scope (F-14): `all` or `same_group` (shares an LDAP group with the sender).
pub const DIRECTORY_SCOPES: &[&str] = &["all", "same_group"];

/// Cursor page for `GET /transfers`, `/admin/users`, `/admin/devices` when `?limit=` or
/// `?cursor=` is given (F-15). Without them the endpoints keep returning a bare array.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Page<T> {
    pub items: Vec<T>,
    pub next_cursor: Option<String>,
}

/// Largest `limit` the paged list endpoints accept.
pub const MAX_PAGE_LIMIT: u32 = 200;

/// Error body: `{code,requestId,retryable,fieldErrors?}`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ApiError {
    pub code: String,
    pub request_id: String,
    pub retryable: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub field_errors: Option<serde_json::Map<String, serde_json::Value>>,
}

// ---------- Realtime events ----------

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EventEnvelope {
    pub v: u32,
    pub event_id: Uuid,
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub transfer_id: Option<Uuid>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<u64>,
    pub payload: serde_json::Value,
}

pub mod events {
    pub const PRESENCE_READY: &str = "presence.ready";
    pub const RTC_OFFER: &str = "rtc.offer";
    pub const RTC_ANSWER: &str = "rtc.answer";
    pub const RTC_ICE: &str = "rtc.ice";
    pub const RTC_FAILED: &str = "rtc.failed";
    pub const TRANSFER_AVAILABLE: &str = "transfer.available";
    pub const TRANSFER_CHANGED: &str = "transfer.changed";
    pub const SESSION_REVOKED: &str = "session.revoked";
    pub const POLICY_CHANGED: &str = "policy.changed";
    pub const CLIENT_EVENTS: &[&str] = &[PRESENCE_READY, RTC_OFFER, RTC_ANSWER, RTC_ICE, RTC_FAILED];
}

// ---------- Messaging (ADR 0003) ----------

pub const MESSAGE_KIND: &str = "guide.message.v1";
/// Upper bound of a canonical plaintext message body.
pub const MAX_MESSAGE_PLAIN_BYTES: usize = 65_536;
/// Upper bound of a serialized sealed message (all recipient wraps included).
pub const MAX_SEALED_MESSAGE_BYTES: usize = 262_144;
pub const MAX_GROUP_MEMBERS: usize = 64;
pub const MAX_GROUP_TITLE_CHARS: usize = 80;
pub const DEFAULT_MESSAGE_TTL_SECS: u64 = 30 * 24 * 3600;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ConversationKind {
    Direct,
    Group,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum MemberRole {
    Owner,
    Member,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CreateConversationRequest {
    pub kind: ConversationKind,
    /// Other members (the caller is added by the server). DIRECT: exactly one.
    pub member_user_ids: Vec<Uuid>,
    /// GROUP only. Stored in clear on the edge (organizational metadata, not content).
    pub title: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UpdateMembersRequest {
    pub expected_version: u64,
    #[serde(default)]
    pub add_user_ids: Vec<Uuid>,
    #[serde(default)]
    pub remove_user_ids: Vec<Uuid>,
    pub title: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MemberView {
    pub user_id: Uuid,
    pub display_name: String,
    pub role: MemberRole,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConversationView {
    pub conversation_id: Uuid,
    pub kind: ConversationKind,
    pub title: Option<String>,
    pub members: Vec<MemberView>,
    pub version: u64,
    pub created_at: String,
    pub last_message_at: Option<String>,
    pub unread: u64,
}

/// Bound into the AEAD AAD and the signature.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MessageHeader {
    pub protocol: u32,
    pub message_id: Uuid,
    pub conversation_id: Uuid,
    /// Conversation membership version the sender sealed against.
    pub conversation_version: u64,
    pub sender_user_id: Uuid,
    pub sender_device_id: Uuid,
    pub sender_key_version: u32,
    /// RFC 3339 UTC, sender clock; the edge records its own receive time.
    pub sent_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MessageRecipient {
    pub device_id: Uuid,
    pub key_version: u32,
    /// RSA-OAEP(SHA-256) wrapped 32-byte message key, base64url.
    pub wrapped_key: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SealedMessageBody {
    pub header: MessageHeader,
    /// Sorted by device_id; one entry per active approved device of every member.
    pub recipients: Vec<MessageRecipient>,
    /// 12 random bytes, base64url.
    pub nonce: String,
    /// AES-256-GCM(key, nonce, JCS(MessagePlain), aad=JCS(header)), ciphertext||tag, base64url.
    pub ciphertext: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SealedMessage {
    pub body: SealedMessageBody,
    /// base64url SHA-256(UTF8(JCS(body))).
    pub message_hash: String,
    /// Ed25519 over UTF8(JCS({kind:"guide.message.v1",messageHash})), base64url.
    pub signature: String,
}

/// Decrypted message content. Never leaves the client in clear.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MessagePlain {
    pub text: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reply_to: Option<Uuid>,
    /// File transfers shared in this message (each is a normal per-device transfer).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub transfer_ids: Vec<Uuid>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MessageView {
    pub message_id: Uuid,
    pub conversation_id: Uuid,
    pub sender_user_id: Uuid,
    pub sender_device_id: Uuid,
    /// Edge receive time, RFC 3339 UTC.
    pub received_at: String,
    pub expires_at: String,
    pub sealed: SealedMessage,
    /// Number of recipient devices that acknowledged delivery.
    pub delivered_devices: u64,
    pub recipient_devices: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AckMessagesRequest {
    pub message_ids: Vec<Uuid>,
}

/// `POST /messages/read`: everything up to and including `upToMessageId` (edge receive order)
/// in the conversation has been read by the caller. No content, no client time: the edge
/// stamps its own.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReadMessagesRequest {
    pub conversation_id: Uuid,
    pub up_to_message_id: Uuid,
}

/// Delivery and read state of one message the caller sent. `recipient_users` is the other
/// members that had an active device when the message was stored (the group denominator).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MessageReceipt {
    pub message_id: Uuid,
    pub delivered_devices: u64,
    pub recipient_devices: u64,
    pub read_users: u64,
    pub recipient_users: u64,
}

/// `GET /conversations/{id}/receipts`: the caller's own unexpired messages, newest first
/// (≤ 200). `reads_visible` is false when the policy or the caller's preference is off; then
/// every `read_users` is 0.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConversationReceipts {
    pub conversation_id: Uuid,
    pub reads_visible: bool,
    pub receipts: Vec<MessageReceipt>,
}

/// `GET /conversations/{id}/devices`: every active approved device of every member
/// (caller's own devices included). A sealed message must wrap to exactly this set.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConversationDevices {
    pub conversation_id: Uuid,
    pub version: u64,
    pub devices: Vec<DirectoryEntry>,
}

/// `GET /conversations/{id}/messages?after=<cursor>&limit=<n>` (limit ≤ 100).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MessagePage {
    pub messages: Vec<MessageView>,
    pub next_cursor: Option<String>,
}

/// Messaging API (ADR 0003), base `/api/v1`. All require a USER session on an approved device.
pub mod message_api {
    /// POST CreateConversationRequest → 201 ConversationView (DIRECT with same peer returns the existing one, 200). GET → Vec<ConversationView>.
    pub const CONVERSATIONS: &str = "/conversations";
    /// GET → ConversationView (members only; others 404).
    pub const CONVERSATION: &str = "/conversations/{id}";
    /// PATCH UpdateMembersRequest → ConversationView (GROUP owner only; version-checked, 409 on mismatch).
    pub const MEMBERS: &str = "/conversations/{id}/members";
    /// POST (no body) → 204. Leaving a GROUP; owner leaving hands ownership to the oldest member.
    pub const LEAVE: &str = "/conversations/{id}/leave";
    /// GET → ConversationDevices.
    pub const DEVICES: &str = "/conversations/{id}/devices";
    /// POST SealedMessage → 201 MessageView (same messageId + same body → 200 same view; different body → 409).
    /// 409 `conversation_version` if header.conversationVersion is stale; 409 `recipients_mismatch` if the
    /// recipient set differs from ConversationDevices; 409 `recipient_without_device` if no other member
    /// has an active device (nobody could read it); 422 on hash/signature failure; 403 if sender device ≠ session device.
    /// GET ?after=&limit= → MessagePage (only messages wrapped to the caller's device, oldest first).
    pub const MESSAGES: &str = "/conversations/{id}/messages";
    /// GET → Vec<MessageView>: undelivered messages for the caller's device across conversations,
    /// oldest first, at most 500. With `?after=<receivedAt ms>_<messageId>` (the last message the
    /// client handled) the answer starts behind that message and may also be cut by its size: page
    /// until the answer is empty. `after=0_00000000-0000-0000-0000-000000000000` starts from the
    /// first message under the same rule. An older edge ignores the parameter and repeats its
    /// first page.
    pub const PENDING: &str = "/messages/pending";
    /// POST AckMessagesRequest → 204. Marks delivery for the caller's device (idempotent).
    pub const ACK: &str = "/messages/ack";
    /// POST ReadMessagesRequest → 204 (idempotent; ignored when the caller's preference is off).
    /// 404 unless the caller is a current member and the message is in that conversation and was
    /// wrapped to the caller (or sent by the caller); 403 `read_receipts_disabled` by policy.
    pub const READ: &str = "/messages/read";
    /// GET → ConversationReceipts (members only).
    pub const RECEIPTS: &str = "/conversations/{id}/receipts";
    /// PATCH PreferencesPatch → ReadReceiptsSetting.
    pub const PREFERENCES: &str = "/me/preferences";
}

pub mod message_events {
    pub const MESSAGE_NEW: &str = "message.new";
    pub const MESSAGE_DELIVERED: &str = "message.delivered";
    /// Content-free `{conversationId}` to the sender's devices; the client pulls RECEIPTS.
    pub const MESSAGE_READ: &str = "message.read";
    pub const CONVERSATION_CHANGED: &str = "conversation.changed";
}

// ---------- Edge resource bodies (moved from the edge crate; wire format unchanged) ----------
// Ids here are UUID strings and times without an `At` string suffix are Unix milliseconds,
// exactly as the edge has always rendered them.

/// `GET/POST /admin/users`, `PATCH /admin/users/{id}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UserView {
    pub id: String,
    pub username: String,
    pub display_name: String,
    pub roles: Vec<Role>,
    pub status: String,
}

/// `POST /admin/users`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct NewUser {
    pub username: String,
    pub display_name: String,
    pub password: String,
    pub roles: Vec<Role>,
}

/// `PATCH /admin/users/{id}`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UserPatch {
    pub display_name: Option<String>,
    pub roles: Option<Vec<Role>>,
    /// ACTIVE, LOCKED or DISABLED.
    pub status: Option<String>,
    pub password: Option<String>,
    /// F-14 recipient group (`directory_scope = same_group`); empty clears it. LDAP users
    /// without one fall back to their DN's parent entry.
    #[serde(default)]
    pub directory_group: Option<String>,
}

/// `POST /admin/enrollments`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct NewEnrollment {
    pub user_id: Uuid,
    pub ttl_secs: Option<i64>,
}

/// `POST /admin/enrollments` → 201. The code is shown once; only its hash is stored.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EnrollmentCode {
    pub enrollment_id: String,
    pub code: String,
    pub expires_at: String,
}

/// `POST /devices/enroll` → 202.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EnrollResult {
    pub device_id: String,
    pub status: String,
    pub key_version: u32,
    pub key_fingerprint: String,
    pub cert_fingerprint: String,
    /// ADR 0005 CSR flow only: poll `GET /devices/enrollment/{enrollmentId}`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enrollment_id: Option<String>,
    /// ADR 0005 CSR flow only: shown once; send as the `x-guide-poll-secret` header when polling.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub poll_secret: Option<String>,
}

/// `GET /admin/devices`, `PATCH /admin/devices/{id}`. Times are Unix milliseconds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeviceView {
    pub id: String,
    pub user_id: String,
    pub username: String,
    pub name: String,
    pub status: String,
    pub cert_fingerprint: String,
    pub key_version: i64,
    pub key_fingerprint: String,
    pub created_at: i64,
    pub approved_at: Option<i64>,
    pub revoked_at: Option<i64>,
    /// End of the device certificate, when the edge knows it. Older edges never send it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert_not_after: Option<i64>,
}

/// `PATCH /admin/devices/{id}`: `{"action":"approve","keyFingerprint":"…"}` (fingerprint required,
/// 400 `fingerprint_required` when absent, 409 `fingerprint_mismatch` when different) or
/// `{"action":"revoke"}`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DevicePatch {
    pub action: String,
    pub key_fingerprint: Option<String>,
}

/// `POST /devices/me/keys`: rotate the calling device's key pair. For a fresh
/// `POST /devices/challenge`, both the NEW and the CURRENT signing key sign
/// `guide_crypto::enroll_challenge_bytes(challenge, certFingerprint)` (possession of the new key,
/// continuity with the approved one). Old versions stay published for transfers pinned to them.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RotateKeyRequest {
    pub sign_public_key: String,
    pub wrap_public_key: String,
    pub challenge_id: Uuid,
    /// By the new signing key.
    pub challenge_signature: String,
    /// By the device's current (approved) signing key.
    pub current_key_signature: String,
}

/// `POST /devices/me/keys` → 201.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KeyRotationView {
    pub device_id: Uuid,
    pub key_version: u32,
    pub previous_key_version: u32,
    pub key_fingerprint: String,
}

/// `GET/PATCH /admin/settings`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SettingsView {
    pub version: i64,
    pub ttl_secs: i64,
    pub user_quota_bytes: i64,
    pub node_quota_bytes: i64,
    /// Empty: the private default of ADR 0006 applies (RFC 1918, ULA, loopback).
    pub allowed_cidrs: Vec<String>,
    /// Edge TTL of sealed messages, 86400..=31536000 (ADR 0003).
    #[serde(default = "default_message_ttl")]
    pub message_ttl_secs: i64,
    /// P2P narrowing (ADR 0009); each entry must lie inside the effective allow-list. Empty: the allow-list itself.
    #[serde(default)]
    pub p2p_cidrs: Vec<String>,
    #[serde(default)]
    pub p2p_allow_mdns: bool,
    /// Retention in days (F-06, `docs/security/retention.md`): defaults pending the organisation's decision.
    #[serde(default = "default_retention_days")]
    pub audit_retention_days: i64,
    #[serde(default = "default_disposal_retention_days")]
    pub disposal_retention_days: i64,
    #[serde(default = "default_retention_days")]
    pub receipt_retention_days: i64,
    #[serde(default = "default_directory_scope")]
    pub directory_scope: String,
    /// Organisation policy for read receipts (ADR 0003 ek). Off: the edge neither accepts nor serves them.
    #[serde(default = "default_true")]
    pub read_receipts_enabled: bool,
    pub updated_by: Option<String>,
    pub updated_at: String,
}

fn default_message_ttl() -> i64 {
    DEFAULT_MESSAGE_TTL_SECS as i64
}

fn default_retention_days() -> i64 {
    DEFAULT_RETENTION_DAYS
}

fn default_disposal_retention_days() -> i64 {
    DEFAULT_DISPOSAL_RETENTION_DAYS
}

fn default_true() -> bool {
    true
}

fn default_directory_scope() -> String {
    "all".into()
}

/// Three years (Yönetmelik m.7/3 note in `docs/security/retention.md`).
pub const DEFAULT_RETENTION_DAYS: i64 = 1095;
/// Three calendar years with a leap day in them: disposal records are never kept for less.
pub const DEFAULT_DISPOSAL_RETENTION_DAYS: i64 = 1096;
/// Lower bounds the edge enforces: audit and disposal evidence never below three years.
pub const MIN_AUDIT_RETENTION_DAYS: i64 = 1095;
pub const MIN_DISPOSAL_RETENTION_DAYS: i64 = 1096;
pub const MIN_RECEIPT_RETENTION_DAYS: i64 = 365;
pub const MAX_RETENTION_DAYS: i64 = 3650;

pub const MIN_MESSAGE_TTL_SECS: u64 = 24 * 3600;
pub const MAX_MESSAGE_TTL_SECS: u64 = 365 * 24 * 3600;

/// `PATCH /admin/settings`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SettingsPatch {
    pub expected_version: i64,
    pub ttl_secs: Option<i64>,
    pub user_quota_bytes: Option<i64>,
    pub node_quota_bytes: Option<i64>,
    pub allowed_cidrs: Option<Vec<String>>,
    #[serde(default)]
    pub message_ttl_secs: Option<i64>,
    #[serde(default)]
    pub p2p_cidrs: Option<Vec<String>>,
    #[serde(default)]
    pub p2p_allow_mdns: Option<bool>,
    #[serde(default)]
    pub audit_retention_days: Option<i64>,
    #[serde(default)]
    pub disposal_retention_days: Option<i64>,
    #[serde(default)]
    pub receipt_retention_days: Option<i64>,
    #[serde(default)]
    pub directory_scope: Option<String>,
    #[serde(default)]
    pub read_receipts_enabled: Option<bool>,
}

/// `POST/GET /transfers/{id}/receipt`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReceiptView {
    pub transfer_id: String,
    pub state: TransferState,
    pub receipt: Receipt,
    pub received_at: String,
    pub key_version: i64,
}

/// `POST /admin/service-keys`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct NewServiceKey {
    pub name: String,
    pub cert_fingerprint: String,
    pub ttl_days: Option<i64>,
}

/// `GET /admin/service-keys` (times in Unix milliseconds).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ServiceKeyView {
    pub id: String,
    pub name: String,
    pub scope: String,
    pub cert_fingerprint: Option<String>,
    pub created_by: String,
    pub created_at: i64,
    pub expires_at: i64,
    pub revoked_at: Option<i64>,
}

/// `POST /admin/service-keys` → 201; the secret is shown exactly once.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreatedServiceKey {
    pub id: String,
    pub secret: String,
    pub expires_at: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chunk_math() {
        assert_eq!(chunk_count(0), 0);
        assert_eq!(chunk_count(1), 1);
        assert_eq!(chunk_count(CHUNK_SIZE - 1), 1);
        assert_eq!(chunk_count(CHUNK_SIZE), 1);
        assert_eq!(chunk_count(CHUNK_SIZE + 1), 2);
        assert_eq!(chunk_count(10_000_000), 10);
        assert_eq!(chunk_count(MAX_FILE_BYTES), 954);
        assert_eq!(plain_chunk_len(CHUNK_SIZE + 1, 2), 1);
    }

    #[test]
    fn state_roundtrip() {
        assert_eq!(TransferState::parse("QUEUED"), Some(TransferState::Queued));
        assert_eq!(TransferState::Queued.as_str(), "QUEUED");
        assert!(TransferState::Delivered.is_terminal());
    }

    #[test]
    fn create_request_rejects_unknown_fields() {
        let ok = r#"{"recipientDeviceId":"85191ad6-8ca7-4616-ba27-e0130cd7a959","sizeBytes":10000000,"recipientKeyVersion":1}"#;
        assert!(serde_json::from_str::<CreateTransferRequest>(ok).is_ok());
        let bad = r#"{"recipientDeviceId":"85191ad6-8ca7-4616-ba27-e0130cd7a959","sizeBytes":1,"recipientKeyVersion":1,"fileName":"x"}"#;
        assert!(serde_json::from_str::<CreateTransferRequest>(bad).is_err());
    }

    /// The bodies as v0.1.1 declares them.
    #[derive(Debug, Deserialize, Serialize)]
    #[serde(rename_all = "camelCase")]
    struct OldDeviceView {
        id: String,
        user_id: String,
        username: String,
        name: String,
        status: String,
        cert_fingerprint: String,
        key_version: i64,
        key_fingerprint: String,
        created_at: i64,
        approved_at: Option<i64>,
        revoked_at: Option<i64>,
    }

    #[derive(Debug, Deserialize, Serialize)]
    #[serde(rename_all = "camelCase")]
    struct OldLdapTestResult {
        ok: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        error_code: Option<String>,
        elapsed_ms: u64,
    }

    #[test]
    fn new_response_fields_are_optional_in_both_directions() {
        let device = DeviceView {
            id: "d".into(),
            user_id: "u".into(),
            username: "ayse".into(),
            name: "mac".into(),
            status: "ACTIVE".into(),
            cert_fingerprint: "c".into(),
            key_version: 1,
            key_fingerprint: "k".into(),
            created_at: 1,
            approved_at: Some(2),
            revoked_at: None,
            cert_not_after: Some(3),
        };
        let old: OldDeviceView = serde_json::from_value(serde_json::to_value(&device).unwrap()).unwrap();
        let back: DeviceView = serde_json::from_value(serde_json::to_value(&old).unwrap()).unwrap();
        assert_eq!(
            back,
            DeviceView {
                cert_not_after: None,
                ..device
            }
        );
        let test = LdapTestResult {
            ok: true,
            error_code: None,
            elapsed_ms: 5,
            group_found: Some(true),
            member_count: Some(12),
        };
        let old: OldLdapTestResult = serde_json::from_value(serde_json::to_value(&test).unwrap()).unwrap();
        let back: LdapTestResult = serde_json::from_value(serde_json::to_value(&old).unwrap()).unwrap();
        assert_eq!((back.ok, back.group_found, back.member_count), (true, None, None));
    }
}

// ---------------------------------------------------------------- ADR 0005: issuing CA and LDAP

/// Lease id on chunk upload/download (ADR 0004, F-24): the lease from `POST /transfers/{id}/lease`.
pub const LEASE_ID_HEADER: &str = "guide-lease-id";

/// Header carrying the one-time poll secret for `GET /devices/enrollment/{enrollmentId}`.
pub const POLL_SECRET_HEADER: &str = "x-guide-poll-secret";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum EnrollmentState {
    Pending,
    Approved,
    Rejected,
}

/// `GET /devices/enrollment/{enrollmentId}` and `POST /devices/me/certificate`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EnrollmentStatus {
    pub state: EnrollmentState,
    /// Device certificate (leaf) PEM, once approved.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certificate_pem: Option<String>,
    /// Issuing CA certificate followed by the root, PEM. Present the leaf + intermediate in TLS.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chain_pem: Option<String>,
}

/// `POST /devices/me/certificate` (mTLS + bearer): renew the calling device's certificate.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CertificateRenewRequest {
    pub csr: String,
}

/// Window in which a renewal with the same CSR returns the same certificate (ADR 0008).
pub const RENEWAL_REPLAY_WINDOW_SECS: i64 = 300;

/// `POST /devices/certificate/recover` (no client certificate, ADR 0008): fetch a renewal whose
/// response was lost. `signature` is the device signing key (current version) over
/// [`renewal_recover_bytes`]. Answers the same certificate only within
/// [`RENEWAL_REPLAY_WINDOW_SECS`] and only while it is still the device's certificate.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CertificateRecoverRequest {
    pub device_id: Uuid,
    pub csr: String,
    pub signature: String,
}

/// Bytes signed for [`CertificateRecoverRequest`]: binds the device and the CSR fingerprint.
pub fn renewal_recover_bytes(device_id: Uuid, csr_fingerprint: &str) -> Vec<u8> {
    format!("guide.renewal-recover.v1\n{device_id}\n{csr_fingerprint}").into_bytes()
}

/// A CSR enrollment awaiting the administrator's fingerprint comparison.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PendingEnrollmentView {
    pub enrollment_id: String,
    pub device_id: String,
    pub user_id: String,
    pub username: String,
    pub device_name: String,
    pub key_fingerprint: String,
    pub csr_fingerprint: String,
    /// Unix milliseconds.
    pub created_at: i64,
}

/// Issuing (intermediate) CA state for the panel. No key material.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IssuingCaStatus {
    pub configured: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fingerprint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_after: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
    pub issued_certificates: i64,
    pub revoked_certificates: i64,
}

/// `GET /admin/ldap`. No DN, password or filter is exposed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LdapStatus {
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url_host: Option<String>,
    /// `ldaps` or `starttls`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_sync_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error_code: Option<String>,
    pub ldap_users: i64,
}

/// `POST /admin/ldap/test`: service-account bind.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LdapTestResult {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
    pub elapsed_ms: u64,
    /// Whether the configured user group exists in the directory; absent when not looked up.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group_found: Option<bool>,
    /// Direct members of that group.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub member_count: Option<u32>,
}

/// `POST /admin/ldap/sync`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LdapSyncReport {
    pub at: String,
    pub checked: u32,
    pub provisioned: u32,
    pub disabled: u32,
    pub role_changes: u32,
    /// Entries of the member list without a readable identity, name or group. Above 0, accounts
    /// missing from the list were left open.
    #[serde(default)]
    pub unreadable: u32,
}
