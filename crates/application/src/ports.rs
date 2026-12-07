use async_trait::async_trait;
use larder_server_domain::session::Session;
use larder_server_domain::{Household, SyncRecord, User};
use uuid::Uuid;

use crate::error::ServerResult;

#[async_trait]
pub trait UserRepository: Send + Sync {
    async fn find_by_username(&self, username: &str) -> ServerResult<Option<User>>;
    async fn find_by_id(&self, id: Uuid) -> ServerResult<Option<User>>;
    /// Returns `false` (and stores nothing) if the username is taken.
    async fn insert(&self, user: &User) -> ServerResult<bool>;
    /// Puts the user in the household, unless they already belong to one:
    /// returns `false` then, and changes nothing. One step, so that two
    /// requests at once cannot both find the user free.
    async fn join_household(&self, user_id: Uuid, household_id: Uuid) -> ServerResult<bool>;
}

/// Signed-in sessions, keyed by the hash of their token: the plain token
/// is never stored.
#[async_trait]
pub trait SessionRepository: Send + Sync {
    async fn create(&self, token_hash: &str, session: &Session) -> ServerResult<()>;
    async fn find(&self, token_hash: &str) -> ServerResult<Option<Session>>;
    async fn touch(&self, token_hash: &str, now: i64) -> ServerResult<()>;
    async fn delete(&self, token_hash: &str) -> ServerResult<()>;
    /// Returns how many were deleted.
    async fn delete_for_user(&self, user_id: Uuid) -> ServerResult<u64>;
    /// Deletes sessions last used before `idle_cutoff` or created before
    /// `created_cutoff`. Returns how many.
    async fn purge(&self, idle_cutoff: i64, created_cutoff: i64) -> ServerResult<u64>;
}

#[async_trait]
pub trait HouseholdRepository: Send + Sync {
    async fn insert(&self, household: &Household) -> ServerResult<()>;
    /// Removes a household nobody belongs to.
    async fn remove(&self, id: Uuid) -> ServerResult<()>;
    async fn find_by_id(&self, id: Uuid) -> ServerResult<Option<Household>>;
    async fn find_by_invite_code(&self, code: &str) -> ServerResult<Option<Household>>;
}

/// A stored record with the server-assigned change number used as cursor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sequenced {
    pub seq: i64,
    pub record: SyncRecord,
}

/// What became of a batch of pushed records.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Stored {
    /// How many were stored.
    pub accepted: usize,
    /// For each one that was not: the version the household has.
    pub kept: Vec<SyncRecord>,
}

/// Where the change log stands.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LogState {
    /// Names this database; another one after a restore.
    pub generation: String,
    /// The highest change number given out.
    pub latest: i64,
}

#[async_trait]
pub trait RecordRepository: Send + Sync {
    /// Stores each record that wins over the stored version
    /// (`larder_server_domain::incoming_wins`), giving it a new, higher
    /// change number. All or nothing.
    async fn store_newer(&self, household_id: Uuid, records: &[SyncRecord])
    -> ServerResult<Stored>;
    /// Records with a change number above `cursor`, lowest first: at most
    /// `limit` of them and `max_bytes` of payload, but always one if there
    /// is one.
    async fn changed_since(
        &self,
        household_id: Uuid,
        cursor: i64,
        limit: usize,
        max_bytes: usize,
    ) -> ServerResult<Vec<Sequenced>>;
    async fn log_state(&self) -> ServerResult<LogState>;
}

#[async_trait]
pub trait PasswordHasher: Send + Sync {
    async fn hash(&self, password: &str) -> ServerResult<String>;
    async fn verify(&self, password: &str, hash: &str) -> ServerResult<bool>;
}

/// Session tokens: unguessable random strings, stored only as a hash.
pub trait SessionTokens: Send + Sync {
    fn generate(&self) -> String;
    fn hash(&self, token: &str) -> String;
}

/// Seconds since the Unix epoch.
pub trait Clock: Send + Sync {
    fn now(&self) -> i64;
}

/// Source of random ids (v4) and bytes. A port so tests are deterministic.
pub trait IdGenerator: Send + Sync {
    fn random(&self) -> Uuid;
    /// One byte from a cryptographically secure source.
    fn random_byte(&self) -> u8;
}
