use std::path::Path;
use std::str::FromStr;

use async_trait::async_trait;
use larder_server_application::error::{ServerError, ServerResult};
use larder_server_application::ports::{
    HouseholdRepository, LogState, RecordRepository, Sequenced, SessionRepository, Stored,
    UserRepository,
};
use larder_server_domain::session::Session;
use larder_server_domain::{Household, RecordKind, SyncRecord, User};
use sqlx::sqlite::{
    SqliteConnectOptions, SqliteJournalMode, SqlitePool, SqlitePoolOptions, SqliteRow,
};
use sqlx::{ConnectOptions, Row};
use uuid::Uuid;

use crate::tls::TlsIdentity;

fn internal(e: impl std::fmt::Display) -> ServerError {
    ServerError::Internal(e.to_string())
}

/// SQLite database of the server. Implements every repository.
#[derive(Clone)]
pub struct Db {
    pool: SqlitePool,
}

/// Creates an empty file only its owner can read, unless there is one.
/// SQLite gives its side files (`-wal`, `-shm`) the same permissions.
fn create_private(path: &str) -> ServerResult<()> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    match options.open(path) {
        Ok(_) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
        Err(e) => Err(internal(e)),
    }
}

const NEW_GENERATION: &str =
    "UPDATE meta SET value = lower(hex(randomblob(16))) WHERE key = 'generation'";

fn record_from(row: &SqliteRow) -> ServerResult<SyncRecord> {
    let kind: String = row.try_get("kind").map_err(internal)?;
    Ok(SyncRecord {
        kind: RecordKind::parse(&kind)
            .ok_or_else(|| internal(format!("unknown record kind {kind}")))?,
        id: uuid_col(row, "id")?,
        updated_at: row.try_get("updated_at").map_err(internal)?,
        deleted: row.try_get("deleted").map_err(internal)?,
        payload: row.try_get("payload").map_err(internal)?,
    })
}

impl Db {
    /// Opens the database file and applies migrations. With `create`, a
    /// missing file is made, readable by its owner only: it will hold the
    /// TLS private key, the password hashes and everyone's data. Without,
    /// a missing file is an error.
    pub async fn open(path: &str, create: bool) -> ServerResult<Self> {
        if create {
            create_private(path)?;
        }
        // The file name as it is, not spliced into a URL: a path may hold
        // `?`, `#` or `%`.
        let options = SqliteConnectOptions::new()
            .filename(path)
            .create_if_missing(false)
            .journal_mode(SqliteJournalMode::Wal)
            .foreign_keys(true);
        let pool = SqlitePoolOptions::new()
            .max_connections(8)
            .connect_with(options)
            .await
            .map_err(internal)?;
        Self::init(pool).await
    }

    /// A private in-memory database. For tests.
    pub async fn in_memory() -> ServerResult<Self> {
        let options = SqliteConnectOptions::from_str("sqlite::memory:")
            .map_err(internal)?
            .foreign_keys(true);
        // One connection: each in-memory connection is its own database.
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(options)
            .await
            .map_err(internal)?;
        Self::init(pool).await
    }

    async fn init(pool: SqlitePool) -> ServerResult<Self> {
        sqlx::migrate!("../../migrations")
            .run(&pool)
            .await
            .map_err(internal)?;
        Ok(Self { pool })
    }

    /// Writes everything into the database file itself and closes it.
    ///
    /// In WAL mode recent changes sit in a `-wal` file beside the database
    /// until they are folded in. A server that just exits can leave them
    /// there, and a copy of the database file alone then lacks them.
    pub async fn close(&self) -> ServerResult<()> {
        sqlx::query("PRAGMA wal_checkpoint(TRUNCATE)")
            .execute(&self.pool)
            .await
            .map_err(internal)?;
        self.pool.close().await;
        Ok(())
    }

    /// Writes a complete copy of the database to `file`, which must not
    /// exist. Safe while the server runs.
    pub async fn backup_to(&self, file: &str) -> ServerResult<()> {
        if Path::new(file).exists() {
            return Err(ServerError::Conflict(format!("{file} already exists")));
        }
        // VACUUM INTO accepts an empty file: made first, so that the copy
        // is never readable by others.
        create_private(file)?;
        sqlx::query("VACUUM INTO ?1")
            .bind(file)
            .execute(&self.pool)
            .await
            .map_err(internal)?;
        // The copy is another database from here on: a server started on
        // it must not be taken for this one by devices holding a cursor
        // into this one's later changes.
        let mut copy = SqliteConnectOptions::new()
            .filename(file)
            .connect()
            .await
            .map_err(internal)?;
        sqlx::query(NEW_GENERATION)
            .execute(&mut copy)
            .await
            .map_err(internal)?;
        sqlx::Connection::close(copy).await.map_err(internal)
    }

    /// Renames this database for the devices that sync with it: each one
    /// then forgets its cursor, takes everything again and sends everything
    /// it has. To run after putting back a copy of the database file made
    /// otherwise than with [`Db::backup_to`].
    pub async fn new_generation(&self) -> ServerResult<()> {
        sqlx::query(NEW_GENERATION)
            .execute(&self.pool)
            .await
            .map(|_| ())
            .map_err(internal)
    }

    /// The TLS certificate and key, if the server has made them yet.
    pub async fn stored_tls_identity(&self) -> ServerResult<Option<TlsIdentity>> {
        let stored: Vec<(String, String)> =
            sqlx::query_as("SELECT key, value FROM meta WHERE key IN ('tls_cert', 'tls_key')")
                .fetch_all(&self.pool)
                .await
                .map_err(internal)?;
        let find = |name: &str| {
            stored
                .iter()
                .find(|(k, _)| k == name)
                .map(|(_, v)| v.clone())
        };
        Ok(find("tls_cert")
            .zip(find("tls_key"))
            .map(|(cert_pem, key_pem)| TlsIdentity { cert_pem, key_pem }))
    }

    /// The server's TLS certificate and key, created on first use and kept
    /// in the database: a backup of the file keeps the identity that phones
    /// have pinned.
    pub async fn tls_identity(&self) -> ServerResult<TlsIdentity> {
        if let Some(identity) = self.stored_tls_identity().await? {
            return Ok(identity);
        }
        let mut tx = self
            .pool
            .begin_with("BEGIN IMMEDIATE")
            .await
            .map_err(internal)?;
        let identity = TlsIdentity::generate()?;
        for (key, value) in [
            ("tls_cert", &identity.cert_pem),
            ("tls_key", &identity.key_pem),
        ] {
            sqlx::query("INSERT OR REPLACE INTO meta(key, value) VALUES (?1, ?2)")
                .bind(key)
                .bind(value)
                .execute(&mut *tx)
                .await
                .map_err(internal)?;
        }
        tx.commit().await.map_err(internal)?;
        Ok(identity)
    }

    /// Forgets the TLS identity; a new one is made on the next start.
    pub async fn reset_tls_identity(&self) -> ServerResult<()> {
        sqlx::query("DELETE FROM meta WHERE key IN ('tls_cert', 'tls_key')")
            .execute(&self.pool)
            .await
            .map(|_| ())
            .map_err(internal)
    }
}

fn uuid_col(row: &SqliteRow, column: &str) -> ServerResult<Uuid> {
    let text: String = row.try_get(column).map_err(internal)?;
    text.parse().map_err(internal)
}

fn user(row: SqliteRow) -> ServerResult<User> {
    let household: Option<String> = row.try_get("household_id").map_err(internal)?;
    Ok(User {
        id: uuid_col(&row, "id")?,
        username: row.try_get("username").map_err(internal)?,
        password_hash: row.try_get("password_hash").map_err(internal)?,
        household_id: household.map(|h| h.parse().map_err(internal)).transpose()?,
    })
}

fn household(row: SqliteRow) -> ServerResult<Household> {
    Ok(Household {
        id: uuid_col(&row, "id")?,
        name: row.try_get("name").map_err(internal)?,
        invite_code: row.try_get("invite_code").map_err(internal)?,
    })
}

const USER_COLUMNS: &str = "SELECT id, username, password_hash, household_id FROM users";

#[async_trait]
impl UserRepository for Db {
    async fn find_by_username(&self, username: &str) -> ServerResult<Option<User>> {
        sqlx::query(&format!("{USER_COLUMNS} WHERE username = ?1"))
            .bind(username)
            .fetch_optional(&self.pool)
            .await
            .map_err(internal)?
            .map(user)
            .transpose()
    }

    async fn find_by_id(&self, id: Uuid) -> ServerResult<Option<User>> {
        sqlx::query(&format!("{USER_COLUMNS} WHERE id = ?1"))
            .bind(id.to_string())
            .fetch_optional(&self.pool)
            .await
            .map_err(internal)?
            .map(user)
            .transpose()
    }

    async fn insert(&self, user: &User) -> ServerResult<bool> {
        // ON CONFLICT DO NOTHING makes "is the name free?" and the insert
        // one atomic step.
        let result = sqlx::query(
            "INSERT INTO users(id, username, password_hash, household_id)
             VALUES (?1, ?2, ?3, ?4) ON CONFLICT(username) DO NOTHING",
        )
        .bind(user.id.to_string())
        .bind(&user.username)
        .bind(&user.password_hash)
        .bind(user.household_id.map(|h| h.to_string()))
        .execute(&self.pool)
        .await
        .map_err(internal)?;
        Ok(result.rows_affected() == 1)
    }

    async fn join_household(&self, user_id: Uuid, household_id: Uuid) -> ServerResult<bool> {
        // The condition makes "has none?" and the write one atomic step.
        sqlx::query("UPDATE users SET household_id = ?2 WHERE id = ?1 AND household_id IS NULL")
            .bind(user_id.to_string())
            .bind(household_id.to_string())
            .execute(&self.pool)
            .await
            .map(|result| result.rows_affected() == 1)
            .map_err(internal)
    }
}

#[async_trait]
impl HouseholdRepository for Db {
    async fn insert(&self, household: &Household) -> ServerResult<()> {
        sqlx::query("INSERT INTO households(id, name, invite_code) VALUES (?1, ?2, ?3)")
            .bind(household.id.to_string())
            .bind(&household.name)
            .bind(&household.invite_code)
            .execute(&self.pool)
            .await
            .map(|_| ())
            .map_err(internal)
    }

    async fn remove(&self, id: Uuid) -> ServerResult<()> {
        sqlx::query("DELETE FROM households WHERE id = ?1")
            .bind(id.to_string())
            .execute(&self.pool)
            .await
            .map(|_| ())
            .map_err(internal)
    }

    async fn find_by_id(&self, id: Uuid) -> ServerResult<Option<Household>> {
        sqlx::query("SELECT id, name, invite_code FROM households WHERE id = ?1")
            .bind(id.to_string())
            .fetch_optional(&self.pool)
            .await
            .map_err(internal)?
            .map(household)
            .transpose()
    }

    async fn find_by_invite_code(&self, code: &str) -> ServerResult<Option<Household>> {
        sqlx::query("SELECT id, name, invite_code FROM households WHERE invite_code = ?1")
            .bind(code)
            .fetch_optional(&self.pool)
            .await
            .map_err(internal)?
            .map(household)
            .transpose()
    }
}

#[async_trait]
impl RecordRepository for Db {
    async fn store_newer(
        &self,
        household_id: Uuid,
        records: &[SyncRecord],
    ) -> ServerResult<Stored> {
        // IMMEDIATE takes SQLite's write lock at once, which serialises
        // record writes: change numbers are handed out in commit order. A
        // transaction that began by reading would be refused when it came
        // to write, had any other connection written in between.
        let mut tx = self
            .pool
            .begin_with("BEGIN IMMEDIATE")
            .await
            .map_err(internal)?;
        let mut seq: i64 =
            sqlx::query_scalar("SELECT CAST(value AS INTEGER) FROM meta WHERE key = 'seq'")
                .fetch_one(&mut *tx)
                .await
                .map_err(internal)?;
        let household = household_id.to_string();
        let mut accepted = 0;
        let mut kept = Vec::new();
        for record in records {
            // The WHERE clause is `larder_server_domain::incoming_wins`
            // expressed in SQL, so the check and the write are one statement.
            // A test below keeps the two in agreement.
            let result = sqlx::query(
                "INSERT INTO records(household_id, kind, id, updated_at, deleted, payload, seq)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
                 ON CONFLICT(household_id, kind, id) DO UPDATE SET
                    updated_at = excluded.updated_at, deleted = excluded.deleted,
                    payload = excluded.payload, seq = excluded.seq
                 WHERE excluded.updated_at > records.updated_at",
            )
            .bind(&household)
            .bind(record.kind.as_str())
            .bind(record.id.to_string())
            .bind(record.updated_at)
            .bind(record.deleted)
            .bind(&record.payload)
            .bind(seq + 1)
            .execute(&mut *tx)
            .await
            .map_err(internal)?;
            if result.rows_affected() == 1 {
                seq += 1;
                accepted += 1;
                continue;
            }
            // Read under the same write lock: the version that won.
            let row = sqlx::query(
                "SELECT kind, id, updated_at, deleted, payload FROM records
                 WHERE household_id = ?1 AND kind = ?2 AND id = ?3",
            )
            .bind(&household)
            .bind(record.kind.as_str())
            .bind(record.id.to_string())
            .fetch_one(&mut *tx)
            .await
            .map_err(internal)?;
            kept.push(record_from(&row)?);
        }
        sqlx::query("UPDATE meta SET value = ?1 WHERE key = 'seq'")
            .bind(seq.to_string())
            .execute(&mut *tx)
            .await
            .map_err(internal)?;
        tx.commit().await.map_err(internal)?;
        Ok(Stored { accepted, kept })
    }

    async fn log_state(&self) -> ServerResult<LogState> {
        let (generation, latest): (String, i64) = sqlx::query_as(
            "SELECT (SELECT value FROM meta WHERE key = 'generation'),
                    (SELECT CAST(value AS INTEGER) FROM meta WHERE key = 'seq')",
        )
        .fetch_one(&self.pool)
        .await
        .map_err(internal)?;
        Ok(LogState { generation, latest })
    }

    async fn changed_since(
        &self,
        household_id: Uuid,
        cursor: i64,
        limit: usize,
        max_bytes: usize,
    ) -> ServerResult<Vec<Sequenced>> {
        // `before` is the payload of the records ahead of each one: a
        // record is returned while less than the budget precedes it, so
        // the first one always is.
        let rows = sqlx::query(
            "SELECT kind, id, updated_at, deleted, payload, seq FROM (
                SELECT *, SUM(length(CAST(payload AS BLOB))) OVER (ORDER BY seq)
                          - length(CAST(payload AS BLOB)) AS before
                FROM (SELECT * FROM records
                      WHERE household_id = ?1 AND seq > ?2 ORDER BY seq LIMIT ?3))
             WHERE before < ?4 ORDER BY seq",
        )
        .bind(household_id.to_string())
        .bind(cursor)
        .bind(i64::try_from(limit).unwrap_or(i64::MAX))
        .bind(i64::try_from(max_bytes).unwrap_or(i64::MAX))
        .fetch_all(&self.pool)
        .await
        .map_err(internal)?;
        rows.iter()
            .map(|row| {
                Ok(Sequenced {
                    seq: row.try_get("seq").map_err(internal)?,
                    record: record_from(row)?,
                })
            })
            .collect()
    }
}

#[async_trait]
impl SessionRepository for Db {
    async fn create(&self, token_hash: &str, session: &Session) -> ServerResult<()> {
        sqlx::query(
            "INSERT INTO sessions(token_hash, user_id, created_at, last_used_at)
             VALUES (?1, ?2, ?3, ?4)",
        )
        .bind(token_hash)
        .bind(session.user_id.to_string())
        .bind(session.created_at)
        .bind(session.last_used_at)
        .execute(&self.pool)
        .await
        .map(|_| ())
        .map_err(internal)
    }

    async fn find(&self, token_hash: &str) -> ServerResult<Option<Session>> {
        sqlx::query("SELECT user_id, created_at, last_used_at FROM sessions WHERE token_hash = ?1")
            .bind(token_hash)
            .fetch_optional(&self.pool)
            .await
            .map_err(internal)?
            .map(|row| {
                Ok(Session {
                    user_id: uuid_col(&row, "user_id")?,
                    created_at: row.try_get("created_at").map_err(internal)?,
                    last_used_at: row.try_get("last_used_at").map_err(internal)?,
                })
            })
            .transpose()
    }

    async fn touch(&self, token_hash: &str, now: i64) -> ServerResult<()> {
        sqlx::query("UPDATE sessions SET last_used_at = ?2 WHERE token_hash = ?1")
            .bind(token_hash)
            .bind(now)
            .execute(&self.pool)
            .await
            .map(|_| ())
            .map_err(internal)
    }

    async fn delete(&self, token_hash: &str) -> ServerResult<()> {
        sqlx::query("DELETE FROM sessions WHERE token_hash = ?1")
            .bind(token_hash)
            .execute(&self.pool)
            .await
            .map(|_| ())
            .map_err(internal)
    }

    async fn delete_for_user(&self, user_id: Uuid) -> ServerResult<u64> {
        sqlx::query("DELETE FROM sessions WHERE user_id = ?1")
            .bind(user_id.to_string())
            .execute(&self.pool)
            .await
            .map(|r| r.rows_affected())
            .map_err(internal)
    }

    async fn purge(&self, idle_cutoff: i64, created_cutoff: i64) -> ServerResult<u64> {
        sqlx::query("DELETE FROM sessions WHERE last_used_at <= ?1 OR created_at <= ?2")
            .bind(idle_cutoff)
            .bind(created_cutoff)
            .execute(&self.pool)
            .await
            .map(|r| r.rows_affected())
            .map_err(internal)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use larder_server_domain::incoming_wins;

    async fn db() -> Db {
        Db::in_memory().await.unwrap()
    }

    fn a_user(name: &str) -> User {
        User {
            id: Uuid::new_v4(),
            username: name.into(),
            password_hash: "hash".into(),
            household_id: None,
        }
    }

    async fn a_household(db: &Db, code: &str) -> Household {
        let h = Household {
            id: Uuid::new_v4(),
            name: "Home".into(),
            invite_code: code.into(),
        };
        HouseholdRepository::insert(db, &h).await.unwrap();
        h
    }

    fn record(id: u128, updated_at: i64) -> SyncRecord {
        SyncRecord {
            kind: RecordKind::ShoppingItem,
            id: Uuid::from_u128(id),
            updated_at,
            deleted: false,
            payload: format!("v{updated_at}"),
        }
    }

    #[tokio::test]
    async fn user_round_trips_by_name_and_id() {
        let db = db().await;
        let ana = a_user("ana");
        assert!(UserRepository::insert(&db, &ana).await.unwrap());
        assert_eq!(db.find_by_username("ana").await.unwrap(), Some(ana.clone()));
        assert_eq!(
            UserRepository::find_by_id(&db, ana.id).await.unwrap(),
            Some(ana)
        );
        assert_eq!(db.find_by_username("bob").await.unwrap(), None);
    }

    #[tokio::test]
    async fn duplicate_username_is_refused_without_error() {
        let db = db().await;
        assert!(UserRepository::insert(&db, &a_user("ana")).await.unwrap());
        assert!(!UserRepository::insert(&db, &a_user("ana")).await.unwrap());
    }

    #[tokio::test]
    async fn household_round_trips_and_membership_is_stored() {
        let db = db().await;
        let home = a_household(&db, "CODE").await;
        assert_eq!(
            HouseholdRepository::find_by_id(&db, home.id).await.unwrap(),
            Some(home.clone())
        );
        assert_eq!(
            db.find_by_invite_code("CODE").await.unwrap(),
            Some(home.clone())
        );
        assert_eq!(db.find_by_invite_code("NOPE").await.unwrap(), None);
        let ana = a_user("ana");
        UserRepository::insert(&db, &ana).await.unwrap();
        assert!(db.join_household(ana.id, home.id).await.unwrap());
        // Already a member of one: refused, and nothing moves.
        let other = a_household(&db, "OTHER").await;
        assert!(!db.join_household(ana.id, other.id).await.unwrap());
        let reloaded = UserRepository::find_by_id(&db, ana.id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(reloaded.household_id, Some(home.id));
        db.remove(other.id).await.unwrap();
        assert_eq!(db.find_by_invite_code("OTHER").await.unwrap(), None);
    }

    #[tokio::test]
    async fn records_are_stored_and_returned_in_change_order() {
        let db = db().await;
        let home = a_household(&db, "A").await;
        assert_eq!(
            db.store_newer(home.id, &[record(1, 10), record(2, 5)])
                .await
                .unwrap()
                .accepted,
            2
        );
        let changes = db.changed_since(home.id, 0, 100, usize::MAX).await.unwrap();
        assert_eq!(
            changes,
            [
                Sequenced {
                    seq: 1,
                    record: record(1, 10)
                },
                Sequenced {
                    seq: 2,
                    record: record(2, 5)
                },
            ]
        );
        assert_eq!(
            db.changed_since(home.id, 1, 100, usize::MAX)
                .await
                .unwrap()
                .len(),
            1
        );
        assert_eq!(
            db.changed_since(home.id, 0, 1, usize::MAX)
                .await
                .unwrap()
                .len(),
            1
        );
    }

    #[tokio::test]
    async fn a_refused_record_returns_the_stored_version() {
        let db = db().await;
        let home = a_household(&db, "A").await;
        db.store_newer(home.id, &[record(1, 10)]).await.unwrap();
        let stored = db
            .store_newer(home.id, &[record(1, 9), record(2, 3)])
            .await
            .unwrap();
        assert_eq!(stored.accepted, 1);
        assert_eq!(stored.kept, [record(1, 10)]);
    }

    #[tokio::test]
    async fn a_pull_page_stops_at_the_byte_budget_but_never_returns_nothing() {
        let db = db().await;
        let home = a_household(&db, "A").await;
        let other = a_household(&db, "B").await;
        let big = |id| SyncRecord {
            payload: "é".repeat(50), // 100 bytes
            ..record(id, 10)
        };
        db.store_newer(other.id, &[big(9)]).await.unwrap();
        db.store_newer(home.id, &[big(1), big(2), big(3)])
            .await
            .unwrap();
        let seqs = |budget| {
            let db = db.clone();
            async move {
                db.changed_since(home.id, 0, 100, budget)
                    .await
                    .unwrap()
                    .iter()
                    .map(|s| s.seq)
                    .collect::<Vec<_>>()
            }
        };
        assert_eq!(seqs(1).await, [2]);
        assert_eq!(seqs(100).await, [2]);
        assert_eq!(seqs(101).await, [2, 3]);
        assert_eq!(seqs(250).await, [2, 3, 4]);
        // The budget counts from the cursor, not from the start.
        let rest = db.changed_since(home.id, 3, 100, 1).await.unwrap();
        assert_eq!(rest.len(), 1);
        assert_eq!(rest[0].seq, 4);
    }

    #[tokio::test]
    async fn the_log_state_follows_the_counter_and_the_generation_can_be_renewed() {
        let db = db().await;
        let home = a_household(&db, "A").await;
        let before = db.log_state().await.unwrap();
        assert_eq!(before.latest, 0);
        assert_eq!(before.generation.len(), 32);
        db.store_newer(home.id, &[record(1, 10), record(2, 10)])
            .await
            .unwrap();
        db.new_generation().await.unwrap();
        let after = db.log_state().await.unwrap();
        assert_eq!(after.latest, 2);
        assert_ne!(after.generation, before.generation);
    }

    #[tokio::test]
    async fn sql_conflict_rule_agrees_with_the_domain_rule() {
        for (stored, incoming) in [(10, 9), (10, 10), (10, 11)] {
            let db = db().await;
            let home = a_household(&db, "A").await;
            db.store_newer(home.id, &[record(1, stored)]).await.unwrap();
            let accepted = db
                .store_newer(home.id, &[record(1, incoming)])
                .await
                .unwrap();
            assert_eq!(
                accepted.accepted == 1,
                incoming_wins(Some(stored), incoming),
                "stored {stored}, incoming {incoming}"
            );
            let kept = db.changed_since(home.id, 0, 10, usize::MAX).await.unwrap();
            assert_eq!(kept.len(), 1);
            assert_eq!(kept[0].record.updated_at, stored.max(incoming));
        }
    }

    #[tokio::test]
    async fn replaced_record_gets_a_higher_change_number() {
        let db = db().await;
        let home = a_household(&db, "A").await;
        db.store_newer(home.id, &[record(1, 10), record(2, 10)])
            .await
            .unwrap();
        db.store_newer(home.id, &[record(1, 20)]).await.unwrap();
        let changes = db.changed_since(home.id, 2, 10, usize::MAX).await.unwrap();
        assert_eq!(
            changes,
            [Sequenced {
                seq: 3,
                record: record(1, 20)
            }]
        );
    }

    #[tokio::test]
    async fn households_do_not_see_each_other() {
        let db = db().await;
        let a = a_household(&db, "A").await;
        let b = a_household(&db, "B").await;
        db.store_newer(a.id, &[record(1, 10)]).await.unwrap();
        db.store_newer(b.id, &[record(1, 3)]).await.unwrap();
        assert_eq!(
            db.changed_since(a.id, 0, 10, usize::MAX).await.unwrap()[0].record,
            record(1, 10)
        );
        assert_eq!(
            db.changed_since(b.id, 0, 10, usize::MAX).await.unwrap()[0].record,
            record(1, 3)
        );
    }

    #[tokio::test]
    async fn same_id_of_different_kinds_are_different_records() {
        let db = db().await;
        let home = a_household(&db, "A").await;
        let mut recipe = record(1, 10);
        recipe.kind = RecordKind::Recipe;
        assert_eq!(
            db.store_newer(home.id, &[record(1, 10), recipe])
                .await
                .unwrap()
                .accepted,
            2
        );
    }

    #[tokio::test]
    async fn tls_identity_is_created_once_and_can_be_reset() {
        let db = db().await;
        let first = db.tls_identity().await.unwrap();
        assert_eq!(db.tls_identity().await.unwrap(), first);
        db.reset_tls_identity().await.unwrap();
        assert_ne!(db.tls_identity().await.unwrap(), first);
    }

    fn session(user: &User, created_at: i64, last_used_at: i64) -> Session {
        Session {
            user_id: user.id,
            created_at,
            last_used_at,
        }
    }

    #[tokio::test]
    async fn sessions_are_stored_touched_and_deleted() {
        let db = db().await;
        let ana = a_user("ana");
        let bob = a_user("bob");
        UserRepository::insert(&db, &ana).await.unwrap();
        UserRepository::insert(&db, &bob).await.unwrap();
        db.create("h1", &session(&ana, 10, 10)).await.unwrap();
        db.create("h2", &session(&ana, 20, 20)).await.unwrap();
        db.create("h3", &session(&bob, 30, 30)).await.unwrap();

        assert_eq!(db.find("h1").await.unwrap(), Some(session(&ana, 10, 10)));
        assert_eq!(db.find("nope").await.unwrap(), None);
        db.touch("h1", 99).await.unwrap();
        assert_eq!(db.find("h1").await.unwrap(), Some(session(&ana, 10, 99)));

        db.delete("h1").await.unwrap();
        assert_eq!(db.find("h1").await.unwrap(), None);
        assert_eq!(db.delete_for_user(ana.id).await.unwrap(), 1);
        assert!(db.find("h3").await.unwrap().is_some());
    }

    #[tokio::test]
    async fn purge_uses_both_cutoffs() {
        let db = db().await;
        let ana = a_user("ana");
        UserRepository::insert(&db, &ana).await.unwrap();
        db.create("idle", &session(&ana, 50, 5)).await.unwrap();
        db.create("old", &session(&ana, 1, 60)).await.unwrap();
        db.create("fine", &session(&ana, 50, 60)).await.unwrap();
        assert_eq!(db.purge(5, 1).await.unwrap(), 2);
        assert!(db.find("fine").await.unwrap().is_some());
    }

    #[tokio::test]
    async fn data_survives_reopening_the_file() {
        let dir = std::env::temp_dir().join(format!("larder-server-test-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("server.db");
        let path = path.to_str().unwrap();
        let ana = a_user("ana");
        let identity = {
            let db = Db::open(path, true).await.unwrap();
            UserRepository::insert(&db, &ana).await.unwrap();
            db.tls_identity().await.unwrap()
        };
        let db = Db::open(path, false).await.unwrap();
        assert_eq!(db.find_by_username("ana").await.unwrap(), Some(ana));
        assert_eq!(db.tls_identity().await.unwrap(), identity);
        drop(db);
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// A directory of its own for a database file.
    fn temp_dir() -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("larder-server-test-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[tokio::test]
    async fn a_missing_file_is_only_created_when_asked() {
        let dir = temp_dir();
        let path = dir.join("server.db");
        assert!(Db::open(path.to_str().unwrap(), false).await.is_err());
        assert!(!path.exists());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn the_database_and_its_side_files_are_private() {
        use std::os::unix::fs::PermissionsExt;
        let dir = temp_dir();
        let path = dir.join("server.db");
        let db = Db::open(path.to_str().unwrap(), true).await.unwrap();
        UserRepository::insert(&db, &a_user("ana")).await.unwrap();
        for file in std::fs::read_dir(&dir).unwrap() {
            let file = file.unwrap();
            let mode = file.metadata().unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "{:?}", file.file_name());
        }
        drop(db);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn closing_leaves_everything_in_the_database_file() {
        let dir = temp_dir();
        let path = dir.join("server.db");
        let ana = a_user("ana");
        let db = Db::open(path.to_str().unwrap(), true).await.unwrap();
        UserRepository::insert(&db, &ana).await.unwrap();
        db.close().await.unwrap();
        // What the documented backup does: copy the one file.
        let copy = dir.join("copy.db");
        std::fs::copy(&path, &copy).unwrap();
        let restored = Db::open(copy.to_str().unwrap(), false).await.unwrap();
        assert_eq!(restored.find_by_username("ana").await.unwrap(), Some(ana));
        drop(restored);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn a_backup_of_a_running_database_holds_its_data() {
        let dir = temp_dir();
        let ana = a_user("ana");
        let db = Db::open(dir.join("server.db").to_str().unwrap(), true)
            .await
            .unwrap();
        UserRepository::insert(&db, &ana).await.unwrap();
        let backup = dir.join("backup.db");
        db.backup_to(backup.to_str().unwrap()).await.unwrap();
        // An existing file is never written over.
        assert!(db.backup_to(backup.to_str().unwrap()).await.is_err());
        let restored = Db::open(backup.to_str().unwrap(), false).await.unwrap();
        assert_eq!(restored.find_by_username("ana").await.unwrap(), Some(ana));
        // A server started on the copy is another database to the phones.
        assert_ne!(
            restored.log_state().await.unwrap().generation,
            db.log_state().await.unwrap().generation
        );
        drop((db, restored));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn pushes_and_other_writes_at_once_all_succeed() {
        let dir = temp_dir();
        let db = Db::open(dir.join("server.db").to_str().unwrap(), true)
            .await
            .unwrap();
        let home = a_household(&db, "CODE").await;
        let ana = a_user("ana");
        UserRepository::insert(&db, &ana).await.unwrap();
        let mut writes = tokio::task::JoinSet::new();
        for n in 0..40u128 {
            let (db, household, user) = (db.clone(), home.id, ana.id);
            writes.spawn(async move {
                let session = Session {
                    user_id: user,
                    created_at: 0,
                    last_used_at: 0,
                };
                db.create(&format!("token{n}"), &session).await?;
                db.store_newer(household, &[record(n + 1, 10)]).await
            });
        }
        let stored: Vec<_> = writes.join_all().await;
        assert!(
            stored
                .iter()
                .all(|s| s.as_ref().is_ok_and(|s| s.accepted == 1)),
            "{stored:?}"
        );
        // Forty changes, forty distinct numbers in a row.
        let seqs: Vec<i64> = db
            .changed_since(home.id, 0, 100, usize::MAX)
            .await
            .unwrap()
            .into_iter()
            .map(|change| change.seq)
            .collect();
        assert_eq!(seqs, (1..=40).collect::<Vec<i64>>());
        drop(db);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn a_change_number_is_never_given_twice() {
        let db = db().await;
        let home = a_household(&db, "CODE").await;
        db.store_newer(home.id, &[record(1, 10), record(2, 10)])
            .await
            .unwrap();
        // The record holding the highest number goes away, as a purge of
        // old tombstones would make it.
        sqlx::query("DELETE FROM records WHERE seq = 2")
            .execute(&db.pool)
            .await
            .unwrap();
        db.store_newer(home.id, &[record(3, 10)]).await.unwrap();
        let last = db.changed_since(home.id, 1, 10, usize::MAX).await.unwrap();
        assert_eq!(last[0].seq, 3);
    }
}
