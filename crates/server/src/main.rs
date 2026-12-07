use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use larder_server::config::Config;
use larder_server::{AppState, router, tls};
use larder_server_application::ServerError;
use larder_server_infrastructure::{Argon2Hasher, Db, display_fingerprint};

const USAGE: &str = "usage:
  larder-server                            run the server
  larder-server fingerprint                print the certificate fingerprint
  larder-server revoke-sessions <username> sign that account out of every device
  larder-server backup <file>              write a copy of the database to <file>
                                           (the server may be running)
  larder-server new-generation             after putting back a copy of the database
                                           file: make every phone sync from scratch
  larder-server reset-certificate          make a new certificate on next start
                                           (every phone must then sign in again)";

#[tokio::main]
async fn main() {
    if let Err(message) = run().await {
        eprintln!("larder-server: {message}");
        std::process::exit(1);
    }
}

async fn run() -> Result<(), String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    if let ["help" | "--help" | "-h"] = args.as_slice() {
        println!("{USAGE}");
        return Ok(());
    }
    let config = Config::from_env()?;
    // Only running the server makes a database. The other commands are
    // about one that exists: making an empty one for them would answer
    // with the fingerprint of a certificate no server uses.
    match args.as_slice() {
        [] => serve(config).await,
        ["fingerprint" | "new-generation" | "reset-certificate"]
        | ["backup" | "revoke-sessions", _] => {
            let db = existing(&config).await?;
            let result = on_database(&db, &args).await;
            // Like the server when it stops: nothing left beside the file.
            let _ = db.close().await;
            result
        }
        _ => Err(format!("unknown command\n{USAGE}")),
    }
}

/// A command about the database of a server, which may be running.
async fn on_database(db: &Db, args: &[&str]) -> Result<(), String> {
    match args {
        ["fingerprint"] => {
            let identity = db
                .stored_tls_identity()
                .await
                .map_err(|e| format!("{e:?}"))?
                .ok_or(
                    "this database has no certificate yet: one is made when the server starts",
                )?;
            let hex = identity.fingerprint().map_err(|e| format!("{e:?}"))?;
            println!("{}", display_fingerprint(&hex));
        }
        ["backup", file] => {
            db.backup_to(file).await.map_err(|e| match e {
                ServerError::Conflict(reason) => reason,
                other => format!("cannot write {file}: {other:?}"),
            })?;
            println!("backup written to {file}");
        }
        ["revoke-sessions", username] => {
            let state = AppState::new(db.clone(), Arc::new(Argon2Hasher::new()), false);
            let count = state
                .auth
                .revoke_sessions(username)
                .await
                .map_err(|e| e.to_string())?;
            println!("{username} signed out of {count} device(s)");
        }
        ["new-generation"] => {
            db.new_generation().await.map_err(|e| format!("{e:?}"))?;
            println!("every phone will sync from scratch the next time it connects");
        }
        ["reset-certificate"] => {
            db.reset_tls_identity()
                .await
                .map_err(|e| format!("{e:?}"))?;
            println!("a new certificate will be made on the next start");
        }
        _ => unreachable!("only called for the commands above"),
    }
    Ok(())
}

/// The database of the running server, for a command about it.
async fn existing(config: &Config) -> Result<Db, String> {
    if !Path::new(&config.database).exists() {
        return Err(format!(
            "there is no database at {}. Run this where the server runs, \
             or name its database with LARDER_DATABASE",
            config.database
        ));
    }
    Db::open(&config.database, false)
        .await
        .map_err(|e| format!("cannot open database {}: {e:?}", config.database))
}

/// The file holds the TLS private key and the password hashes.
#[cfg(unix)]
fn warn_if_readable_by_others(database: &str) {
    use std::os::unix::fs::PermissionsExt;
    if let Ok(metadata) = std::fs::metadata(database)
        && metadata.permissions().mode() & 0o077 != 0
    {
        eprintln!(
            "warning: {database} can be read by other users of this machine; \
             run: chmod 600 {database}*"
        );
    }
}

#[cfg(not(unix))]
fn warn_if_readable_by_others(_database: &str) {}

async fn serve(config: Config) -> Result<(), String> {
    let db = Db::open(&config.database, true)
        .await
        .map_err(|e| format!("cannot open database {}: {e:?}", config.database))?;
    warn_if_readable_by_others(&config.database);
    let identity = db
        .tls_identity()
        .await
        .map_err(|e| format!("cannot load the TLS certificate: {e:?}"))?;
    let fingerprint = display_fingerprint(&identity.fingerprint().map_err(|e| format!("{e:?}"))?);
    let state = AppState::new(
        db.clone(),
        Arc::new(Argon2Hasher::new()),
        config.allow_registration,
    );
    let purge = purge_sessions_hourly(state.clone());
    let listener = std::net::TcpListener::bind(&config.bind)
        .map_err(|e| format!("cannot listen on {}: {e}", config.bind))?;
    println!(
        "larder-server {} listening on https://{} (database: {}, registration {})",
        env!("CARGO_PKG_VERSION"),
        config.bind,
        config.database,
        if config.allow_registration {
            "open"
        } else {
            "closed"
        },
    );
    println!("certificate fingerprint (SHA-256): {fingerprint}");
    tls::serve(listener, &identity, router(state), shutdown_signal()).await?;
    // Everything into the database file before leaving: a backup made by
    // copying that file must be complete.
    purge.abort();
    db.close()
        .await
        .map_err(|e| format!("cannot close the database cleanly: {e:?}"))?;
    println!("larder-server stopped");
    Ok(())
}

/// Expired sessions are refused anyway; this only keeps the table small.
fn purge_sessions_hourly(state: AppState) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(60 * 60));
        loop {
            tick.tick().await;
            if let Err(e) = state.auth.purge_expired_sessions().await {
                eprintln!("cannot purge expired sessions: {e:?}");
            }
        }
    })
}

/// Ctrl-C, or SIGTERM as sent by `podman stop`, `docker stop` and systemd.
/// In a container the server is process 1, which the kernel does not stop on
/// SIGTERM unless the program handles it.
async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        use tokio::signal::unix::{SignalKind, signal};
        match signal(SignalKind::terminate()) {
            Ok(mut sigterm) => {
                sigterm.recv().await;
            }
            Err(_) => std::future::pending::<()>().await,
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! {
        () = ctrl_c => {}
        () = terminate => {}
    }
}
