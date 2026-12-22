//! Versioned, bounded HuntProxy project bundles.

use crate::config::{create_private_dir, write_private_file, Config};
use crate::domain::*;
use crate::storage::{
    decode_project_settings, migrate, reconcile_project_usage_conn, schema_version, Db,
};
use rusqlite::params;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use std::ops::Deref;
use std::path::{Component, Path, PathBuf};

pub const BUNDLE_FORMAT: &str = "huntproxy-project";
pub const BUNDLE_VERSION: u32 = 2;
const MAX_BUNDLE_COMPRESSED: u64 = 4 * 1024 * 1024 * 1024;
pub const MAX_BUNDLE_UPLOAD_BYTES: u64 = MAX_BUNDLE_COMPRESSED;
const MAX_BUNDLE_EXPANDED: u64 = 8 * 1024 * 1024 * 1024;
const MAX_BUNDLE_ENTRIES: usize = 200_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecretMode {
    Sanitized,
    Full,
}

#[derive(Debug, Clone)]
pub struct BundleExportOptions {
    pub secrets: SecretMode,
    pub include_chromium_profile: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BundleManifest {
    pub format: String,
    pub version: u32,
    pub archive_id: String,
    pub created_at: String,
    pub producer_version: String,
    pub source_schema: i32,
    pub secrets: String,
    pub chromium_profile: bool,
    pub database_sha256: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct BundleImportResult {
    pub project: Project,
    pub secrets_included: bool,
    pub browser_state_imported: bool,
    pub chromium_profile_imported: bool,
}

impl Db {
    pub async fn export_bundle(
        &self,
        config: &Config,
        project_id: ProjectId,
        destination: PathBuf,
        options: BundleExportOptions,
    ) -> DomainResult<PathBuf> {
        self.get_project(project_id).await?;
        if options.include_chromium_profile && options.secrets != SecretMode::Full {
            return Err(DomainError::invalid(
                "Chromium profile export requires include_secrets",
            ));
        }
        let staging = private_staging(&config.runtime_dir, "bundle-export")?;
        let profiles_root = config.browser_profiles_dir();
        let snapshot = staging.join("project.sqlite3");
        let secrets = options.secrets;
        let snapshot_for_copy = snapshot.clone();
        let schema = self
            .with_conn(move |conn| copy_project_snapshot(conn, &snapshot_for_copy, project_id))
            .await?;
        tokio::task::spawn_blocking(move || {
            let result = (|| {
                sanitize_snapshot(&snapshot, secrets)?;
                let database_sha256 = sha256_file(&snapshot)?;
                let manifest = BundleManifest {
                    format: BUNDLE_FORMAT.into(),
                    version: BUNDLE_VERSION,
                    archive_id: uuid::Uuid::new_v4().to_string(),
                    created_at: crate::storage::now_rfc3339(),
                    producer_version: env!("CARGO_PKG_VERSION").into(),
                    source_schema: schema,
                    secrets: match secrets {
                        SecretMode::Sanitized => "sanitized",
                        SecretMode::Full => "full",
                    }
                    .into(),
                    chromium_profile: options.include_chromium_profile,
                    database_sha256,
                };
                write_private_file(
                    &staging.join("manifest.json"),
                    &serde_json::to_vec_pretty(&manifest).map_err(storage_error)?,
                )?;
                let source_profile = profiles_root
                    .join("projects")
                    .join(project_id.get().to_string());
                if secrets == SecretMode::Full {
                    let state = source_profile.join("state.json");
                    if state.is_file() {
                        let target = staging.join("browser/state.json");
                        if let Some(parent) = target.parent() {
                            create_private_dir(parent)?;
                        }
                        std::fs::copy(&state, &target).map_err(|error| {
                            storage_error(format!("copy browser state: {error}"))
                        })?;
                    }
                    let named_profiles = source_profile.join("profiles");
                    if named_profiles.is_dir() {
                        copy_tree_safe(&named_profiles, &staging.join("browser/profiles"))?;
                    }
                    if options.include_chromium_profile {
                        let chromium = source_profile.join("chromium");
                        if chromium.is_dir() {
                            copy_tree_safe(&chromium, &staging.join("browser/chromium"))?;
                        }
                    }
                }
                if let Some(parent) = destination.parent() {
                    create_private_dir(parent)?;
                }
                let temporary = temporary_bundle_path(&destination)?;
                let _temporary_guard = RemoveFileOnDrop(temporary.clone());
                let mut options = std::fs::OpenOptions::new();
                options.create_new(true).write(true);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::OpenOptionsExt;
                    options.mode(0o600);
                }
                let output = options
                    .open(&temporary)
                    .map_err(|error| storage_error(format!("create bundle: {error}")))?;
                let encoder = zstd::Encoder::new(output, 3).map_err(storage_error)?;
                let mut tar = tar::Builder::new(encoder);
                tar.append_path_with_name(staging.join("manifest.json"), "manifest.json")
                    .map_err(storage_error)?;
                tar.append_path_with_name(&snapshot, "project.sqlite3")
                    .map_err(storage_error)?;
                let browser = staging.join("browser");
                if browser.is_dir() {
                    tar.append_dir_all("browser", &browser)
                        .map_err(storage_error)?;
                }
                let encoder = tar.into_inner().map_err(storage_error)?;
                let mut output = encoder.finish().map_err(storage_error)?;
                output.flush().map_err(storage_error)?;
                output.sync_all().map_err(storage_error)?;
                secure_file(&temporary)?;
                std::fs::rename(&temporary, &destination)
                    .map_err(|error| storage_error(format!("commit bundle: {error}")))?;
                Ok(destination)
            })();
            result
        })
        .await
        .map_err(|error| storage_error(format!("bundle export task: {error}")))?
    }

    pub async fn import_bundle(
        &self,
        config: &Config,
        source: PathBuf,
        name_override: Option<String>,
    ) -> DomainResult<BundleImportResult> {
        let metadata = std::fs::metadata(&source)
            .map_err(|error| DomainError::invalid(format!("read bundle: {error}")))?;
        if metadata.len() > MAX_BUNDLE_COMPRESSED {
            return Err(DomainError::invalid(
                "bundle exceeds 4 GiB compressed limit",
            ));
        }
        let staging = private_staging(&config.runtime_dir, "bundle-import")?;
        let extracted = staging.to_path_buf();
        tokio::task::spawn_blocking(move || extract_bundle(&source, &extracted))
            .await
            .map_err(|error| storage_error(format!("bundle extraction task: {error}")))??;
        let manifest: BundleManifest = serde_json::from_slice(
            &std::fs::read(staging.join("manifest.json")).map_err(storage_error)?,
        )
        .map_err(|error| DomainError::invalid(format!("invalid bundle manifest: {error}")))?;
        if manifest.format != BUNDLE_FORMAT || manifest.version != BUNDLE_VERSION {
            return Err(DomainError::invalid("unsupported HuntProxy bundle"));
        }
        let archive_db = staging.join("project.sqlite3");
        if sha256_file(&archive_db)? != manifest.database_sha256 {
            return Err(DomainError::invalid("bundle database checksum mismatch"));
        }
        let current_schema = self.schema_version().await?;
        prepare_archive_database(&archive_db, manifest.source_schema, current_schema)?;
        let secrets_included = match manifest.secrets.as_str() {
            "full" => true,
            "sanitized" => false,
            _ => return Err(DomainError::invalid("invalid bundle secrets mode")),
        };
        let source_browser = staging.join("browser");
        if !secrets_included && source_browser.is_dir() {
            return Err(DomainError::invalid(
                "sanitized bundle must not contain browser state",
            ));
        }
        if manifest.chromium_profile && !secrets_included {
            return Err(DomainError::invalid(
                "sanitized bundle cannot include a Chromium profile",
            ));
        }
        let archive_db_for_import = archive_db.clone();
        let name_override_for_import = name_override.clone();
        let project = self
            .with_conn(move |conn| {
                import_snapshot(conn, &archive_db_for_import, name_override_for_import)
            })
            .await?;
        let target_browser = config
            .browser_profiles_dir()
            .join("projects")
            .join(project.id.get().to_string());
        let browser_state_imported =
            source_browser.join("state.json").is_file() || source_browser.join("profiles").is_dir();
        let chromium_profile_imported = source_browser.join("chromium").is_dir();
        if source_browser.is_dir() {
            if let Err(error) = copy_tree_safe(&source_browser, &target_browser) {
                let _ = std::fs::remove_dir_all(&target_browser);
                return match self.delete_project(project.id).await {
                    Ok(()) => Err(error),
                    Err(cleanup_error) => Err(storage_error(format!(
                        "import browser state failed: {error}; project cleanup failed: {cleanup_error}"
                    ))),
                };
            }
        }
        Ok(BundleImportResult {
            project,
            secrets_included,
            browser_state_imported,
            chromium_profile_imported,
        })
    }
}

// Only the attached staging database is written while the source is read.
/// Tables copied by `project_id` into an export snapshot. Every table with a
/// `project_id` column must be listed here; a test enforces this.
const SCOPED_TABLES: &[&str] = &[
    "capture_sessions",
    "exchanges",
    "message_header_rows",
    "annotations",
    "labels",
    "exchange_labels",
    "reply_workspaces",
    "reply_tabs",
    "fuzz_jobs",
    "browser_sessions",
    "browser_actions",
    "audit_events",
    "project_seq",
    "project_cookies",
    "findings",
    "javascript_provenance",
    "project_usage",
    "project_body_refs",
    "websocket_connections",
    "websocket_messages",
    "request_rules",
    "exchange_request_rules",
    "ip_rotation_profiles",
    "named_cookie_profiles",
    "project_upstream_proxies",
];

fn copy_project_snapshot(
    conn: &rusqlite::Connection,
    path: &Path,
    project_id: ProjectId,
) -> DomainResult<i32> {
    let target = rusqlite::Connection::open(path).map_err(storage_error)?;
    let target_schema = migrate(&target)?;
    drop(target);
    secure_file(path)?;
    conn.execute(
        "ATTACH DATABASE ?1 AS hp_export",
        params![path.to_string_lossy()],
    )
    .map_err(storage_error)?;
    let result = (|| {
        // Preserve references exactly, including nullable historical references.
        conn.pragma_update(None, "foreign_keys", false)
            .map_err(storage_error)?;
        let tx = conn.unchecked_transaction().map_err(storage_error)?;
        let source_schema = schema_version(&tx)?;
        if source_schema != target_schema {
            return Err(storage_error("source and export schema versions differ"));
        }
        let count = tx
            .execute(
                "INSERT INTO hp_export.projects SELECT * FROM main.projects WHERE id=?1",
                params![project_id.get()],
            )
            .map_err(storage_error)?;
        if count != 1 {
            return Err(DomainError::invalid("project no longer exists"));
        }
        for table in SCOPED_TABLES {
            let sql = format!(
                "INSERT INTO hp_export.{table} SELECT * FROM main.{table} WHERE project_id=?1"
            );
            tx.execute(&sql, params![project_id.get()])
                .map_err(storage_error)?;
        }
        for (table, predicate) in [
            ("reply_revisions", "tab_id IN (SELECT id FROM main.reply_tabs WHERE project_id=?1)"),
            ("fuzz_cases", "job_id IN (SELECT id FROM main.fuzz_jobs WHERE project_id=?1)"),
            ("ip_rotation_gateways", "profile_id IN (SELECT id FROM main.ip_rotation_profiles WHERE project_id=?1)"),
            ("bodies", "id IN (SELECT request_body_id FROM main.exchanges WHERE project_id=?1 AND request_body_id IS NOT NULL UNION SELECT response_body_id FROM main.exchanges WHERE project_id=?1 AND response_body_id IS NOT NULL)"),
            ("header_names", "id IN (SELECT name_id FROM main.message_header_rows WHERE project_id=?1)"),
            ("header_values", "id IN (SELECT value_id FROM main.message_header_rows WHERE project_id=?1)"),
        ] {
            let sql = format!("INSERT INTO hp_export.{table} SELECT * FROM main.{table} WHERE {predicate}");
            tx.execute(&sql, params![project_id.get()]).map_err(storage_error)?;
        }
        tx.execute("INSERT INTO hp_export.search_fts(rowid,project_id,exchange_id,title,preview,labels) SELECT rowid,project_id,exchange_id,title,preview,labels FROM main.search_fts WHERE project_id=?1 OR project_id IS NULL", params![project_id.get()]).map_err(storage_error)?;
        // The previous pruning path left AUTOINCREMENT sequences unchanged.
        tx.execute_batch("DELETE FROM hp_export.sqlite_sequence; INSERT INTO hp_export.sqlite_sequence SELECT * FROM main.sqlite_sequence;").map_err(storage_error)?;
        tx.commit().map_err(storage_error)?;
        Ok(source_schema)
    })();
    let restore = conn
        .pragma_update(None, "foreign_keys", true)
        .map_err(storage_error);
    let detach = conn
        .execute_batch("DETACH DATABASE hp_export")
        .map_err(storage_error);
    restore?;
    detach?;
    result
}

fn sanitize_snapshot(path: &Path, secrets: SecretMode) -> DomainResult<()> {
    let conn = rusqlite::Connection::open(path).map_err(storage_error)?;
    conn.pragma_update(None, "foreign_keys", true)
        .map_err(storage_error)?;
    let tx = conn.unchecked_transaction().map_err(storage_error)?;
    if secrets == SecretMode::Sanitized {
        let names = crate::policy::SENSITIVE_HEADERS
            .iter()
            .map(|_| "?")
            .collect::<Vec<_>>()
            .join(",");
        let sql = format!(
            "DELETE FROM message_header_rows WHERE name_id IN
             (SELECT id FROM header_names WHERE lower(name) IN ({names}))"
        );
        tx.execute(
            &sql,
            rusqlite::params_from_iter(crate::policy::SENSITIVE_HEADERS.iter()),
        )
        .map_err(storage_error)?;
        // The removed headers' values, such as cookies and tokens, go too.
        crate::storage::delete_unused_header_values(&tx).map_err(storage_error)?;
        tx.execute("DELETE FROM project_cookies", [])
            .map_err(storage_error)?;
        tx.execute("DELETE FROM named_cookie_profiles", [])
            .map_err(storage_error)?;
        tx.execute("DELETE FROM project_upstream_proxies", [])
            .map_err(storage_error)?;
        tx.execute("DELETE FROM ip_rotation_profiles", [])
            .map_err(storage_error)?;
        tx.execute("DELETE FROM capture_sessions", [])
            .map_err(storage_error)?;
        tx.execute("DELETE FROM reply_revisions", [])
            .map_err(storage_error)?;
        tx.execute("DELETE FROM reply_tabs", [])
            .map_err(storage_error)?;
        tx.execute("DELETE FROM reply_workspaces", [])
            .map_err(storage_error)?;
        tx.execute("DELETE FROM fuzz_cases", [])
            .map_err(storage_error)?;
        tx.execute("DELETE FROM fuzz_jobs", [])
            .map_err(storage_error)?;
        tx.execute("DELETE FROM websocket_messages", [])
            .map_err(storage_error)?;
        tx.execute("DELETE FROM websocket_connections", [])
            .map_err(storage_error)?;
        tx.execute("DELETE FROM exchange_request_rules", [])
            .map_err(storage_error)?;
        tx.execute("DELETE FROM request_rules", [])
            .map_err(storage_error)?;
        tx.execute(
            "UPDATE exchanges SET request_body_id=NULL,response_body_id=NULL,
             request_body_hash=NULL,response_body_hash=NULL,body_representation='unavailable'",
            [],
        )
        .map_err(storage_error)?;
        tx.execute("DELETE FROM bodies", [])
            .map_err(storage_error)?;
        tx.execute("UPDATE exchanges SET capture_session_id=NULL, reply_tab_id=NULL, fuzz_job_id=NULL, fuzz_case_id=NULL", []).map_err(storage_error)?;
    }
    tx.commit().map_err(storage_error)?;
    if secrets == SecretMode::Sanitized {
        conn.execute_batch("VACUUM;").map_err(storage_error)?;
    }
    secure_file(path)
}

fn import_snapshot(
    conn: &rusqlite::Connection,
    archive: &Path,
    name_override: Option<String>,
) -> DomainResult<Project> {
    conn.execute(
        "ATTACH DATABASE ?1 AS hp_archive",
        params![archive.to_string_lossy()],
    )
    .map_err(storage_error)?;
    let result = (|| {
        let old_project: i64 = conn
            .query_row("SELECT id FROM hp_archive.projects LIMIT 1", [], |row| {
                row.get(0)
            })
            .map_err(storage_error)?;
        let count: i64 = conn
            .query_row("SELECT COUNT(*) FROM hp_archive.projects", [], |row| {
                row.get(0)
            })
            .map_err(storage_error)?;
        if count != 1 {
            return Err(DomainError::invalid(
                "bundle must contain exactly one project",
            ));
        }
        let tx = crate::storage::write_transaction(conn).map_err(storage_error)?;
        tx.execute(
            "INSERT INTO projects (name,target_url,created_at,updated_at,scope_json,limits_json,default_browser_profile,noise_policy)
             SELECT COALESCE(?1,name),target_url,created_at,updated_at,scope_json,limits_json,default_browser_profile,noise_policy FROM hp_archive.projects WHERE id=?2",
            params![name_override, old_project],
        ).map_err(storage_error)?;
        let new_project = tx.last_insert_rowid();
        let offsets = IdOffsets::load(&tx)?;
        let sql = import_sql(old_project, new_project, &offsets);
        tx.execute_batch(&sql).map_err(storage_error)?;
        materialize_reply_placeholders(&tx, old_project, new_project)?;
        reconcile_project_usage_conn(&tx, ProjectId(new_project))?;
        // Read the project back before committing so a bundle with corrupt
        // scope or limits is rejected instead of imported half-usable.
        let (name,target_url,created,updated,scope,limits,profile,noise): (String,String,String,String,String,String,String,String) = tx.query_row(
            "SELECT name,target_url,created_at,updated_at,scope_json,limits_json,default_browser_profile,noise_policy FROM projects WHERE id=?1",
            params![new_project], |r| Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?,r.get(5)?,r.get(6)?,r.get(7)?))
        ).map_err(storage_error)?;
        let (scope, limits) = decode_project_settings(new_project, &scope, &limits)?;
        tx.commit().map_err(storage_error)?;
        Ok(Project {
            id: ProjectId(new_project),
            name,
            target_url,
            created_at: crate::storage::parse_time(&created),
            updated_at: crate::storage::parse_time(&updated),
            scope,
            limits,
            default_browser_profile: profile,
            noise_policy: noise,
        })
    })();
    let _ = conn.execute_batch("DETACH DATABASE hp_archive");
    result
}

fn prepare_archive_database(
    path: &Path,
    declared_schema: i32,
    current_schema: i32,
) -> DomainResult<()> {
    if declared_schema > current_schema {
        return Err(DomainError::invalid(format!(
            "bundle schema {declared_schema} is newer than local schema {current_schema}"
        )));
    }
    let conn = rusqlite::Connection::open(path).map_err(storage_error)?;
    conn.pragma_update(None, "foreign_keys", true)
        .map_err(storage_error)?;
    conn.pragma_update(None, "trusted_schema", false)
        .map_err(storage_error)?;
    let actual_schema = schema_version(&conn)?;
    if actual_schema != declared_schema {
        return Err(DomainError::invalid(format!(
            "bundle manifest schema {declared_schema} does not match database schema {actual_schema}"
        )));
    }
    if actual_schema > current_schema {
        return Err(DomainError::invalid(format!(
            "bundle schema {actual_schema} is newer than local schema {current_schema}"
        )));
    }
    let migrated_schema = migrate(&conn)?;
    if migrated_schema != current_schema {
        return Err(DomainError::invalid(format!(
            "bundle migrated to schema {migrated_schema}, expected local schema {current_schema}"
        )));
    }
    drop(conn);
    secure_file(path)
}

fn materialize_reply_placeholders(
    conn: &rusqlite::Connection,
    old_project: i64,
    new_project: i64,
) -> DomainResult<()> {
    let mut statement = conn
        .prepare("SELECT id,draft_json FROM reply_tabs WHERE project_id=?1")
        .map_err(storage_error)?;
    let rows = statement
        .query_map(params![new_project], |row| {
            Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?))
        })
        .map_err(storage_error)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(storage_error)?;
    drop(statement);
    for (tab_id, encoded) in rows {
        let mut draft: ReplyDraft = serde_json::from_str(&encoded)
            .map_err(|error| storage_error(format!("invalid archived Reply draft: {error}")))?;
        resolve_draft_placeholders(conn, old_project, &mut draft)?;
        conn.execute(
            "UPDATE reply_tabs SET draft_json=?1 WHERE id=?2",
            params![
                serde_json::to_string(&draft).map_err(storage_error)?,
                tab_id
            ],
        )
        .map_err(storage_error)?;
    }
    let mut statement = conn
        .prepare(
            "SELECT rr.id,rr.draft_json FROM reply_revisions rr
             JOIN reply_tabs rt ON rt.id=rr.tab_id WHERE rt.project_id=?1",
        )
        .map_err(storage_error)?;
    let rows = statement
        .query_map(params![new_project], |row| {
            Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?))
        })
        .map_err(storage_error)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(storage_error)?;
    drop(statement);
    for (revision_id, encoded) in rows {
        let mut draft: ReplyDraft = serde_json::from_str(&encoded)
            .map_err(|error| storage_error(format!("invalid archived Reply revision: {error}")))?;
        resolve_draft_placeholders(conn, old_project, &mut draft)?;
        conn.execute(
            "UPDATE reply_revisions SET draft_json=?1 WHERE id=?2",
            params![
                serde_json::to_string(&draft).map_err(storage_error)?,
                revision_id
            ],
        )
        .map_err(storage_error)?;
    }
    Ok(())
}

fn resolve_draft_placeholders(
    conn: &rusqlite::Connection,
    old_project: i64,
    draft: &mut ReplyDraft,
) -> DomainResult<()> {
    for override_header in &mut draft.header_overrides {
        let Ok(value) = std::str::from_utf8(&override_header.value) else {
            continue;
        };
        let Some(inner) = value
            .strip_prefix("{{huntproxy:v1:")
            .or_else(|| value.strip_prefix("{{bb:v1:"))
            .and_then(|value| value.strip_suffix("}}"))
        else {
            continue;
        };
        let parts = inner.split(':').collect::<Vec<_>>();
        if parts.len() != 6 {
            return Err(DomainError::invalid("invalid archived Reply placeholder"));
        }
        let token_project = parts[1]
            .parse::<i64>()
            .map_err(|_| DomainError::invalid("invalid archived Reply placeholder project"))?;
        let exchange_id = parts[2]
            .parse::<i64>()
            .map_err(|_| DomainError::invalid("invalid archived Reply placeholder exchange"))?;
        if token_project != old_project || parts[3] != "request" {
            return Err(DomainError::invalid(
                "archived Reply placeholder references external evidence",
            ));
        }
        override_header.value = conn
            .query_row(
                "SELECT value FROM hp_archive.message_headers
                 WHERE project_id=?1 AND exchange_id=?2 AND side='request' AND lower(name)=lower(?3)
                 ORDER BY ordinal LIMIT 1",
                params![old_project, exchange_id, parts[4]],
                |row| row.get(0),
            )
            .map_err(|error| match error {
                rusqlite::Error::QueryReturnedNoRows => {
                    DomainError::invalid("archived Reply placeholder header is missing")
                }
                other => storage_error(other),
            })?;
    }
    Ok(())
}

struct IdOffsets {
    body: i64,
    capture: i64,
    label: i64,
    workspace: i64,
    tab: i64,
    revision: i64,
    job: i64,
    case_id: i64,
    browser: i64,
    action: i64,
    annotation: i64,
    finding: i64,
    audit: i64,
    websocket_connection: i64,
    websocket_message: i64,
    request_rule: i64,
    ip_rotation_profile: i64,
    ip_rotation_gateway: i64,
}
impl IdOffsets {
    fn load(c: &rusqlite::Connection) -> DomainResult<Self> {
        fn max(c: &rusqlite::Connection, t: &str) -> DomainResult<i64> {
            c.query_row(&format!("SELECT COALESCE(MAX(id),0) FROM {t}"), [], |r| {
                r.get(0)
            })
            .map_err(storage_error)
        }
        Ok(Self {
            body: max(c, "bodies")?,
            capture: max(c, "capture_sessions")?,
            label: max(c, "labels")?,
            workspace: max(c, "reply_workspaces")?,
            tab: max(c, "reply_tabs")?,
            revision: max(c, "reply_revisions")?,
            job: max(c, "fuzz_jobs")?,
            case_id: max(c, "fuzz_cases")?,
            browser: max(c, "browser_sessions")?,
            action: max(c, "browser_actions")?,
            annotation: max(c, "annotations")?,
            finding: max(c, "findings")?,
            audit: max(c, "audit_events")?,
            websocket_connection: max(c, "websocket_connections")?,
            websocket_message: max(c, "websocket_messages")?,
            request_rule: max(c, "request_rules")?,
            ip_rotation_profile: max(c, "ip_rotation_profiles")?,
            ip_rotation_gateway: max(c, "ip_rotation_gateways")?,
        })
    }
}

fn import_sql(old: i64, new: i64, o: &IdOffsets) -> String {
    format!(
        r#"
INSERT INTO bodies (id,sha256,original_length,stored_length,codec,mime_class,content)
 SELECT b.id+{body},b.sha256,b.original_length,b.stored_length,b.codec,b.mime_class,b.content FROM hp_archive.bodies b
 WHERE b.id=(SELECT MIN(b2.id) FROM hp_archive.bodies b2 WHERE b2.sha256=b.sha256)
   AND NOT EXISTS (SELECT 1 FROM main.bodies m WHERE m.sha256=b.sha256);
INSERT INTO browser_sessions (id,project_id,engine,engine_policy,current_url,state,fallback_used,checkpoint_status,checkpoint_hash,checkpoint_version,created_at,updated_at,current_title,profile_name)
 SELECT id+{browser},{new},'chromium','chromium',current_url,'interrupted',0,CASE WHEN checkpoint_status='fallback_chromium' THEN 'ok' ELSE checkpoint_status END,checkpoint_hash,checkpoint_version,created_at,updated_at,current_title,profile_name FROM hp_archive.browser_sessions WHERE project_id={old};
INSERT INTO browser_actions SELECT id+{action},session_id+{browser},{new},action_type,CASE WHEN status IN ('running','queued') THEN 'failed' ELSE status END,error_code,created_at,finished_at FROM hp_archive.browser_actions WHERE project_id={old};
INSERT INTO capture_sessions SELECT id+{capture},{new},CASE WHEN browser_session_id IS NULL THEN NULL ELSE browser_session_id+{browser} END,CASE WHEN browser_action_id IS NULL THEN NULL ELSE browser_action_id+{action} END,created_at,expires_at,COALESCE(revoked_at,created_at),'revoked',is_browser_bound,randomblob(32),randomblob(16),NULL FROM hp_archive.capture_sessions WHERE project_id={old};
INSERT INTO labels SELECT id+{label},{new},name FROM hp_archive.labels WHERE project_id={old};
INSERT INTO reply_workspaces SELECT id+{workspace},{new},name,created_at FROM hp_archive.reply_workspaces WHERE project_id={old};
INSERT INTO reply_tabs SELECT id+{tab},{new},CASE WHEN workspace_id IS NULL THEN NULL ELSE workspace_id+{workspace} END,name,base_exchange_id,revision,protocol,draft_json,created_at,updated_at FROM hp_archive.reply_tabs WHERE project_id={old};
INSERT INTO reply_revisions SELECT id+{revision},tab_id+{tab},revision,draft_json,created_at FROM hp_archive.reply_revisions WHERE tab_id IN (SELECT id FROM hp_archive.reply_tabs WHERE project_id={old});
INSERT INTO fuzz_jobs SELECT id+{job},{new},base_exchange_id,CASE WHEN state IN ('queued','running','cancelling') THEN 'interrupted' ELSE state END,strategy,template_json,estimated_cases,completed_cases,failed_cases,limits_json,created_at,updated_at,error FROM hp_archive.fuzz_jobs WHERE project_id={old};
INSERT INTO fuzz_cases SELECT id+{case_id},job_id+{job},case_index,exchange_id,status_code,error,body_hash,payload_summary,CASE WHEN state IN ('queued','running') THEN 'cancelled' ELSE state END,payloads_json,response_length,duration_ms,created_at,started_at,finished_at FROM hp_archive.fuzz_cases WHERE job_id IN (SELECT id FROM hp_archive.fuzz_jobs WHERE project_id={old});
INSERT INTO exchanges SELECT {new},e.exchange_id,e.source,e.started_at,e.duration_ms,e.protocol,e.method,e.scheme,e.authority,e.host,e.port,e.path,e.query,e.status_code,e.mime,e.request_length,e.response_length,e.completion,e.capture_quality,e.header_representation,e.body_representation,e.cache_provenance,e.transport_provenance,e.transport_profile,e.page_title,e.display_title,e.parent_exchange_id,e.redirect_parent_id,CASE WHEN e.reply_tab_id IS NULL THEN NULL ELSE e.reply_tab_id+{tab} END,CASE WHEN e.fuzz_job_id IS NULL THEN NULL ELSE e.fuzz_job_id+{job} END,CASE WHEN e.fuzz_case_id IS NULL THEN NULL ELSE e.fuzz_case_id+{case_id} END,CASE WHEN e.browser_session_id IS NULL THEN NULL ELSE e.browser_session_id+{browser} END,CASE WHEN e.browser_action_id IS NULL THEN NULL ELSE e.browser_action_id+{action} END,CASE WHEN e.capture_session_id IS NULL THEN NULL ELSE e.capture_session_id+{capture} END,CASE WHEN e.request_body_id IS NULL THEN NULL ELSE (SELECT MIN(m.id) FROM main.bodies m WHERE m.sha256=(SELECT ab.sha256 FROM hp_archive.bodies ab WHERE ab.id=e.request_body_id)) END,CASE WHEN e.response_body_id IS NULL THEN NULL ELSE (SELECT MIN(m.id) FROM main.bodies m WHERE m.sha256=(SELECT ab.sha256 FROM hp_archive.bodies ab WHERE ab.id=e.response_body_id)) END,e.request_body_hash,e.response_body_hash,e.error_message FROM hp_archive.exchanges e WHERE e.project_id={old};
INSERT INTO message_headers SELECT {new},exchange_id,side,ordinal,name,value FROM hp_archive.message_headers WHERE project_id={old};
INSERT INTO annotations SELECT id+{annotation},{new},exchange_id,display_title,note,created_at,updated_at,revision FROM hp_archive.annotations WHERE project_id={old};
INSERT INTO exchange_labels SELECT {new},exchange_id,label_id+{label} FROM hp_archive.exchange_labels WHERE project_id={old};
INSERT INTO findings SELECT id+{finding},{new},exchange_id,title,description,created_at,updated_at FROM hp_archive.findings WHERE project_id={old};
INSERT INTO project_cookies SELECT {new},host,target_url,cookie_header,names_json,created_at,updated_at FROM hp_archive.project_cookies WHERE project_id={old};
INSERT INTO project_upstream_proxies SELECT {new},proxy FROM hp_archive.project_upstream_proxies WHERE project_id={old};
INSERT INTO named_cookie_profiles SELECT {new},name,target_url,cookie_header,names_json,created_at,updated_at FROM hp_archive.named_cookie_profiles WHERE project_id={old};
INSERT INTO javascript_provenance SELECT {new},javascript_url,javascript_host,javascript_path,source_page_url,source_page_host,CASE WHEN browser_session_id IS NULL THEN NULL ELSE browser_session_id+{browser} END,discovery_kind,created_at FROM hp_archive.javascript_provenance WHERE project_id={old};
INSERT INTO audit_events SELECT id+{audit},{new},event_type,actor,target_type,target_id,metadata_json,created_at FROM hp_archive.audit_events WHERE project_id={old};
INSERT INTO websocket_connections SELECT id+{websocket_connection},{new},handshake_exchange_id,url,protocol,CASE WHEN state='open' THEN 'interrupted' ELSE state END,opened_at,COALESCE(closed_at,opened_at),message_count,client_bytes,server_bytes,last_error FROM hp_archive.websocket_connections WHERE project_id={old};
INSERT INTO websocket_messages SELECT id+{websocket_message},{new},connection_id+{websocket_connection},direction,opcode,payload,payload_length,truncated,created_at FROM hp_archive.websocket_messages WHERE project_id={old};
INSERT INTO request_rules SELECT id+{request_rule},{new},name,enabled,position,host_pattern,target,operation,header_name,match_kind,pattern,replacement,replace_all,revision,created_at,updated_at,method,response_status,response_content_type,response_body FROM hp_archive.request_rules WHERE project_id={old};
INSERT INTO exchange_request_rules SELECT {new},exchange_id,CASE WHEN rule_id IS NULL THEN NULL ELSE rule_id+{request_rule} END,rule_name FROM hp_archive.exchange_request_rules WHERE project_id={old};
-- A cloud gateway may be owned by one profile only: disabling a profile deletes its
-- gateways remotely, so a copy shared with another project would be deleted under it.
-- Gateways already owned locally are not copied, and profiles left without any are dropped.
INSERT INTO ip_rotation_profiles SELECT p.id+{ip_rotation_profile},{new},p.target_origin,p.stage_name,p.enabled,p.created_at,p.updated_at FROM hp_archive.ip_rotation_profiles p WHERE p.project_id={old}
 AND (NOT EXISTS (SELECT 1 FROM hp_archive.ip_rotation_gateways g WHERE g.profile_id=p.id)
      OR EXISTS (SELECT 1 FROM hp_archive.ip_rotation_gateways g WHERE g.profile_id=p.id
                 AND NOT EXISTS (SELECT 1 FROM main.ip_rotation_gateways m WHERE m.region=g.region AND m.rest_api_id=g.rest_api_id)));
INSERT INTO ip_rotation_gateways SELECT g.id+{ip_rotation_gateway},g.profile_id+{ip_rotation_profile},g.region,g.rest_api_id,g.endpoint FROM hp_archive.ip_rotation_gateways g
 WHERE g.profile_id IN (SELECT id FROM hp_archive.ip_rotation_profiles WHERE project_id={old})
 AND NOT EXISTS (SELECT 1 FROM main.ip_rotation_gateways m WHERE m.region=g.region AND m.rest_api_id=g.rest_api_id);
INSERT INTO project_seq (project_id,next_exchange_id) SELECT {new},COALESCE(MAX(exchange_id),0)+1 FROM hp_archive.exchanges WHERE project_id={old};
INSERT INTO project_usage (project_id,updated_at) VALUES ({new},strftime('%Y-%m-%dT%H:%M:%fZ','now'));
INSERT INTO search_fts (project_id,exchange_id,title,preview,labels) SELECT {new},exchange_id,title,preview,labels FROM hp_archive.search_fts WHERE project_id={old};
"#,
        body = o.body,
        capture = o.capture,
        label = o.label,
        workspace = o.workspace,
        tab = o.tab,
        revision = o.revision,
        job = o.job,
        case_id = o.case_id,
        browser = o.browser,
        action = o.action,
        annotation = o.annotation,
        finding = o.finding,
        audit = o.audit,
        websocket_connection = o.websocket_connection,
        websocket_message = o.websocket_message,
        request_rule = o.request_rule,
        ip_rotation_profile = o.ip_rotation_profile,
        ip_rotation_gateway = o.ip_rotation_gateway,
        old = old,
        new = new
    )
}

fn extract_bundle(source: &Path, target: &Path) -> DomainResult<()> {
    let file = std::fs::File::open(source).map_err(storage_error)?;
    let decoder = zstd::Decoder::new(file).map_err(storage_error)?;
    let mut archive = tar::Archive::new(decoder);
    let mut total = 0_u64;
    let mut count = 0_usize;
    for entry in archive.entries().map_err(storage_error)? {
        let mut entry = entry.map_err(storage_error)?;
        count += 1;
        if count > MAX_BUNDLE_ENTRIES {
            return Err(DomainError::invalid("bundle has too many entries"));
        }
        let path = entry.path().map_err(storage_error)?.into_owned();
        validate_relative(&path)?;
        let kind = entry.header().entry_type();
        if !(kind.is_file() || kind.is_dir()) {
            return Err(DomainError::invalid(
                "bundle contains unsupported link or special entry",
            ));
        }
        total = total.saturating_add(entry.size());
        if total > MAX_BUNDLE_EXPANDED {
            return Err(DomainError::invalid("bundle exceeds expanded size limit"));
        }
        let output = target.join(&path);
        if kind.is_dir() {
            create_private_dir(&output)?;
        } else {
            if let Some(parent) = output.parent() {
                create_private_dir(parent)?;
            }
            let mut file = std::fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .open(&output)
                .map_err(storage_error)?;
            std::io::copy(&mut entry, &mut file).map_err(storage_error)?;
            secure_file(&output)?;
        }
    }
    if !target.join("manifest.json").is_file() || !target.join("project.sqlite3").is_file() {
        return Err(DomainError::invalid(
            "bundle is missing manifest or project database",
        ));
    }
    Ok(())
}

fn validate_relative(path: &Path) -> DomainResult<()> {
    if path.as_os_str().is_empty()
        || path.is_absolute()
        || path
            .components()
            .any(|c| !matches!(c, Component::Normal(_)))
    {
        Err(DomainError::invalid("unsafe bundle path"))
    } else {
        Ok(())
    }
}
struct PrivateStaging(PathBuf);

struct RemoveFileOnDrop(PathBuf);

impl Drop for RemoveFileOnDrop {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

impl Deref for PrivateStaging {
    type Target = Path;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl Drop for PrivateStaging {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn private_staging(root: &Path, prefix: &str) -> DomainResult<PrivateStaging> {
    create_private_dir(root)?;
    let path = root.join(format!(".{prefix}-{}", uuid::Uuid::new_v4()));
    create_private_dir(&path)?;
    Ok(PrivateStaging(path))
}
fn temporary_bundle_path(destination: &Path) -> DomainResult<PathBuf> {
    let parent = destination
        .parent()
        .ok_or_else(|| DomainError::invalid("bundle destination has no parent directory"))?;
    let file_name = destination
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("project.huntproxy");
    Ok(parent.join(format!(".{file_name}.{}.tmp", uuid::Uuid::new_v4())))
}
fn sha256_file(path: &Path) -> DomainResult<String> {
    let mut file = std::fs::File::open(path).map_err(storage_error)?;
    let mut hash = Sha256::new();
    let mut buf = [0_u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf).map_err(storage_error)?;
        if n == 0 {
            break;
        }
        hash.update(&buf[..n]);
    }
    Ok(hex::encode(hash.finalize()))
}
fn copy_tree_safe(source: &Path, target: &Path) -> DomainResult<()> {
    create_private_dir(target)?;
    for entry in std::fs::read_dir(source).map_err(storage_error)? {
        let entry = entry.map_err(storage_error)?;
        let metadata = entry.file_type().map_err(storage_error)?;
        if metadata.is_symlink() {
            continue;
        }
        let dst = target.join(entry.file_name());
        if metadata.is_dir() {
            copy_tree_safe(&entry.path(), &dst)?;
        } else if metadata.is_file() {
            std::fs::copy(entry.path(), &dst).map_err(storage_error)?;
            secure_file(&dst)?;
        }
    }
    Ok(())
}
#[cfg(unix)]
fn secure_file(path: &Path) -> DomainResult<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).map_err(storage_error)
}
#[cfg(not(unix))]
fn secure_file(_: &Path) -> DomainResult<()> {
    Ok(())
}
fn storage_error(error: impl std::fmt::Display) -> DomainError {
    DomainError::new(ErrorCode::StorageError, error.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cookies::validate_named_cookie_profile;
    use crate::storage::NewExchange;

    #[test]
    fn rejects_unsafe_paths() {
        assert!(validate_relative(Path::new("../secret")).is_err());
        assert!(validate_relative(Path::new("/absolute")).is_err());
        assert!(validate_relative(Path::new("safe/project.sqlite3")).is_ok());
    }

    fn test_config(root: &Path) -> Config {
        let mut config = Config::default();
        config.data_dir = root.join("data");
        config.spool_dir = config.data_dir.join("spool");
        config.export_dir = config.data_dir.join("exports");
        config.runtime_dir = config.data_dir.join("runtime");
        config.plugin_dir = config.data_dir.join("plugins");
        config.ensure_layout().unwrap();
        config
    }

    fn sample_exchange(project_id: ProjectId) -> NewExchange {
        NewExchange {
            project_id,
            source: ExchangeSource::Reply,
            protocol: "HTTP/1.1".into(),
            method: "POST".into(),
            scheme: "https".into(),
            authority: "example.test".into(),
            host: "example.test".into(),
            port: 443,
            path: "/api".into(),
            query: Some("a=1&a=2".into()),
            status_code: Some(200),
            mime: Some("application/octet-stream".into()),
            completion: CompletionState::Complete,
            capture_quality: CaptureQuality::Semantic,
            header_representation: HeaderRepresentation::Semantic,
            body_representation: BodyRepresentation::SemanticEncoded,
            cache_provenance: CacheProvenance::None,
            transport_provenance: Some(TransportProvenance::SemanticProxy),
            transport_profile: None,
            request_headers: vec![HeaderEntry {
                name: "Authorization".into(),
                value: b"Bearer secret".to_vec(),
                ordinal: 0,
            }],
            response_headers: vec![],
            request_body: Some(vec![0, 255]),
            response_body: Some(vec![1, 2, 3]),
            duration_ms: Some(5),
            lineage: ExchangeLineage::default(),
            page_title: None,
            error_message: None,
        }
    }

    fn unpack_bundle(bundle: &Path, target: &Path) {
        create_private_dir(target).unwrap();
        extract_bundle(bundle, target).unwrap();
    }

    fn repack_bundle(source: &Path, bundle: &Path) {
        let output = std::fs::OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .open(bundle)
            .unwrap();
        let encoder = zstd::Encoder::new(output, 3).unwrap();
        let mut tar = tar::Builder::new(encoder);
        tar.append_path_with_name(source.join("manifest.json"), "manifest.json")
            .unwrap();
        tar.append_path_with_name(source.join("project.sqlite3"), "project.sqlite3")
            .unwrap();
        if source.join("browser").is_dir() {
            tar.append_dir_all("browser", source.join("browser"))
                .unwrap();
        }
        let encoder = tar.into_inner().unwrap();
        encoder.finish().unwrap();
    }

    fn update_bundle_manifest(source: &Path, update: impl FnOnce(&mut BundleManifest)) {
        let manifest_path = source.join("manifest.json");
        let mut manifest: BundleManifest =
            serde_json::from_slice(&std::fs::read(&manifest_path).unwrap()).unwrap();
        manifest.database_sha256 = sha256_file(&source.join("project.sqlite3")).unwrap();
        update(&mut manifest);
        write_private_file(
            &manifest_path,
            &serde_json::to_vec_pretty(&manifest).unwrap(),
        )
        .unwrap();
    }

    fn assert_no_import_staging(config: &Config) {
        let leftovers = std::fs::read_dir(&config.runtime_dir)
            .unwrap()
            .filter_map(Result::ok)
            .filter_map(|entry| entry.file_name().into_string().ok())
            .filter(|name| name.starts_with(".bundle-import-"))
            .collect::<Vec<_>>();
        assert!(leftovers.is_empty(), "import staging leaked: {leftovers:?}");
    }

    fn rotation_gateway() -> crate::storage::IpRotationGateway {
        crate::storage::IpRotationGateway {
            region: "us-east-1".into(),
            rest_api_id: "abc123".into(),
            endpoint: "https://abc123.execute-api.us-east-1.amazonaws.com/transfer".into(),
        }
    }

    #[tokio::test]
    async fn full_bundle_round_trip_preserves_evidence_and_browser_state() {
        let directory = tempfile::tempdir().unwrap();
        let config = test_config(directory.path());
        let db = Db::open(&config).await.unwrap();
        let project = db
            .create_project(CreateProjectRequest {
                name: "bundle".into(),
                target_url: "https://example.test/".into(),
                advanced: None,
            })
            .await
            .unwrap();
        db.insert_exchange(sample_exchange(project.id))
            .await
            .unwrap();
        db.create_browser_session(project.id, Some("account1".into()))
            .await
            .unwrap();
        let profile = config
            .browser_profiles_dir()
            .join("projects")
            .join(project.id.get().to_string());
        create_private_dir(&profile).unwrap();
        write_private_file(&profile.join("state.json"), br#"{"cookies":[]}"#).unwrap();
        create_private_dir(&profile.join("profiles/account1")).unwrap();
        write_private_file(
            &profile.join("profiles/account1/state.json"),
            br#"{"cookies":[{"name":"sid","value":"account-one"}]}"#,
        )
        .unwrap();
        let bundle = directory.path().join("project.huntproxy");
        db.export_bundle(
            &config,
            project.id,
            bundle.clone(),
            BundleExportOptions {
                secrets: SecretMode::Full,
                include_chromium_profile: false,
            },
        )
        .await
        .unwrap();
        let imported = db
            .import_bundle(&config, bundle, Some("imported".into()))
            .await
            .unwrap();
        let headers = db
            .load_raw_headers(imported.project.id, ExchangeId(1), MessageSide::Request)
            .await
            .unwrap();
        assert_eq!(headers[0].value, b"Bearer secret");
        assert_eq!(
            db.load_raw_body(imported.project.id, ExchangeId(1), MessageSide::Response)
                .await
                .unwrap()
                .unwrap(),
            vec![1, 2, 3]
        );
        assert!(config
            .browser_profiles_dir()
            .join("projects")
            .join(imported.project.id.get().to_string())
            .join("state.json")
            .is_file());
        assert!(config
            .browser_profiles_dir()
            .join("projects")
            .join(imported.project.id.get().to_string())
            .join("profiles/account1/state.json")
            .is_file());
        let imported_session = db
            .get_browser_session(imported.project.id, BrowserSessionId(2))
            .await
            .unwrap();
        assert_eq!(imported_session.profile.as_deref(), Some("account1"));
    }

    #[tokio::test]
    async fn full_bundle_preserves_named_identities_and_rotation_relationships() {
        let directory = tempfile::tempdir().unwrap();
        let source_config = test_config(&directory.path().join("source"));
        let source_db = Db::open(&source_config).await.unwrap();
        let project = source_db
            .create_project(CreateProjectRequest {
                name: "identity source".into(),
                target_url: "https://example.test/".into(),
                advanced: None,
            })
            .await
            .unwrap();
        source_db
            .upsert_named_cookie_profile(
                project.id,
                "account1",
                validate_named_cookie_profile("https://example.test/", "sid=account-one".into())
                    .unwrap(),
            )
            .await
            .unwrap();
        source_db
            .upsert_named_cookie_profile(
                project.id,
                "tokens",
                validate_named_cookie_profile(
                    "https://example.test/",
                    r#"{"origins":[{"origin":"https://example.test","localStorage":[{"name":"token","value":"tok"}],"sessionStorage":[{"name":"csrf","value":"c"}]}]}"#.into(),
                )
                .unwrap(),
            )
            .await
            .unwrap();
        source_db
            .activate_ip_rotation(
                project.id,
                "https://example.test".into(),
                "transfer".into(),
                vec![rotation_gateway()],
            )
            .await
            .unwrap();

        let bundle = directory.path().join("identities.huntproxy");
        source_db
            .export_bundle(
                &source_config,
                project.id,
                bundle.clone(),
                BundleExportOptions {
                    secrets: SecretMode::Full,
                    include_chromium_profile: false,
                },
            )
            .await
            .unwrap();

        let destination_config = test_config(&directory.path().join("destination"));
        let destination_db = Db::open(&destination_config).await.unwrap();
        let imported = destination_db
            .import_bundle(&destination_config, bundle, None)
            .await
            .unwrap();
        let named = destination_db
            .get_named_cookie_profile(imported.project.id, "account1")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(named.cookie_header, "sid=account-one");
        let tokens = destination_db
            .get_named_cookie_profile(imported.project.id, "tokens")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(tokens.origins.len(), 1);
        assert_eq!(tokens.origins[0].local_storage[0].value, "tok");
        assert_eq!(tokens.origins[0].session_storage[0].value, "c");
        let rotation = destination_db
            .list_ip_rotation_profiles(imported.project.id)
            .await
            .unwrap();
        assert_eq!(rotation.len(), 1);
        assert_eq!(rotation[0].gateways, vec![rotation_gateway()]);
    }

    #[tokio::test]
    async fn reimporting_a_bundle_never_shares_cloud_gateways_between_projects() {
        let directory = tempfile::tempdir().unwrap();
        let config = test_config(directory.path());
        let db = Db::open(&config).await.unwrap();
        let project = db
            .create_project(CreateProjectRequest {
                name: "rotation".into(),
                target_url: "https://example.test/".into(),
                advanced: None,
            })
            .await
            .unwrap();
        let second = crate::storage::IpRotationGateway {
            region: "eu-west-1".into(),
            rest_api_id: "def456".into(),
            endpoint: "https://def456.execute-api.eu-west-1.amazonaws.com/transfer".into(),
        };
        db.activate_ip_rotation(
            project.id,
            "https://example.test".into(),
            "transfer".into(),
            vec![rotation_gateway(), second.clone()],
        )
        .await
        .unwrap();
        let bundle = directory.path().join("rotation.huntproxy");
        db.export_bundle(
            &config,
            project.id,
            bundle.clone(),
            BundleExportOptions {
                secrets: SecretMode::Full,
                include_chromium_profile: false,
            },
        )
        .await
        .unwrap();

        // Every gateway is already owned by the source project: the import
        // succeeds but the copy owns none, so disabling one cannot delete the
        // other's gateways.
        let copy = db
            .import_bundle(&config, bundle.clone(), Some("copy".into()))
            .await
            .unwrap();
        assert!(db
            .list_ip_rotation_profiles(copy.project.id)
            .await
            .unwrap()
            .is_empty());
        let original = db.list_ip_rotation_profiles(project.id).await.unwrap();
        assert_eq!(
            original[0].gateways,
            vec![rotation_gateway(), second.clone()]
        );

        // A destination that shares only one gateway imports the other.
        let other_config = test_config(&directory.path().join("other"));
        let other_db = Db::open(&other_config).await.unwrap();
        let other = other_db
            .create_project(CreateProjectRequest {
                name: "other".into(),
                target_url: "https://other.test/".into(),
                advanced: None,
            })
            .await
            .unwrap();
        other_db
            .activate_ip_rotation(
                other.id,
                "https://other.test".into(),
                "transfer".into(),
                vec![rotation_gateway()],
            )
            .await
            .unwrap();
        let partial = other_db
            .import_bundle(&other_config, bundle, None)
            .await
            .unwrap();
        let profiles = other_db
            .list_ip_rotation_profiles(partial.project.id)
            .await
            .unwrap();
        assert_eq!(profiles.len(), 1);
        assert_eq!(profiles[0].gateways, vec![second]);
        assert_eq!(
            other_db.list_ip_rotation_profiles(other.id).await.unwrap()[0].gateways,
            vec![rotation_gateway()]
        );
    }

    #[tokio::test]
    async fn every_project_scoped_table_is_exported() {
        let directory = tempfile::tempdir().unwrap();
        let config = test_config(directory.path());
        drop(Db::open(&config).await.unwrap());
        let conn = rusqlite::Connection::open(config.db_path()).unwrap();
        let mut statement = conn
            .prepare(
                "SELECT m.name FROM sqlite_master m, pragma_table_info(m.name) c
                 WHERE m.type='table' AND c.name='project_id' ORDER BY m.name",
            )
            .unwrap();
        let tables = statement
            .query_map([], |row| row.get::<_, String>(0))
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        assert!(tables.iter().any(|table| table == "exchanges"));
        // search_fts is copied separately because it also keeps global rows.
        let missing = tables
            .iter()
            .filter(|table| {
                table.as_str() != "search_fts" && !SCOPED_TABLES.contains(&table.as_str())
            })
            .collect::<Vec<_>>();
        assert!(missing.is_empty(), "add to SCOPED_TABLES: {missing:?}");
    }

    #[tokio::test]
    async fn sanitized_bundle_reports_no_secrets_or_browser_state() {
        let directory = tempfile::tempdir().unwrap();
        let config = test_config(directory.path());
        let db = Db::open(&config).await.unwrap();
        let project = db
            .create_project(CreateProjectRequest {
                name: "safe".into(),
                target_url: "https://example.test/".into(),
                advanced: None,
            })
            .await
            .unwrap();
        db.insert_exchange(sample_exchange(project.id))
            .await
            .unwrap();
        db.upsert_named_cookie_profile(
            project.id,
            "account1",
            validate_named_cookie_profile("https://example.test/", "sid=private".into()).unwrap(),
        )
        .await
        .unwrap();
        db.activate_ip_rotation(
            project.id,
            "https://example.test".into(),
            "private-stage".into(),
            vec![rotation_gateway()],
        )
        .await
        .unwrap();
        let profile = config
            .browser_profiles_dir()
            .join("projects")
            .join(project.id.get().to_string());
        create_private_dir(&profile).unwrap();
        write_private_file(
            &profile.join("state.json"),
            br#"{"cookies":[{"value":"secret"}]}"#,
        )
        .unwrap();
        let bundle = directory.path().join("safe.huntproxy");
        db.export_bundle(
            &config,
            project.id,
            bundle.clone(),
            BundleExportOptions {
                secrets: SecretMode::Sanitized,
                include_chromium_profile: false,
            },
        )
        .await
        .unwrap();
        // Header values are shared rows: the removed header's value must not
        // stay behind in the archive either.
        let unpacked = directory.path().join("safe-unpacked");
        unpack_bundle(&bundle, &unpacked);
        let snapshot = std::fs::read(unpacked.join("project.sqlite3")).unwrap();
        let secret = b"Bearer secret";
        assert!(
            !snapshot.windows(secret.len()).any(|bytes| bytes == secret),
            "the sanitized archive still holds a removed header value"
        );
        let imported = db.import_bundle(&config, bundle, None).await.unwrap();
        assert!(!imported.secrets_included);
        assert!(!imported.browser_state_imported);
        assert!(db
            .load_raw_headers(imported.project.id, ExchangeId(1), MessageSide::Request)
            .await
            .unwrap()
            .is_empty());
        assert!(db
            .load_raw_body(imported.project.id, ExchangeId(1), MessageSide::Request)
            .await
            .unwrap()
            .is_none());
        assert!(db
            .list_named_cookie_profiles(imported.project.id)
            .await
            .unwrap()
            .is_empty());
        assert!(db
            .list_ip_rotation_profiles(imported.project.id)
            .await
            .unwrap()
            .is_empty());
    }

    #[tokio::test]
    async fn imports_schema_14_bundle_after_checksum_verification_and_private_migration() {
        let directory = tempfile::tempdir().unwrap();
        let source_config = test_config(&directory.path().join("source"));
        let source_db = Db::open(&source_config).await.unwrap();
        let project = source_db
            .create_project(CreateProjectRequest {
                name: "v0.1.1 project".into(),
                target_url: "https://example.test/".into(),
                advanced: None,
            })
            .await
            .unwrap();
        source_db
            .upsert_named_cookie_profile(
                project.id,
                "legacy-account",
                validate_named_cookie_profile("https://example.test/", "sid=legacy".into())
                    .unwrap(),
            )
            .await
            .unwrap();
        source_db
            .create_browser_session(project.id, Some("default".into()))
            .await
            .unwrap();
        let legacy_default_state = source_config
            .browser_profiles_dir()
            .join("projects")
            .join(project.id.get().to_string())
            .join("state.json");
        write_private_file(
            &legacy_default_state,
            br#"{"last_url":"https://example.test/account"}"#,
        )
        .unwrap();
        let current_bundle = directory.path().join("current.huntproxy");
        source_db
            .export_bundle(
                &source_config,
                project.id,
                current_bundle.clone(),
                BundleExportOptions {
                    secrets: SecretMode::Full,
                    include_chromium_profile: false,
                },
            )
            .await
            .unwrap();
        let unpacked = directory.path().join("schema14");
        unpack_bundle(&current_bundle, &unpacked);
        let archive = rusqlite::Connection::open(unpacked.join("project.sqlite3")).unwrap();
        archive.execute_batch(crate::storage::UNDO_021).unwrap();
        archive.execute_batch(crate::storage::UNDO_020).unwrap();
        archive.execute_batch(crate::storage::UNDO_018).unwrap();
        archive
            .execute_batch(
                "DROP TABLE project_upstream_proxies; DROP INDEX idx_capture_sessions_token_lookup; DROP INDEX idx_capture_sessions_legacy_active; ALTER TABLE capture_sessions DROP COLUMN token_lookup; ALTER TABLE browser_sessions DROP COLUMN profile_name; PRAGMA user_version=14;",
            )
            .unwrap();
        drop(archive);
        update_bundle_manifest(&unpacked, |manifest| {
            manifest.source_schema = 14;
            manifest.producer_version = "0.1.1".into();
        });
        let legacy_bundle = directory.path().join("v0.1.1.huntproxy");
        repack_bundle(&unpacked, &legacy_bundle);

        let destination_config = test_config(&directory.path().join("destination"));
        let destination_db = Db::open(&destination_config).await.unwrap();
        let imported = destination_db
            .import_bundle(&destination_config, legacy_bundle, None)
            .await
            .unwrap();
        assert_eq!(
            destination_db
                .get_named_cookie_profile(imported.project.id, "legacy-account")
                .await
                .unwrap()
                .unwrap()
                .cookie_header,
            "sid=legacy"
        );
        let session = destination_db
            .get_browser_session(imported.project.id, BrowserSessionId(1))
            .await
            .unwrap();
        assert_eq!(session.profile, None);
        assert_eq!(
            std::fs::read(
                destination_config
                    .browser_profiles_dir()
                    .join("projects")
                    .join(imported.project.id.get().to_string())
                    .join("state.json")
            )
            .unwrap(),
            br#"{"last_url":"https://example.test/account"}"#
        );
        assert_no_import_staging(&destination_config);
    }

    #[tokio::test]
    async fn checksum_failure_wins_over_future_schema_and_cleans_staging() {
        let directory = tempfile::tempdir().unwrap();
        let source_config = test_config(&directory.path().join("source"));
        let source_db = Db::open(&source_config).await.unwrap();
        let project = source_db
            .create_project(CreateProjectRequest {
                name: "future".into(),
                target_url: "https://example.test/".into(),
                advanced: None,
            })
            .await
            .unwrap();
        let bundle = directory.path().join("source.huntproxy");
        source_db
            .export_bundle(
                &source_config,
                project.id,
                bundle.clone(),
                BundleExportOptions {
                    secrets: SecretMode::Full,
                    include_chromium_profile: false,
                },
            )
            .await
            .unwrap();
        let unpacked = directory.path().join("future");
        unpack_bundle(&bundle, &unpacked);
        let manifest_path = unpacked.join("manifest.json");
        let mut manifest: BundleManifest =
            serde_json::from_slice(&std::fs::read(&manifest_path).unwrap()).unwrap();
        let future_schema = crate::storage::current_schema_version() + 1;
        manifest.source_schema = future_schema;
        manifest.database_sha256 = "00".repeat(32);
        write_private_file(
            &manifest_path,
            &serde_json::to_vec_pretty(&manifest).unwrap(),
        )
        .unwrap();
        let invalid = directory.path().join("invalid.huntproxy");
        repack_bundle(&unpacked, &invalid);

        let destination_config = test_config(&directory.path().join("destination"));
        let destination_db = Db::open(&destination_config).await.unwrap();
        let error = destination_db
            .import_bundle(&destination_config, invalid, None)
            .await
            .unwrap_err();
        assert!(error.to_string().contains("checksum mismatch"));
        assert_no_import_staging(&destination_config);

        let archive = rusqlite::Connection::open(unpacked.join("project.sqlite3")).unwrap();
        archive
            .pragma_update(None, "user_version", future_schema)
            .unwrap();
        drop(archive);
        update_bundle_manifest(&unpacked, |manifest| manifest.source_schema = future_schema);
        let future = directory.path().join("future-schema.huntproxy");
        repack_bundle(&unpacked, &future);
        let error = destination_db
            .import_bundle(&destination_config, future, None)
            .await
            .unwrap_err();
        assert!(error.to_string().contains("newer than local schema"));
        assert!(destination_db.list_projects().await.unwrap().is_empty());
        assert_no_import_staging(&destination_config);
    }

    #[tokio::test]
    async fn failed_import_rolls_back_project_and_cleans_staging() {
        let directory = tempfile::tempdir().unwrap();
        let source_config = test_config(&directory.path().join("source"));
        let source_db = Db::open(&source_config).await.unwrap();
        let project = source_db
            .create_project(CreateProjectRequest {
                name: "atomic".into(),
                target_url: "https://example.test/".into(),
                advanced: None,
            })
            .await
            .unwrap();
        let bundle = directory.path().join("source.huntproxy");
        source_db
            .export_bundle(
                &source_config,
                project.id,
                bundle.clone(),
                BundleExportOptions {
                    secrets: SecretMode::Full,
                    include_chromium_profile: false,
                },
            )
            .await
            .unwrap();
        let unpacked = directory.path().join("atomic");
        unpack_bundle(&bundle, &unpacked);
        let archive = rusqlite::Connection::open(unpacked.join("project.sqlite3")).unwrap();
        archive
            .execute(
                "INSERT INTO reply_tabs(project_id,name,revision,protocol,draft_json,created_at,updated_at) VALUES(?1,'invalid draft',1,'auto','not-json','2026-01-01T00:00:00Z','2026-01-01T00:00:00Z')",
                params![project.id.get()],
            )
            .unwrap();
        drop(archive);
        update_bundle_manifest(&unpacked, |_| {});
        let invalid = directory.path().join("atomic-invalid.huntproxy");
        repack_bundle(&unpacked, &invalid);

        let destination_config = test_config(&directory.path().join("destination"));
        let destination_db = Db::open(&destination_config).await.unwrap();
        assert!(destination_db
            .import_bundle(&destination_config, invalid, None)
            .await
            .is_err());
        assert!(destination_db.list_projects().await.unwrap().is_empty());
        assert_no_import_staging(&destination_config);
    }

    #[tokio::test]
    async fn bundle_round_trip_preserves_deduplicated_usage_and_body_refs() {
        let directory = tempfile::tempdir().unwrap();
        let source_config = test_config(&directory.path().join("source"));
        let source_db = Db::open(&source_config).await.unwrap();
        let project = source_db
            .create_project(CreateProjectRequest {
                name: "dedup bundle".into(),
                target_url: "https://example.test/".into(),
                advanced: None,
            })
            .await
            .unwrap();
        let shared_body = vec![0x61; 32_768];
        for index in 0..5 {
            let mut ex = sample_exchange(project.id);
            ex.path = format!("/bundle-{index}.js");
            ex.request_body = None;
            ex.response_body = Some(shared_body.clone());
            source_db.insert_exchange(ex).await.unwrap();
        }
        let source_usage = source_db.project_usage(project.id).await.unwrap();
        assert_eq!(source_usage.exchange_count, 5);
        assert_eq!(
            source_usage.response_body_bytes,
            5 * shared_body.len() as u64
        );
        assert!(source_usage.quota_used_bytes < 2 * shared_body.len() as u64);

        let full_bundle = directory.path().join("dedup-full.huntproxy");
        source_db
            .export_bundle(
                &source_config,
                project.id,
                full_bundle.clone(),
                BundleExportOptions {
                    secrets: SecretMode::Full,
                    include_chromium_profile: false,
                },
            )
            .await
            .unwrap();
        let sanitized_bundle = directory.path().join("dedup-sanitized.huntproxy");
        source_db
            .export_bundle(
                &source_config,
                project.id,
                sanitized_bundle.clone(),
                BundleExportOptions {
                    secrets: SecretMode::Sanitized,
                    include_chromium_profile: false,
                },
            )
            .await
            .unwrap();

        let dest_config = test_config(&directory.path().join("destination"));
        let dest_db = Db::open(&dest_config).await.unwrap();
        let imported_full = dest_db
            .import_bundle(&dest_config, full_bundle, None)
            .await
            .unwrap();
        let full_usage = dest_db
            .project_usage(imported_full.project.id)
            .await
            .unwrap();
        assert_eq!(full_usage.quota_used_bytes, source_usage.quota_used_bytes);
        assert_eq!(
            full_usage.response_body_bytes,
            source_usage.response_body_bytes
        );
        assert!(
            !dest_db
                .reconcile_project_usage(imported_full.project.id)
                .await
                .unwrap()
                .changed
        );
        let full_refs: Vec<(i64, i64)> = dest_db
            .with_conn(move |conn| {
                let mut stmt = conn
                    .prepare(
                        "SELECT byte_len, ref_count FROM project_body_refs WHERE project_id=?1",
                    )
                    .map_err(storage_error)?;
                let rows = stmt
                    .query_map(params![imported_full.project.id.get()], |row| {
                        Ok((row.get(0)?, row.get(1)?))
                    })
                    .map_err(storage_error)?;
                rows.collect::<Result<_, _>>().map_err(storage_error)
            })
            .await
            .unwrap();
        assert_eq!(full_refs, vec![(shared_body.len() as i64, 5)]);

        let imported_sanitized = dest_db
            .import_bundle(&dest_config, sanitized_bundle, Some("sanitized".into()))
            .await
            .unwrap();
        let sanitized_usage = dest_db
            .project_usage(imported_sanitized.project.id)
            .await
            .unwrap();
        // Sanitized bundle strips stored bodies, so body bytes billed = 0 while
        // response_length metadata stays preserved.
        assert_eq!(
            sanitized_usage.response_body_bytes,
            source_usage.response_body_bytes
        );
        assert!(sanitized_usage.quota_used_bytes < shared_body.len() as u64);
        assert!(
            !dest_db
                .reconcile_project_usage(imported_sanitized.project.id)
                .await
                .unwrap()
                .changed
        );
        let sanitized_refs: i64 = dest_db
            .with_conn(move |conn| {
                conn.query_row(
                    "SELECT COUNT(*) FROM project_body_refs WHERE project_id=?1",
                    params![imported_sanitized.project.id.get()],
                    |row| row.get(0),
                )
                .map_err(storage_error)
            })
            .await
            .unwrap();
        assert_eq!(sanitized_refs, 0);
    }

    #[tokio::test]
    async fn bundle_import_reuses_existing_bodies_without_double_billing_live_captures() {
        let directory = tempfile::tempdir().unwrap();
        let config = test_config(&directory.path().join("db"));
        let db = Db::open(&config).await.unwrap();
        let source = db
            .create_project(CreateProjectRequest {
                name: "source".into(),
                target_url: "https://example.test/".into(),
                advanced: None,
            })
            .await
            .unwrap();
        let shared_body = vec![0x6b; 40_960];
        let mut ex = sample_exchange(source.id);
        ex.request_body = None;
        ex.response_body = Some(shared_body.clone());
        db.insert_exchange(ex).await.unwrap();

        let bundle = directory.path().join("shared-body.huntproxy");
        db.export_bundle(
            &config,
            source.id,
            bundle.clone(),
            BundleExportOptions {
                secrets: SecretMode::Full,
                include_chromium_profile: false,
            },
        )
        .await
        .unwrap();

        // Import into the SAME database where `shared_body` already exists in `main.bodies`.
        let imported = db
            .import_bundle(&config, bundle, Some("imported".into()))
            .await
            .unwrap();
        let body_row_count: i64 = db
            .with_conn(|conn| {
                conn.query_row("SELECT COUNT(*) FROM bodies", [], |row| row.get(0))
                    .map_err(storage_error)
            })
            .await
            .unwrap();
        assert_eq!(
            body_row_count, 1,
            "import must reuse existing main.bodies row"
        );

        let usage_before_live = db.project_usage(imported.project.id).await.unwrap();
        assert!(
            !db.reconcile_project_usage(imported.project.id)
                .await
                .unwrap()
                .changed
        );

        // Capturing the same body live in the imported project bills 0 extra body bytes.
        let mut live = sample_exchange(imported.project.id);
        live.request_body = None;
        live.response_body = Some(shared_body.clone());
        db.insert_exchange(live).await.unwrap();

        let usage_after_live = db.project_usage(imported.project.id).await.unwrap();
        let delta = usage_after_live.quota_used_bytes - usage_before_live.quota_used_bytes;
        assert!(
            delta < 2048,
            "live capture of already-imported body billed extra body bytes: delta={delta}"
        );
        assert_eq!(
            usage_after_live.response_body_bytes,
            2 * shared_body.len() as u64
        );
        assert!(
            !db.reconcile_project_usage(imported.project.id)
                .await
                .unwrap()
                .changed
        );
        let imported_pid = imported.project.id;
        let refs: Vec<(i64, i64)> = db
            .with_conn(move |conn| {
                let mut stmt = conn
                    .prepare(
                        "SELECT byte_len, ref_count FROM project_body_refs WHERE project_id=?1",
                    )
                    .map_err(storage_error)?;
                let rows = stmt
                    .query_map(params![imported_pid.get()], |row| {
                        Ok((row.get(0)?, row.get(1)?))
                    })
                    .map_err(storage_error)?;
                rows.collect::<Result<_, _>>().map_err(storage_error)
            })
            .await
            .unwrap();
        assert_eq!(refs, vec![(shared_body.len() as i64, 2)]);
    }
}
