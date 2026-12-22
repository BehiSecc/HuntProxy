//! Project lifecycle, usage, backup, and portable project archives.

use crate::domain::*;
use crate::storage::exchanges::{
    load_headers, parse_body_rep, parse_cache_prov, parse_capture_quality, parse_completion,
    parse_header_rep, parse_source, parse_transport_prov, NewExchange,
};
use crate::storage::projects::now_rfc3339;
use crate::storage::Db;
use rusqlite::{params, OptionalExtension};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::{Path, PathBuf};

const ARCHIVE_FORMAT: &str = "huntproxy-project";
const ARCHIVE_VERSION: u32 = 1;

#[derive(Debug, Clone, Serialize)]
pub struct ProjectUsage {
    pub project_id: ProjectId,
    pub exchange_count: u64,
    pub request_body_bytes: u64,
    pub response_body_bytes: u64,
    pub header_bytes: u64,
    pub approximate_total_bytes: u64,
    /// The value enforced against max_disk_bytes. It counts per-exchange
    /// metadata/header overhead plus each distinct stored body once per project.
    pub quota_used_bytes: u64,
    pub quota_remaining_bytes: u64,
    pub quota_basis: &'static str,
    pub database_file_bytes: u64,
    pub max_disk_bytes: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct ReconcileUsageResult {
    pub project_id: ProjectId,
    pub previous_accounted_bytes: u64,
    pub accounted_bytes: u64,
    pub changed: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct ClearHistoryResult {
    pub project_id: ProjectId,
    pub deleted_exchanges: u64,
    pub before: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProjectArchive {
    pub format: String,
    pub version: u32,
    pub exported_at: String,
    pub project: ArchivedProject,
    #[serde(default)]
    pub request_rules: Vec<crate::request_rules::RequestRule>,
    pub exchanges: Vec<ArchivedExchange>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArchivedProject {
    pub name: String,
    pub target_url: String,
    pub scope: ScopePolicy,
    pub limits: ProjectLimits,
    pub default_browser_profile: String,
    #[serde(default)]
    pub noise_policy: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArchivedExchange {
    pub original_exchange_id: i64,
    pub started_at: String,
    pub display_title: Option<String>,
    pub exchange: NewExchange,
    pub annotation: Option<ArchivedAnnotation>,
    pub findings: Vec<ArchivedFinding>,
    #[serde(default)]
    pub applied_request_rules: Vec<crate::request_rules::AppliedRequestRule>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArchivedAnnotation {
    pub display_title: Option<String>,
    pub note: Option<String>,
    pub labels: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArchivedFinding {
    pub title: String,
    pub description: String,
}

impl Db {
    pub async fn project_usage(&self, project_id: ProjectId) -> DomainResult<ProjectUsage> {
        let database_file_bytes = std::fs::metadata(&self.path).map(|m| m.len()).unwrap_or(0);
        self.with_conn(move |conn| {
            let (limits_json, count, request, response, headers, accounted): (
                String,
                i64,
                i64,
                i64,
                i64,
                i64,
            ) = conn
                .query_row(
                    "SELECT p.limits_json, u.exchange_count, u.request_body_bytes,
                            u.response_body_bytes, u.header_bytes, u.accounted_bytes
                     FROM projects p JOIN project_usage u ON u.project_id=p.id
                     WHERE p.id=?1",
                    params![project_id.get()],
                    |row| {
                        Ok((
                            row.get(0)?,
                            row.get(1)?,
                            row.get(2)?,
                            row.get(3)?,
                            row.get(4)?,
                            row.get(5)?,
                        ))
                    },
                )
                .map_err(|error| match error {
                    rusqlite::Error::QueryReturnedNoRows => {
                        missing_usage_or_project(conn, project_id)
                    }
                    other => storage_error(other.to_string()),
                })?;
            let limits: ProjectLimits = serde_json::from_str(&limits_json)
                .map_err(|error| storage_error(error.to_string()))?;
            let exchange_count = count.max(0) as u64;
            let request_body_bytes = request.max(0) as u64;
            let response_body_bytes = response.max(0) as u64;
            let header_bytes = headers.max(0) as u64;
            let approximate_total_bytes = accounted.max(0) as u64;
            Ok(ProjectUsage {
                project_id,
                exchange_count,
                request_body_bytes,
                response_body_bytes,
                header_bytes,
                approximate_total_bytes,
                quota_used_bytes: approximate_total_bytes,
                quota_remaining_bytes: limits
                    .max_disk_bytes
                    .saturating_sub(approximate_total_bytes),
                quota_basis: crate::storage::exchanges::QUOTA_BASIS,
                database_file_bytes,
                max_disk_bytes: limits.max_disk_bytes,
            })
        })
        .await
    }

    pub async fn reconcile_project_usage(
        &self,
        project_id: ProjectId,
    ) -> DomainResult<ReconcileUsageResult> {
        self.with_conn(move |conn| {
            let tx = crate::storage::write_transaction(conn)
                .map_err(|error| storage_error(error.to_string()))?;
            let result = reconcile_project_usage_conn(&tx, project_id)?;
            tx.commit()
                .map_err(|error| storage_error(error.to_string()))?;
            Ok(result)
        })
        .await
    }

    pub async fn clear_history_before(
        &self,
        project_id: ProjectId,
        before: String,
    ) -> DomainResult<ClearHistoryResult> {
        let cutoff =
            time::OffsetDateTime::parse(&before, &time::format_description::well_known::Rfc3339)
                .map_err(|_| DomainError::invalid("before must be an RFC 3339 timestamp"))?
                .format(&time::format_description::well_known::Rfc3339)
                .map_err(|error| DomainError::invalid(error.to_string()))?;
        let cutoff_for_query = cutoff.clone();
        self.with_conn(move |conn| {
            let tx = crate::storage::write_transaction(conn)
                .map_err(|error| storage_error(error.to_string()))?;
            let exists: bool = tx
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM projects WHERE id=?1)",
                    params![project_id.get()],
                    |row| row.get(0),
                )
                .map_err(|error| storage_error(error.to_string()))?;
            if !exists {
                return Err(DomainError::not_found(format!(
                    "project {}",
                    project_id.get()
                )));
            }
            tx.execute(
                "DELETE FROM search_fts WHERE project_id=?1 AND exchange_id IN
                 (SELECT exchange_id FROM exchanges WHERE project_id=?1
                  AND julianday(started_at) < julianday(?2))",
                params![project_id.get(), cutoff_for_query],
            )
            .map_err(|error| storage_error(error.to_string()))?;
            // Bodies are shared by content, so note which ones the exchanges
            // being cleared use, then remove those nothing else references.
            let body_ids = crate::storage::bodies::exchange_body_ids(
                &tx,
                "project_id=?1 AND julianday(started_at) < julianday(?2)",
                params![project_id.get(), cutoff_for_query],
            )
            .map_err(|error| storage_error(error.to_string()))?;
            let deleted = tx
                .execute(
                    "DELETE FROM exchanges WHERE project_id=?1
                     AND julianday(started_at) < julianday(?2)",
                    params![project_id.get(), cutoff_for_query],
                )
                .map_err(|error| storage_error(error.to_string()))?;
            tx.execute(
                "DELETE FROM labels WHERE id NOT IN (SELECT label_id FROM exchange_labels)",
                [],
            )
            .map_err(|error| storage_error(error.to_string()))?;
            crate::storage::bodies::delete_unreferenced_bodies(&tx, &body_ids)
                .map_err(|error| storage_error(error.to_string()))?;
            crate::storage::delete_unused_header_values(&tx)
                .map_err(|error| storage_error(error.to_string()))?;
            reconcile_project_usage_conn(&tx, project_id)?;
            tx.commit()
                .map_err(|error| storage_error(error.to_string()))?;
            Ok(ClearHistoryResult {
                project_id,
                deleted_exchanges: deleted as u64,
                before: cutoff_for_query,
            })
        })
        .await
    }

    /// Create a consistent SQLite backup without stopping the daemon.
    pub async fn backup_to(&self, destination: PathBuf) -> DomainResult<PathBuf> {
        if self.path != Path::new(":memory:") && same_file_path(&self.path, &destination) {
            return Err(DomainError::invalid(
                "backup destination must differ from the database",
            ));
        }
        if let Some(parent) = destination.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|error| storage_error(format!("create backup directory: {error}")))?;
        }
        let source_path = self.path.clone();
        tokio::task::spawn_blocking(move || {
            let source = rusqlite::Connection::open(&source_path)
                .map_err(|error| storage_error(format!("open source database: {error}")))?;
            let mut target = rusqlite::Connection::open(&destination)
                .map_err(|error| storage_error(format!("open backup database: {error}")))?;
            let backup = rusqlite::backup::Backup::new(&source, &mut target)
                .map_err(|error| storage_error(format!("start database backup: {error}")))?;
            backup
                .run_to_completion(128, std::time::Duration::from_millis(10), None)
                .map_err(|error| storage_error(format!("database backup: {error}")))?;
            drop(backup);
            target
                .pragma_update(None, "journal_mode", "DELETE")
                .map_err(|error| {
                    storage_error(format!("finalize standalone database backup: {error}"))
                })?;
            drop(target);
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&destination, std::fs::Permissions::from_mode(0o600))
                    .map_err(|error| {
                        storage_error(format!("secure backup permissions: {error}"))
                    })?;
            }
            std::fs::File::open(&destination)
                .and_then(|file| file.sync_all())
                .map_err(|error| storage_error(format!("sync database backup: {error}")))?;
            Ok(destination)
        })
        .await
        .map_err(|error| storage_error(format!("database backup task: {error}")))?
    }

    pub async fn export_project(&self, project_id: ProjectId) -> DomainResult<ProjectArchive> {
        let project = self.get_project(project_id).await?;
        let request_rules = self.list_request_rules(project_id).await?;
        self.with_conn(move |conn| {
            let mut statement = conn
                .prepare(
                    "SELECT exchange_id, started_at, display_title, source, protocol, method, scheme,
                            authority, host, port, path, query, status_code, mime, completion,
                            capture_quality, header_representation, body_representation, cache_provenance,
                            transport_provenance, transport_profile, duration_ms, page_title, error_message,
                            parent_exchange_id, redirect_parent_id, request_body_id, response_body_id
                     FROM exchanges WHERE project_id=?1 ORDER BY exchange_id",
                )
                .map_err(|error| storage_error(error.to_string()))?;
            let rows = statement
                .query_map(params![project_id.get()], |row| {
                    Ok((
                        row.get::<_, i64>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, Option<String>>(2)?,
                        row.get::<_, String>(3)?,
                        row.get::<_, String>(4)?,
                        row.get::<_, String>(5)?,
                        row.get::<_, String>(6)?,
                        row.get::<_, String>(7)?,
                        row.get::<_, String>(8)?,
                        row.get::<_, i64>(9)?,
                        row.get::<_, String>(10)?,
                        row.get::<_, Option<String>>(11)?,
                        row.get::<_, Option<i64>>(12)?,
                        row.get::<_, Option<String>>(13)?,
                        row.get::<_, String>(14)?,
                        row.get::<_, String>(15)?,
                        row.get::<_, String>(16)?,
                        row.get::<_, String>(17)?,
                        row.get::<_, String>(18)?,
                        row.get::<_, Option<String>>(19)?,
                        row.get::<_, Option<String>>(20)?,
                        row.get::<_, Option<i64>>(21)?,
                        row.get::<_, Option<String>>(22)?,
                        row.get::<_, Option<String>>(23)?,
                        row.get::<_, Option<i64>>(24)?,
                        row.get::<_, Option<i64>>(25)?,
                        row.get::<_, Option<i64>>(26)?,
                        row.get::<_, Option<i64>>(27)?,
                    ))
                })
                .map_err(|error| storage_error(error.to_string()))?;
            let mut exchanges = Vec::new();
            for row in rows {
                let (
                    id,
                    started_at,
                    display_title,
                    source,
                    protocol,
                    method,
                    scheme,
                    authority,
                    host,
                    port,
                    path,
                    query,
                    status,
                    mime,
                    completion,
                    quality,
                    header_rep,
                    body_rep,
                    cache,
                    transport,
                    transport_profile,
                    duration_ms,
                    page_title,
                    error_message,
                    parent,
                    redirect_parent,
                    request_body_id,
                    response_body_id,
                ) = row.map_err(|error| storage_error(error.to_string()))?;
                let body = |body_id: Option<i64>| -> DomainResult<Option<Vec<u8>>> {
                    let Some(body_id) = body_id else {
                        return Ok(None);
                    };
                    let (codec, content): (String, Vec<u8>) = conn
                        .query_row(
                            "SELECT codec, content FROM bodies WHERE id=?1",
                            params![body_id],
                            |row| Ok((row.get(0)?, row.get(1)?)),
                        )
                        .map_err(|error| storage_error(error.to_string()))?;
                    crate::storage::bodies::decode_body(&codec, &content).map(Some)
                };
                exchanges.push(ArchivedExchange {
                    original_exchange_id: id,
                    started_at,
                    display_title,
                    annotation: load_archived_annotation(conn, project_id, ExchangeId(id))?,
                    findings: load_archived_findings(conn, project_id, ExchangeId(id))?,
                    applied_request_rules: load_applied_request_rules(
                        conn,
                        project_id,
                        ExchangeId(id),
                    )?,
                    exchange: NewExchange {
                        project_id,
                        source: parse_source(&source),
                        protocol,
                        method,
                        scheme,
                        authority,
                        host,
                        port: port as u16,
                        path,
                        query,
                        status_code: status.map(|value| value as u16),
                        mime,
                        completion: parse_completion(&completion),
                        capture_quality: parse_capture_quality(&quality),
                        header_representation: parse_header_rep(&header_rep),
                        body_representation: parse_body_rep(&body_rep),
                        cache_provenance: parse_cache_prov(&cache),
                        transport_provenance: transport.as_deref().map(parse_transport_prov),
                        transport_profile,
                        request_headers: load_headers(conn, project_id, ExchangeId(id), "request")?,
                        response_headers: load_headers(conn, project_id, ExchangeId(id), "response")?,
                        request_body: body(request_body_id)?,
                        response_body: body(response_body_id)?,
                        duration_ms,
                        lineage: ExchangeLineage {
                            parent_exchange_id: parent.map(ExchangeId),
                            redirect_parent_id: redirect_parent.map(ExchangeId),
                            ..Default::default()
                        },
                        page_title,
                        error_message,
                    },
                });
            }
            Ok(ProjectArchive {
                format: ARCHIVE_FORMAT.into(),
                version: ARCHIVE_VERSION,
                exported_at: now_rfc3339(),
                project: ArchivedProject {
                    name: project.name,
                    target_url: project.target_url,
                    scope: project.scope,
                    limits: project.limits,
                    default_browser_profile: project.default_browser_profile,
                    noise_policy: project.noise_policy,
                },
                request_rules,
                exchanges,
            })
        })
        .await
    }

    /// Import an archive as a new project. The import is all-or-nothing: the
    /// work runs in a task that finishes even if the caller goes away, and any
    /// failure deletes the partially built project before the error returns.
    pub async fn import_project(&self, archive: ProjectArchive) -> DomainResult<Project> {
        if archive.format != ARCHIVE_FORMAT || archive.version != ARCHIVE_VERSION {
            return Err(DomainError::invalid(
                "unsupported HuntProxy project archive",
            ));
        }
        crate::policy::TargetRef::from_url(&archive.project.target_url)?;
        let noise_policy = if archive.project.noise_policy.trim().is_empty() {
            NOISE_POLICY_DEFAULT.to_string()
        } else {
            validate_noise_policy(archive.project.noise_policy.trim())?
        };
        let db = self.clone();
        tokio::spawn(async move {
            let project = db
                .create_project_with_defaults(
                    CreateProjectRequest {
                        name: archive.project.name.clone(),
                        target_url: archive.project.target_url.clone(),
                        advanced: Some(archive.project.scope.clone()),
                    },
                    DEFAULT_PROJECT_DISK_BYTES,
                    Some(noise_policy),
                )
                .await?;
            match db.populate_imported_project(&project, archive).await {
                Ok(project) => Ok(project),
                Err(error) => Err(db.discard_failed_import(project.id, error).await),
            }
        })
        .await
        .map_err(|error| storage_error(format!("project import task failed: {error}")))?
    }

    async fn discard_failed_import(
        &self,
        project_id: ProjectId,
        error: DomainError,
    ) -> DomainError {
        match self.delete_project(project_id).await {
            Ok(()) => error,
            Err(cleanup) => {
                tracing::error!(project_id = project_id.get(), %cleanup, "failed to remove partially imported project");
                DomainError::new(
                    error.code(),
                    format!(
                        "{error}; the partially imported project {} could not be removed: {cleanup}",
                        project_id.get()
                    ),
                )
            }
        }
    }

    async fn populate_imported_project(
        &self,
        project: &Project,
        mut archive: ProjectArchive,
    ) -> DomainResult<Project> {
        let project = project.clone();
        self.update_project_scope(
            project.id,
            archive.project.scope.clone(),
            Some(archive.project.limits.clone()),
        )
        .await?;
        let mut rule_ids = HashMap::new();
        for rule in archive.request_rules {
            let old_id = rule.id;
            let created = self
                .create_request_rule(
                    project.id,
                    crate::request_rules::RequestRuleInput {
                        name: rule.name,
                        enabled: rule.enabled,
                        position: rule.position,
                        host_pattern: rule.host_pattern,
                        target: rule.target,
                        operation: rule.operation,
                        header_name: rule.header_name,
                        match_kind: rule.match_kind,
                        pattern: rule.pattern,
                        replacement: rule.replacement,
                        replace_all: rule.replace_all,
                        method: rule.method,
                        response_status: rule.response_status,
                        response_content_type: rule.response_content_type,
                        response_body: rule.response_body,
                    },
                )
                .await?;
            rule_ids.insert(old_id, created.id);
        }
        archive
            .exchanges
            .sort_by_key(|item| item.original_exchange_id);
        let mut ids = HashMap::new();
        for item in archive.exchanges {
            let old_parent = item
                .exchange
                .lineage
                .parent_exchange_id
                .map(ExchangeId::get);
            let old_redirect = item
                .exchange
                .lineage
                .redirect_parent_id
                .map(ExchangeId::get);
            let mut exchange = item.exchange;
            exchange.project_id = project.id;
            exchange.lineage.parent_exchange_id = old_parent
                .and_then(|id| ids.get(&id).copied())
                .map(ExchangeId);
            exchange.lineage.redirect_parent_id = old_redirect
                .and_then(|id| ids.get(&id).copied())
                .map(ExchangeId);
            exchange.lineage.reply_tab_id = None;
            exchange.lineage.fuzz_job_id = None;
            exchange.lineage.fuzz_case_id = None;
            exchange.lineage.browser_session_id = None;
            exchange.lineage.browser_action_id = None;
            exchange.lineage.capture_session_id = None;
            let new_id = self.insert_exchange(exchange).await?;
            self.record_exchange_request_rules(
                project.id,
                new_id,
                item.applied_request_rules
                    .into_iter()
                    .map(|applied| crate::request_rules::AppliedRequestRule {
                        id: rule_ids.get(&applied.id).copied().unwrap_or(applied.id),
                        name: applied.name,
                    })
                    .collect(),
            )
            .await?;
            ids.insert(item.original_exchange_id, new_id.get());
            let timestamp = item.started_at.clone();
            let title = item.display_title.clone();
            self.with_conn(move |conn| {
                conn.execute(
                    "UPDATE exchanges SET started_at=?1, display_title=?2 WHERE project_id=?3 AND exchange_id=?4",
                    params![timestamp, title, project.id.get(), new_id.get()],
                )
                .map_err(|error| storage_error(error.to_string()))?;
                Ok(())
            })
            .await?;
            if let Some(annotation) = item.annotation {
                self.upsert_annotation(
                    project.id,
                    new_id,
                    AnnotationUpdate {
                        display_title: annotation.display_title,
                        note: annotation.note,
                        labels: annotation.labels,
                        expected_revision: Some(0),
                    },
                )
                .await?;
            }
            for finding in item.findings {
                self.create_finding(project.id, new_id, finding.title, finding.description)
                    .await?;
            }
        }
        self.get_project(project.id).await
    }
}

pub(crate) fn reconcile_project_usage_conn(
    conn: &rusqlite::Connection,
    project_id: ProjectId,
) -> DomainResult<ReconcileUsageResult> {
    let exists: bool = conn
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM projects WHERE id=?1)",
            params![project_id.get()],
            |row| row.get(0),
        )
        .map_err(|error| storage_error(error.to_string()))?;
    if !exists {
        return Err(DomainError::not_found(format!(
            "project {}",
            project_id.get()
        )));
    }
    let previous: i64 = conn
        .query_row(
            "SELECT accounted_bytes FROM project_usage WHERE project_id=?1",
            params![project_id.get()],
            |row| row.get(0),
        )
        .optional()
        .map_err(|error| storage_error(error.to_string()))?
        .unwrap_or(0);

    // Rebuild per-project unique stored body references from live exchanges.
    conn.execute(
        "DELETE FROM project_body_refs WHERE project_id=?1",
        params![project_id.get()],
    )
    .map_err(|error| storage_error(error.to_string()))?;
    conn.execute(
        "INSERT INTO project_body_refs (project_id, body_id, byte_len, ref_count)
         SELECT ?1, refs.body_id,
                CASE WHEN b.original_length > 0 THEN b.original_length ELSE 0 END,
                COUNT(*)
           FROM (
               SELECT exchange_id, request_body_id AS body_id
                 FROM exchanges
                WHERE project_id=?1 AND request_body_id IS NOT NULL
               UNION
               SELECT exchange_id, response_body_id AS body_id
                 FROM exchanges
                WHERE project_id=?1 AND response_body_id IS NOT NULL
           ) refs
           JOIN bodies b ON b.id = refs.body_id
          GROUP BY refs.body_id",
        params![project_id.get()],
    )
    .map_err(|error| storage_error(error.to_string()))?;

    let (count, request, response, exchange_overhead): (i64, i64, i64, i64) = conn
        .query_row(
            "SELECT COUNT(*),
                    COALESCE(SUM(CASE WHEN request_length > 0 THEN request_length ELSE 0 END), 0),
                    COALESCE(SUM(CASE WHEN response_length > 0 THEN response_length ELSE 0 END), 0),
                    COALESCE(SUM(
                        ?2
                        + length(CAST(protocol AS BLOB)) + length(CAST(method AS BLOB))
                        + length(CAST(scheme AS BLOB)) + length(CAST(authority AS BLOB))
                        + length(CAST(host AS BLOB)) + length(CAST(path AS BLOB))
                        + COALESCE(length(CAST(query AS BLOB)), 0)
                        + COALESCE(length(CAST(mime AS BLOB)), 0)
                        + COALESCE(length(CAST(transport_profile AS BLOB)), 0)
                        + COALESCE(length(CAST(page_title AS BLOB)), 0)
                        + COALESCE(length(CAST(error_message AS BLOB)), 0)
                    ), 0)
             FROM exchanges WHERE project_id=?1",
            params![
                project_id.get(),
                crate::storage::exchanges::EXCHANGE_ACCOUNTING_OVERHEAD as i64
            ],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        )
        .map_err(|error| storage_error(error.to_string()))?;
    let (header_bytes, header_accounted): (i64, i64) = conn
        .query_row(
            "SELECT COALESCE(SUM(length(CAST(name AS BLOB)) + length(CAST(value AS BLOB))), 0),
                    COALESCE(SUM(?2 + length(CAST(name AS BLOB)) + length(CAST(value AS BLOB))), 0)
             FROM message_headers WHERE project_id=?1",
            params![
                project_id.get(),
                crate::storage::exchanges::HEADER_ACCOUNTING_OVERHEAD as i64
            ],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .map_err(|error| storage_error(error.to_string()))?;
    let unique_body_bytes: i64 = conn
        .query_row(
            "SELECT COALESCE(SUM(byte_len), 0) FROM project_body_refs WHERE project_id=?1",
            params![project_id.get()],
            |row| row.get(0),
        )
        .map_err(|error| storage_error(error.to_string()))?;
    let accounted = exchange_overhead
        .saturating_add(header_accounted)
        .saturating_add(unique_body_bytes)
        .max(0);
    conn.execute(
        "INSERT INTO project_usage (
            project_id, exchange_count, request_body_bytes, response_body_bytes,
            header_bytes, accounted_bytes, updated_at
         ) VALUES (?1,?2,?3,?4,?5,?6,?7)
         ON CONFLICT(project_id) DO UPDATE SET
            exchange_count=excluded.exchange_count,
            request_body_bytes=excluded.request_body_bytes,
            response_body_bytes=excluded.response_body_bytes,
            header_bytes=excluded.header_bytes,
            accounted_bytes=excluded.accounted_bytes,
            updated_at=excluded.updated_at",
        params![
            project_id.get(),
            count.max(0),
            request.max(0),
            response.max(0),
            header_bytes.max(0),
            accounted,
            now_rfc3339(),
        ],
    )
    .map_err(|error| storage_error(error.to_string()))?;
    Ok(ReconcileUsageResult {
        project_id,
        previous_accounted_bytes: previous.max(0) as u64,
        accounted_bytes: accounted as u64,
        changed: previous != accounted,
    })
}

fn load_archived_annotation(
    conn: &rusqlite::Connection,
    project_id: ProjectId,
    exchange_id: ExchangeId,
) -> DomainResult<Option<ArchivedAnnotation>> {
    let row = conn
        .query_row(
            "SELECT display_title, note FROM annotations WHERE project_id=?1 AND exchange_id=?2",
            params![project_id.get(), exchange_id.get()],
            |row| {
                Ok((
                    row.get::<_, Option<String>>(0)?,
                    row.get::<_, Option<String>>(1)?,
                ))
            },
        )
        .optional()
        .map_err(|error| storage_error(error.to_string()))?;
    let Some((display_title, note)) = row else {
        return Ok(None);
    };
    let labels = crate::storage::annotations::load_labels_conn(conn, project_id, exchange_id)?;
    Ok(Some(ArchivedAnnotation {
        display_title,
        note,
        labels,
    }))
}

fn load_archived_findings(
    conn: &rusqlite::Connection,
    project_id: ProjectId,
    exchange_id: ExchangeId,
) -> DomainResult<Vec<ArchivedFinding>> {
    let mut statement = conn
        .prepare(
            "SELECT title, description FROM findings WHERE project_id=?1 AND exchange_id=?2 ORDER BY id",
        )
        .map_err(|error| storage_error(error.to_string()))?;
    let rows = statement
        .query_map(params![project_id.get(), exchange_id.get()], |row| {
            Ok(ArchivedFinding {
                title: row.get(0)?,
                description: row.get(1)?,
            })
        })
        .map_err(|error| storage_error(error.to_string()))?;
    rows.collect::<Result<Vec<_>, _>>()
        .map_err(|error| storage_error(error.to_string()))
}

fn load_applied_request_rules(
    conn: &rusqlite::Connection,
    project_id: ProjectId,
    exchange_id: ExchangeId,
) -> DomainResult<Vec<crate::request_rules::AppliedRequestRule>> {
    let mut statement = conn
        .prepare(
            "SELECT rule_id, rule_name FROM exchange_request_rules
             WHERE project_id=?1 AND exchange_id=?2 ORDER BY rule_id",
        )
        .map_err(|error| storage_error(error.to_string()))?;
    let rows = statement
        .query_map(params![project_id.get(), exchange_id.get()], |row| {
            Ok(crate::request_rules::AppliedRequestRule {
                id: row.get(0)?,
                name: row.get(1)?,
            })
        })
        .map_err(|error| storage_error(error.to_string()))?;
    rows.collect::<Result<Vec<_>, _>>()
        .map_err(|error| storage_error(error.to_string()))
}

fn same_file_path(left: &Path, right: &Path) -> bool {
    match (left.canonicalize(), right.canonicalize()) {
        (Ok(left), Ok(right)) => left == right,
        _ => left == right,
    }
}

fn storage_error(message: impl Into<String>) -> DomainError {
    DomainError::new(ErrorCode::StorageError, message.into())
}

pub(crate) fn missing_usage_or_project(
    conn: &rusqlite::Connection,
    project_id: ProjectId,
) -> DomainError {
    let exists = conn
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM projects WHERE id=?1)",
            params![project_id.get()],
            |row| row.get::<_, bool>(0),
        )
        .unwrap_or(false);
    if exists {
        DomainError::new(
            ErrorCode::StorageError,
            "project usage counter missing; run `HuntProxy project reconcile`",
        )
    } else {
        DomainError::not_found(format!("project {}", project_id.get()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn project_request(name: &str) -> CreateProjectRequest {
        CreateProjectRequest {
            name: name.into(),
            target_url: "https://example.test/".into(),
            advanced: None,
        }
    }

    fn exchange(project_id: ProjectId) -> NewExchange {
        NewExchange {
            project_id,
            source: ExchangeSource::Reply,
            protocol: "HTTP/1.1".into(),
            method: "GET".into(),
            scheme: "https".into(),
            authority: "example.test".into(),
            host: "example.test".into(),
            port: 443,
            path: "/one".into(),
            query: None,
            status_code: Some(200),
            mime: Some("text/plain".into()),
            completion: CompletionState::Complete,
            capture_quality: CaptureQuality::Semantic,
            header_representation: HeaderRepresentation::Semantic,
            body_representation: BodyRepresentation::SemanticEncoded,
            cache_provenance: CacheProvenance::None,
            transport_provenance: Some(TransportProvenance::SemanticProxy),
            transport_profile: None,
            request_headers: vec![HeaderEntry {
                name: "Cookie".into(),
                value: b"sid=secret".to_vec(),
                ordinal: 0,
            }],
            response_headers: vec![],
            request_body: None,
            response_body: Some(b"hello".to_vec()),
            duration_ms: Some(4),
            lineage: ExchangeLineage::default(),
            page_title: None,
            error_message: None,
        }
    }

    fn exchange_with_bodies(project_id: ProjectId, request: &str, response: &str) -> NewExchange {
        NewExchange {
            request_body: Some(request.as_bytes().to_vec()),
            response_body: Some(response.as_bytes().to_vec()),
            ..exchange(project_id)
        }
    }

    async fn stored_bodies(db: &Db) -> Vec<String> {
        db.with_conn(|conn| {
            let mut statement = conn
                .prepare("SELECT codec, content FROM bodies ORDER BY id")
                .map_err(|error| storage_error(error.to_string()))?;
            let rows = statement
                .query_map([], |row| {
                    Ok((row.get::<_, String>(0)?, row.get::<_, Vec<u8>>(1)?))
                })
                .map_err(|error| storage_error(error.to_string()))?;
            let mut bodies = Vec::new();
            for row in rows {
                let (codec, content) = row.map_err(|error| storage_error(error.to_string()))?;
                let body = crate::storage::bodies::decode_body(&codec, &content)?;
                bodies.push(String::from_utf8(body).unwrap());
            }
            bodies.sort();
            Ok(bodies)
        })
        .await
        .unwrap()
    }

    #[tokio::test]
    async fn deleting_a_project_removes_its_bodies_and_keeps_those_another_project_shares() {
        let db = Db::open_in_memory().await.unwrap();
        let doomed = db.create_project(project_request("Doomed")).await.unwrap();
        let kept = db.create_project(project_request("Kept")).await.unwrap();
        // "shared" is a response in one project and a request in the other.
        db.insert_exchange(exchange_with_bodies(doomed.id, "doomed request", "shared"))
            .await
            .unwrap();
        db.insert_exchange(exchange_with_bodies(
            doomed.id,
            "doomed request",
            "doomed only",
        ))
        .await
        .unwrap();
        let kept_exchange = db
            .insert_exchange(exchange_with_bodies(kept.id, "shared", "kept only"))
            .await
            .unwrap();
        assert_eq!(
            stored_bodies(&db).await,
            ["doomed only", "doomed request", "kept only", "shared"]
        );

        db.delete_project(doomed.id).await.unwrap();

        assert_eq!(stored_bodies(&db).await, ["kept only", "shared"]);
        for (side, expected) in [
            (MessageSide::Request, "shared"),
            (MessageSide::Response, "kept only"),
        ] {
            let body = db
                .load_raw_body(kept.id, kept_exchange, side)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(body, expected.as_bytes());
        }
    }

    #[tokio::test]
    async fn clearing_history_removes_only_bodies_that_nothing_newer_uses() {
        let db = Db::open_in_memory().await.unwrap();
        let project = db.create_project(project_request("History")).await.unwrap();
        let other = db.create_project(project_request("Other")).await.unwrap();
        let old = db
            .insert_exchange(exchange_with_bodies(project.id, "old request", "reused"))
            .await
            .unwrap();
        db.insert_exchange(exchange_with_bodies(
            other.id,
            "other request",
            "old request",
        ))
        .await
        .unwrap();
        // Everything stored so far is older than the cutoff.
        db.with_conn(move |conn| {
            conn.execute(
                "UPDATE exchanges SET started_at='2020-01-01T00:00:00Z'
                 WHERE project_id=?1 AND exchange_id=?2",
                params![project.id.get(), old.get()],
            )
            .map_err(|error| storage_error(error.to_string()))?;
            Ok(())
        })
        .await
        .unwrap();
        db.insert_exchange(exchange_with_bodies(project.id, "new request", "reused"))
            .await
            .unwrap();

        let cleared = db
            .clear_history_before(project.id, "2021-01-01T00:00:00Z".into())
            .await
            .unwrap();

        assert_eq!(cleared.deleted_exchanges, 1);
        // "old request" is still another project's response, and "reused" is
        // still this project's newer response.
        assert_eq!(
            stored_bodies(&db).await,
            ["new request", "old request", "other request", "reused"]
        );
        db.delete_project(other.id).await.unwrap();
        assert_eq!(stored_bodies(&db).await, ["new request", "reused"]);
    }

    #[tokio::test]
    async fn lifecycle_round_trip_and_clear() {
        let db = Db::open_in_memory().await.unwrap();
        let project = db
            .create_project(project_request("Original"))
            .await
            .unwrap();
        assert_eq!(project.target_url, "https://example.test/");
        let id = db.insert_exchange(exchange(project.id)).await.unwrap();
        db.upsert_annotation(
            project.id,
            id,
            AnnotationUpdate {
                display_title: Some("Evidence".into()),
                note: Some("note".into()),
                labels: vec!["api".into()],
                expected_revision: Some(0),
            },
        )
        .await
        .unwrap();
        db.create_finding(project.id, id, "Finding".into(), "Description".into())
            .await
            .unwrap();
        let usage = db.project_usage(project.id).await.unwrap();
        assert_eq!(usage.exchange_count, 1);
        assert_eq!(usage.quota_used_bytes, usage.approximate_total_bytes);
        assert_eq!(usage.quota_basis, "deduplicated_capture_bytes");
        assert_eq!(usage.max_disk_bytes, 2_147_483_648);
        assert_eq!(
            usage.quota_remaining_bytes,
            usage.max_disk_bytes - usage.quota_used_bytes
        );
        let original_accounted = usage.approximate_total_bytes;
        db.with_conn(move |conn| {
            conn.execute(
                "UPDATE project_usage SET accounted_bytes=1 WHERE project_id=?1",
                params![project.id.get()],
            )
            .map_err(|error| storage_error(error.to_string()))?;
            Ok(())
        })
        .await
        .unwrap();
        let repaired = db.reconcile_project_usage(project.id).await.unwrap();
        assert!(repaired.changed);
        assert_eq!(repaired.previous_accounted_bytes, 1);
        assert_eq!(repaired.accounted_bytes, original_accounted);
        db.with_conn(move |conn| {
            conn.execute(
                "DELETE FROM project_usage WHERE project_id=?1",
                params![project.id.get()],
            )
            .map_err(|error| storage_error(error.to_string()))?;
            Ok(())
        })
        .await
        .unwrap();
        let missing = db.project_usage(project.id).await.unwrap_err();
        assert_eq!(missing.code(), ErrorCode::StorageError);
        assert!(missing.to_string().contains("project reconcile"));
        db.reconcile_project_usage(project.id).await.unwrap();
        let archive = db.export_project(project.id).await.unwrap();
        let imported = db.import_project(archive).await.unwrap();
        assert_eq!(
            db.project_usage(imported.id).await.unwrap().exchange_count,
            1
        );
        assert_eq!(db.list_findings(imported.id).await.unwrap().len(), 1);
        let headers = db
            .load_raw_headers(imported.id, ExchangeId(1), MessageSide::Request)
            .await
            .unwrap();
        assert!(headers.iter().any(|header| header.value == b"sid=secret"));
        let cleared = db
            .clear_history_before(imported.id, "9999-01-01T00:00:00Z".into())
            .await
            .unwrap();
        assert_eq!(cleared.deleted_exchanges, 1);
        db.delete_project(project.id).await.unwrap();
        assert!(db.get_project(project.id).await.is_err());
    }

    #[tokio::test]
    async fn failed_project_import_leaves_nothing_behind() {
        let db = Db::open_in_memory().await.unwrap();
        let project = db.create_project(project_request("Source")).await.unwrap();
        db.insert_exchange(exchange(project.id)).await.unwrap();
        db.insert_exchange(exchange(project.id)).await.unwrap();
        let mut archive = db.export_project(project.id).await.unwrap();
        archive.project.name = "Half imported".into();
        // The first exchange imports fine; the second fails validation.
        archive.exchanges[1].findings.push(ArchivedFinding {
            title: String::new(),
            description: "invalid".into(),
        });

        let counts = |db: Db| async move {
            db.with_conn(|conn| {
                let count = |sql: &str| -> DomainResult<i64> {
                    conn.query_row(sql, [], |row| row.get(0))
                        .map_err(|error| storage_error(error.to_string()))
                };
                Ok((
                    count("SELECT COUNT(*) FROM projects")?,
                    count("SELECT COUNT(*) FROM exchanges")?,
                    count("SELECT COUNT(*) FROM bodies")?,
                    count("SELECT COUNT(*) FROM search_fts")?,
                    count("SELECT COUNT(*) FROM project_seq")?,
                ))
            })
            .await
            .unwrap()
        };
        let before = counts(db.clone()).await;
        let error = db.import_project(archive).await.unwrap_err();
        assert_eq!(error.code(), ErrorCode::InvalidArgument);
        assert_eq!(counts(db.clone()).await, before);
        let projects = db.list_projects().await.unwrap();
        assert_eq!(projects.len(), 1);
        assert_eq!(projects[0].name, "Source");
    }

    #[tokio::test]
    async fn history_cutoff_compares_rfc3339_offsets_chronologically() {
        let db = Db::open_in_memory().await.unwrap();
        let project = db.create_project(project_request("Offsets")).await.unwrap();
        let older = db.insert_exchange(exchange(project.id)).await.unwrap();
        let newer = db.insert_exchange(exchange(project.id)).await.unwrap();
        db.with_conn(move |conn| {
            conn.execute(
                "UPDATE exchanges SET started_at=?1 WHERE exchange_id=?2",
                params!["2026-01-01T00:30:00+01:00", older.get()],
            )
            .map_err(|error| storage_error(error.to_string()))?;
            conn.execute(
                "UPDATE exchanges SET started_at=?1 WHERE exchange_id=?2",
                params!["2025-12-31T23:30:00-01:00", newer.get()],
            )
            .map_err(|error| storage_error(error.to_string()))?;
            Ok(())
        })
        .await
        .unwrap();

        let result = db
            .clear_history_before(project.id, "2026-01-01T00:00:00Z".into())
            .await
            .unwrap();

        assert_eq!(result.deleted_exchanges, 1);
        assert_eq!(
            db.project_usage(project.id).await.unwrap().exchange_count,
            1
        );
    }

    #[tokio::test]
    async fn clearing_history_drops_unreferenced_body_refs_and_reclaims_quota() {
        let db = Db::open_in_memory().await.unwrap();
        let project = db.create_project(project_request("Reclaim")).await.unwrap();
        let other = db.create_project(project_request("Other")).await.unwrap();
        let old_only_body = "x".repeat(80_000);
        let shared_newer_body = "y".repeat(60_000);

        let old_id = db
            .insert_exchange(exchange_with_bodies(
                project.id,
                &old_only_body,
                &shared_newer_body,
            ))
            .await
            .unwrap();
        // Another project also holds `old_only_body` so the `bodies` row stays
        // in SQLite after `project` clears its old history; `project` must
        // still drop its own `project_body_refs` row and reclaim quota.
        db.insert_exchange(exchange_with_bodies(other.id, &old_only_body, "other"))
            .await
            .unwrap();
        db.with_conn(move |conn| {
            conn.execute(
                "UPDATE exchanges SET started_at='2020-01-01T00:00:00Z'
                 WHERE project_id=?1 AND exchange_id=?2",
                params![project.id.get(), old_id.get()],
            )
            .map_err(|error| storage_error(error.to_string()))?;
            Ok(())
        })
        .await
        .unwrap();
        db.insert_exchange(exchange_with_bodies(project.id, "tiny", &shared_newer_body))
            .await
            .unwrap();

        let before = db.project_usage(project.id).await.unwrap();
        assert!(
            !db.reconcile_project_usage(project.id)
                .await
                .unwrap()
                .changed
        );

        let cleared = db
            .clear_history_before(project.id, "2021-01-01T00:00:00Z".into())
            .await
            .unwrap();
        assert_eq!(cleared.deleted_exchanges, 1);

        let after = db.project_usage(project.id).await.unwrap();
        assert_eq!(after.exchange_count, 1);
        // Reclaimed the 80_000-byte old-only body plus the deleted exchange's
        // metadata/header overhead, while keeping the 60_000-byte shared body.
        assert!(before.quota_used_bytes - after.quota_used_bytes > 80_000);
        assert!(after.quota_used_bytes > 60_000);
        assert!(
            !db.reconcile_project_usage(project.id)
                .await
                .unwrap()
                .changed
        );

        let refs: Vec<(i64, i64)> = db
            .with_conn(move |conn| {
                let mut stmt = conn
                    .prepare(
                        "SELECT byte_len, ref_count FROM project_body_refs
                         WHERE project_id=?1 ORDER BY byte_len",
                    )
                    .map_err(|error| storage_error(error.to_string()))?;
                let rows = stmt
                    .query_map(params![project.id.get()], |row| {
                        Ok((row.get(0)?, row.get(1)?))
                    })
                    .map_err(|error| storage_error(error.to_string()))?;
                rows.collect::<Result<_, _>>()
                    .map_err(|error| storage_error(error.to_string()))
            })
            .await
            .unwrap();
        // Only "tiny" (4 bytes, ref 1) and shared_newer_body (60_000 bytes, ref 1) remain.
        assert_eq!(refs, vec![(4, 1), (60_000, 1)]);
        // Other project's usage and body refs remain intact.
        assert!(!db.reconcile_project_usage(other.id).await.unwrap().changed);
        assert!(db.project_usage(other.id).await.unwrap().quota_used_bytes > 80_000);
    }

    #[tokio::test]
    async fn json_archive_import_restores_and_validates_noise_policy() {
        let db = Db::open_in_memory().await.unwrap();
        let project = db
            .create_project_with_defaults(
                project_request("Full policy"),
                DEFAULT_PROJECT_DISK_BYTES,
                Some(NOISE_POLICY_FULL.into()),
            )
            .await
            .unwrap();
        assert_eq!(project.noise_policy, NOISE_POLICY_FULL);

        let archive = db.export_project(project.id).await.unwrap();
        assert_eq!(archive.project.noise_policy, NOISE_POLICY_FULL);
        let imported = db.import_project(archive.clone()).await.unwrap();
        assert_eq!(imported.noise_policy, NOISE_POLICY_FULL);

        // Legacy archive with empty noise_policy defaults to "default".
        let mut legacy = archive.clone();
        legacy.project.noise_policy = String::new();
        let imported_legacy = db.import_project(legacy).await.unwrap();
        assert_eq!(imported_legacy.noise_policy, NOISE_POLICY_DEFAULT);

        // Invalid noise_policy is rejected before creating a project.
        let mut invalid = archive;
        invalid.project.noise_policy = "bogus".into();
        let count_before = db.list_projects().await.unwrap().len();
        let error = db.import_project(invalid).await.unwrap_err();
        assert_eq!(error.code(), ErrorCode::InvalidArgument);
        assert_eq!(db.list_projects().await.unwrap().len(), count_before);
    }
}
