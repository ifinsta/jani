//! Fleet health and queueing: the coordinator's state machine for hosts and queued work.
//!
//! This is the single-writer logic a coordinator needs: a registry of hosts with capacity and
//! heartbeats, a bounded queue shared fairly between tenants, leases fenced by a host epoch and a
//! per-job attempt number, failover when a host disappears, and the numbers an operator needs to see
//! (capacity, queue depth, wait time, incidents).
//!
//! What it is not: it opens no network port and hosts do not talk to this store directly. SQLite on one
//! machine is the single writer; a coordinator process in front of it would carry heartbeats and claims
//! from other machines. Cross-host split-brain behaviour is therefore only argued by the fencing rules
//! below and exercised in tests with simulated hosts, not proven across real machines.
//!
//! Rules that matter:
//! * **Fencing.** Registering a host again bumps its epoch. Heartbeats, claims and completions must
//!   carry the current epoch, and a completion must carry the current attempt number, so a host that
//!   was declared lost and later wakes up cannot finish, or re-finish, work that moved on.
//! * **No blind retries.** When a host is lost, a job is requeued only if it was enqueued as
//!   `retry_safe`. Anything else becomes `lost_uncertain` and waits for a person, because it may have
//!   had effects. Retry-safe jobs are also capped by `max_attempts`.
//! * **Fair share.** The next job goes to the tenant with the fewest running jobs, oldest first, so a
//!   tenant with a long backlog cannot starve one with a single job. An optional per-tenant running cap
//!   bounds a tenant even when the fleet is idle.
//! * **Bounded.** The queue has a global and a per-tenant limit; beyond it, enqueue is refused.
use super::{id, sql, DispatchStore, Result};
use rusqlite::{params, Connection, OptionalExtension, Transaction};
use serde::Serialize;

pub(super) fn setup(db: &Connection) -> Result<()> {
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS fleet_host(
           host TEXT PRIMARY KEY, region TEXT NOT NULL DEFAULT '',
           capacity INTEGER NOT NULL CHECK(capacity BETWEEN 1 AND 10000),
           state TEXT NOT NULL CHECK(state IN ('active','draining','lost','retired')),
           epoch INTEGER NOT NULL, last_beat INTEGER NOT NULL, registered_at INTEGER NOT NULL);
         CREATE TABLE IF NOT EXISTS fleet_job(
           tenant TEXT NOT NULL, department TEXT NOT NULL, job TEXT NOT NULL,
           state TEXT NOT NULL CHECK(state IN
             ('queued','running','done','failed','cancelled','lost_uncertain')),
           retry_safe INTEGER NOT NULL, attempts INTEGER NOT NULL DEFAULT 0,
           enqueued_at INTEGER NOT NULL, started_at INTEGER, host TEXT, host_epoch INTEGER,
           lease_expires INTEGER, finished_at INTEGER, wait_secs INTEGER,
           PRIMARY KEY(tenant,job));
         CREATE INDEX IF NOT EXISTS fleet_job_state ON fleet_job(state,enqueued_at);
         CREATE TABLE IF NOT EXISTS fleet_tenant_cap(
           tenant TEXT PRIMARY KEY, max_running INTEGER NOT NULL CHECK(max_running>=0));
         CREATE TABLE IF NOT EXISTS fleet_incident(
           seq INTEGER PRIMARY KEY AUTOINCREMENT, at INTEGER NOT NULL, kind TEXT NOT NULL,
           tenant TEXT NOT NULL DEFAULT '', job TEXT NOT NULL DEFAULT '', host TEXT NOT NULL DEFAULT '',
           detail TEXT NOT NULL DEFAULT '');
         CREATE TRIGGER IF NOT EXISTS fleet_incident_no_update BEFORE UPDATE ON fleet_incident
           BEGIN SELECT RAISE(ABORT,'fleet incidents are append-only'); END;
         CREATE TRIGGER IF NOT EXISTS fleet_incident_no_delete BEFORE DELETE ON fleet_incident
           BEGIN SELECT RAISE(ABORT,'fleet incidents are append-only'); END;",
    )
    .map_err(sql)
}

/// Bounds for [`DispatchStore::fleet_enqueue`].
#[derive(Clone, Copy, Debug)]
pub struct QueueLimits {
    pub max_queued: u32,
    pub max_queued_per_tenant: u32,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FleetClaim {
    pub tenant: String,
    pub department: String,
    pub job: String,
    pub attempt: u32,
    pub host: String,
    pub host_epoch: u64,
    pub lease_expires: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ReapReport {
    pub hosts_lost: u32,
    pub requeued: u32,
    pub failed: u32,
    pub uncertain: u32,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HostStatus {
    pub host: String,
    pub state: String,
    pub capacity: u32,
    pub running: u32,
    pub seconds_since_beat: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TenantQueue {
    pub tenant: String,
    pub queued: u32,
    pub running: u32,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FleetStatus {
    pub hosts: Vec<HostStatus>,
    pub active_capacity: u32,
    pub running: u32,
    pub queued: u32,
    pub oldest_queued_wait_secs: u64,
    pub queued_over_slo: u32,
    /// Mean and maximum wait of jobs started in the window, or zero if none started.
    pub recent_mean_wait_secs: f64,
    pub recent_max_wait_secs: u64,
    pub needs_review: u32,
    pub tenants: Vec<TenantQueue>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FleetIncident {
    pub seq: u64,
    pub at: u64,
    pub kind: String,
    pub tenant: String,
    pub job: String,
    pub host: String,
    pub detail: String,
}

fn incident(
    tx: &Connection,
    at: u64,
    kind: &str,
    tenant: &str,
    job: &str,
    host: &str,
    detail: &str,
) -> Result<()> {
    tx.execute(
        "INSERT INTO fleet_incident(at,kind,tenant,job,host,detail) VALUES(?1,?2,?3,?4,?5,?6)",
        params![at as i64, kind, tenant, job, host, detail],
    )
    .map_err(sql)?;
    Ok(())
}

/// Moves every running job of one host (or whose lease expired) off it, applying the retry rules.
fn fail_over(
    tx: &Transaction<'_>,
    host: Option<&str>,
    now: u64,
    max_attempts: u32,
    report: &mut ReapReport,
) -> Result<()> {
    let victims: Vec<(String, String, bool, u32, String)> = {
        let mut s = tx
            .prepare(
                "SELECT tenant,job,retry_safe,attempts,COALESCE(host,'') FROM fleet_job
                 WHERE state='running' AND ((?1 IS NOT NULL AND host=?1)
                   OR (?1 IS NULL AND lease_expires IS NOT NULL AND lease_expires<?2))",
            )
            .map_err(sql)?;
        let rows = s
            .query_map(params![host, now as i64], |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get::<_, i64>(2)? != 0,
                    r.get::<_, u32>(3)?,
                    r.get(4)?,
                ))
            })
            .map_err(sql)?;
        rows.collect::<rusqlite::Result<_>>().map_err(sql)?
    };
    for (tenant, job, retry_safe, attempts, was_on) in victims {
        let (state, kind) = if !retry_safe {
            report.uncertain += 1;
            ("lost_uncertain", "job_lost_uncertain")
        } else if attempts >= max_attempts {
            report.failed += 1;
            ("failed", "job_failed_attempts")
        } else {
            report.requeued += 1;
            ("queued", "job_requeued")
        };
        let requeue = state == "queued";
        tx.execute(
            "UPDATE fleet_job SET state=?3,
               host=CASE WHEN ?4 THEN NULL ELSE host END,
               host_epoch=CASE WHEN ?4 THEN NULL ELSE host_epoch END,
               lease_expires=NULL, started_at=CASE WHEN ?4 THEN NULL ELSE started_at END,
               finished_at=CASE WHEN ?4 THEN NULL ELSE ?5 END
             WHERE tenant=?1 AND job=?2 AND state='running'",
            params![tenant, job, state, requeue, now as i64],
        )
        .map_err(sql)?;
        incident(
            tx,
            now,
            kind,
            &tenant,
            &job,
            &was_on,
            &format!("attempt {attempts}"),
        )?;
    }
    Ok(())
}

fn host_row(tx: &Connection, host: &str) -> Result<Option<(String, u64, u32, u64)>> {
    tx.query_row(
        "SELECT state,epoch,capacity,last_beat FROM fleet_host WHERE host=?1",
        [host],
        |r| {
            Ok((
                r.get(0)?,
                r.get::<_, i64>(1)? as u64,
                r.get(2)?,
                r.get::<_, i64>(3)? as u64,
            ))
        },
    )
    .optional()
    .map_err(sql)
}

impl DispatchStore {
    /// Registers a host, or re-registers it with a new epoch. Re-registration fences the old epoch:
    /// anything still running under it is failed over by the retry rules.
    pub fn fleet_register_host(
        &mut self,
        host: &str,
        region: &str,
        capacity: u32,
        now: u64,
        max_attempts: u32,
    ) -> Result<u64> {
        if !id(host)
            || (!region.is_empty() && !id(region))
            || !(1..=10_000).contains(&capacity)
            || !(1..=100).contains(&max_attempts)
        {
            return Err("FLEET_REQUEST_INVALID".into());
        }
        let tx = self.tx()?;
        let epoch = match host_row(&tx, host)? {
            None => {
                tx.execute(
                    "INSERT INTO fleet_host(host,region,capacity,state,epoch,last_beat,registered_at)
                     VALUES(?1,?4,?2,'active',1,?3,?3)",
                    params![host, capacity, now as i64, region],
                )
                .map_err(sql)?;
                1
            }
            Some((_, old, ..)) => {
                let mut report = ReapReport::default();
                fail_over(&tx, Some(host), now, max_attempts, &mut report)?;
                tx.execute(
                    "UPDATE fleet_host SET capacity=?2,state='active',epoch=?3,last_beat=?4,registered_at=?4,region=?5
                     WHERE host=?1",
                    params![host, capacity, (old + 1) as i64, now as i64, region],
                )
                .map_err(sql)?;
                old + 1
            }
        };
        incident(
            &tx,
            now,
            "host_registered",
            "",
            "",
            host,
            &format!("epoch {epoch}"),
        )?;
        tx.commit().map_err(sql)?;
        Ok(epoch)
    }

    /// Records liveness and renews the leases of the host's running jobs. A lost, retired or
    /// stale-epoch host is refused and must register again.
    pub fn fleet_heartbeat(
        &mut self,
        host: &str,
        epoch: u64,
        now: u64,
        lease_secs: u64,
    ) -> Result<()> {
        if !id(host) || !(1..=86_400).contains(&lease_secs) {
            return Err("FLEET_REQUEST_INVALID".into());
        }
        let tx = self.tx()?;
        match host_row(&tx, host)? {
            Some((state, e, ..)) if e == epoch && (state == "active" || state == "draining") => {}
            Some((_, e, ..)) if e != epoch => {
                incident(
                    &tx,
                    now,
                    "stale_fence_rejected",
                    "",
                    "",
                    host,
                    "heartbeat with old epoch",
                )?;
                tx.commit().map_err(sql)?;
                return Err("FLEET_STALE_FENCE".into());
            }
            _ => return Err("FLEET_HOST_NOT_ACTIVE".into()),
        }
        tx.execute(
            "UPDATE fleet_host SET last_beat=?2 WHERE host=?1",
            params![host, now as i64],
        )
        .map_err(sql)?;
        tx.execute(
            "UPDATE fleet_job SET lease_expires=?3 WHERE state='running' AND host=?1 AND host_epoch=?2",
            params![host, epoch as i64, (now + lease_secs) as i64],
        )
        .map_err(sql)?;
        tx.commit().map_err(sql)
    }

    /// Stops new claims on a host so it can finish and leave. Running work continues.
    pub fn fleet_drain_host(&mut self, host: &str, now: u64) -> Result<()> {
        let tx = self.tx()?;
        let n = tx
            .execute(
                "UPDATE fleet_host SET state='draining' WHERE host=?1 AND state='active'",
                [host],
            )
            .map_err(sql)?;
        if n != 1 {
            return Err("FLEET_HOST_NOT_ACTIVE".into());
        }
        incident(&tx, now, "host_draining", "", "", host, "")?;
        tx.commit().map_err(sql)
    }

    /// Removes a host from service. Refused while it still has running work.
    pub fn fleet_retire_host(&mut self, host: &str, now: u64) -> Result<()> {
        let tx = self.tx()?;
        let running: i64 = tx
            .query_row(
                "SELECT COUNT(*) FROM fleet_job WHERE state='running' AND host=?1",
                [host],
                |r| r.get(0),
            )
            .map_err(sql)?;
        if running > 0 {
            return Err("FLEET_HOST_BUSY".into());
        }
        let n = tx
            .execute(
                "UPDATE fleet_host SET state='retired' WHERE host=?1 AND state<>'retired'",
                [host],
            )
            .map_err(sql)?;
        if n != 1 {
            return Err("FLEET_HOST_NOT_FOUND".into());
        }
        incident(&tx, now, "host_retired", "", "", host, "")?;
        tx.commit().map_err(sql)
    }

    /// Caps how many jobs one tenant may run at once across the fleet; `None` removes the cap.
    pub fn fleet_set_tenant_cap(&mut self, tenant: &str, max_running: Option<u32>) -> Result<()> {
        if !id(tenant) {
            return Err("FLEET_REQUEST_INVALID".into());
        }
        let tx = self.tx()?;
        match max_running {
            Some(m) => tx.execute(
                "INSERT INTO fleet_tenant_cap(tenant,max_running) VALUES(?1,?2)
                 ON CONFLICT(tenant) DO UPDATE SET max_running=excluded.max_running",
                params![tenant, m],
            ),
            None => tx.execute("DELETE FROM fleet_tenant_cap WHERE tenant=?1", [tenant]),
        }
        .map_err(sql)?;
        tx.commit().map_err(sql)
    }

    /// Adds a job to the queue. Idempotent on `(tenant, job)`; the replay flag is returned. Refused
    /// when the queue or the tenant's share of it is full.
    pub fn fleet_enqueue(
        &mut self,
        tenant: &str,
        department: &str,
        job: &str,
        retry_safe: bool,
        limits: QueueLimits,
        now: u64,
    ) -> Result<bool> {
        if ![tenant, department, job].iter().all(|v| id(v))
            || limits.max_queued == 0
            || limits.max_queued_per_tenant == 0
        {
            return Err("FLEET_REQUEST_INVALID".into());
        }
        let tx = self.tx()?;
        super::residency::require_resident(&tx, tenant)?;
        let existing: Option<(String, String, bool)> = tx
            .query_row(
                "SELECT department,state,retry_safe FROM fleet_job WHERE tenant=?1 AND job=?2",
                params![tenant, job],
                |r| Ok((r.get(0)?, r.get(1)?, r.get::<_, i64>(2)? != 0)),
            )
            .optional()
            .map_err(sql)?;
        if let Some((d, _, rs)) = existing {
            if d == department && rs == retry_safe {
                return Ok(true);
            }
            return Err("FLEET_IDEMPOTENCY_CONFLICT".into());
        }
        let (total, mine): (u32, u32) = tx
            .query_row(
                "SELECT COUNT(*), COALESCE(SUM(tenant=?1),0) FROM fleet_job WHERE state='queued'",
                [tenant],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .map_err(sql)?;
        if total >= limits.max_queued || mine >= limits.max_queued_per_tenant {
            incident(
                &tx,
                now,
                "queue_full",
                tenant,
                job,
                "",
                &format!("queued {total}, tenant {mine}"),
            )?;
            tx.commit().map_err(sql)?;
            return Err("FLEET_QUEUE_FULL".into());
        }
        tx.execute(
            "INSERT INTO fleet_job(tenant,department,job,state,retry_safe,enqueued_at)
             VALUES(?1,?2,?3,'queued',?4,?5)",
            params![tenant, department, job, retry_safe, now as i64],
        )
        .map_err(sql)?;
        tx.commit().map_err(sql)?;
        Ok(false)
    }

    /// Hands the next job to a host, or `None` when there is nothing it may take (no queued work, no
    /// free slot, tenant caps reached, host not active or silent too long).
    pub fn fleet_claim(
        &mut self,
        host: &str,
        epoch: u64,
        now: u64,
        lease_secs: u64,
        heartbeat_timeout: u64,
    ) -> Result<Option<FleetClaim>> {
        if !id(host) || !(1..=86_400).contains(&lease_secs) {
            return Err("FLEET_REQUEST_INVALID".into());
        }
        let tx = self.tx()?;
        let (state, e, capacity, beat) = host_row(&tx, host)?.ok_or("FLEET_HOST_NOT_FOUND")?;
        if e != epoch {
            incident(
                &tx,
                now,
                "stale_fence_rejected",
                "",
                "",
                host,
                "claim with old epoch",
            )?;
            tx.commit().map_err(sql)?;
            return Err("FLEET_STALE_FENCE".into());
        }
        if state != "active" || now.saturating_sub(beat) > heartbeat_timeout {
            return Ok(None);
        }
        let running: u32 = tx
            .query_row(
                "SELECT COUNT(*) FROM fleet_job WHERE state='running' AND host=?1",
                [host],
                |r| r.get(0),
            )
            .map_err(sql)?;
        if running >= capacity {
            return Ok(None);
        }
        let host_region: String = tx
            .query_row("SELECT region FROM fleet_host WHERE host=?1", [host], |r| {
                r.get(0)
            })
            .map_err(sql)?;
        let pick: Option<(String, String, String, u32)> = tx
            .query_row(
                "SELECT j.tenant,j.department,j.job,j.attempts FROM fleet_job j
                 WHERE j.state='queued'
                   AND COALESCE((SELECT p.region FROM tenant_policy p WHERE p.tenant=j.tenant),?1)=?1
                   AND NOT EXISTS (SELECT 1 FROM fleet_tenant_cap c WHERE c.tenant=j.tenant AND c.max_running <=
                        (SELECT COUNT(*) FROM fleet_job r WHERE r.tenant=j.tenant AND r.state='running'))
                 ORDER BY (SELECT COUNT(*) FROM fleet_job r WHERE r.tenant=j.tenant AND r.state='running'),
                          j.enqueued_at, j.tenant, j.job
                 LIMIT 1",
                [&host_region],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()
            .map_err(sql)?;
        let Some((tenant, department, job, attempts)) = pick else {
            return Ok(None);
        };
        let lease = now + lease_secs;
        tx.execute(
            "UPDATE fleet_job SET state='running',attempts=attempts+1,started_at=?3,host=?4,host_epoch=?5,
               lease_expires=?6,wait_secs=?3-enqueued_at
             WHERE tenant=?1 AND job=?2 AND state='queued'",
            params![tenant, job, now as i64, host, epoch as i64, lease as i64],
        )
        .map_err(sql)?;
        tx.commit().map_err(sql)?;
        Ok(Some(FleetClaim {
            tenant,
            department,
            job,
            attempt: attempts + 1,
            host: host.into(),
            host_epoch: epoch,
            lease_expires: lease,
        }))
    }

    /// Finishes a job. Accepted only from the host, epoch and attempt that currently hold it, so a
    /// host that was failed over cannot complete (or complete again) work that moved on.
    pub fn fleet_complete(&mut self, c: &FleetClaim, success: bool, now: u64) -> Result<()> {
        let tx = self.tx()?;
        let n = tx
            .execute(
                "UPDATE fleet_job SET state=?6,finished_at=?7,lease_expires=NULL
                 WHERE tenant=?1 AND job=?2 AND state='running' AND host=?3 AND host_epoch=?4 AND attempts=?5",
                params![
                    c.tenant,
                    c.job,
                    c.host,
                    c.host_epoch as i64,
                    c.attempt,
                    if success { "done" } else { "failed" },
                    now as i64
                ],
            )
            .map_err(sql)?;
        if n != 1 {
            incident(
                &tx,
                now,
                "stale_fence_rejected",
                &c.tenant,
                &c.job,
                &c.host,
                "completion not held",
            )?;
            tx.commit().map_err(sql)?;
            return Err("FLEET_STALE_FENCE".into());
        }
        tx.commit().map_err(sql)
    }

    /// Cancels a queued or running job. A running job's host will be refused when it completes.
    pub fn fleet_cancel(&mut self, tenant: &str, job: &str, now: u64) -> Result<()> {
        if !id(tenant) || !id(job) {
            return Err("FLEET_REQUEST_INVALID".into());
        }
        let tx = self.tx()?;
        let n = tx
            .execute(
                "UPDATE fleet_job SET state='cancelled',finished_at=?3,lease_expires=NULL
                 WHERE tenant=?1 AND job=?2 AND state IN ('queued','running')",
                params![tenant, job, now as i64],
            )
            .map_err(sql)?;
        if n != 1 {
            return Err("FLEET_JOB_NOT_CANCELLABLE".into());
        }
        incident(&tx, now, "job_cancelled", tenant, job, "", "")?;
        tx.commit().map_err(sql)
    }

    /// Declares silent hosts lost and fails over their work (and any job whose lease ran out).
    pub fn fleet_reap(
        &mut self,
        now: u64,
        heartbeat_timeout: u64,
        max_attempts: u32,
    ) -> Result<ReapReport> {
        if !(1..=100).contains(&max_attempts) {
            return Err("FLEET_REQUEST_INVALID".into());
        }
        let tx = self.tx()?;
        let mut report = ReapReport::default();
        let silent: Vec<String> = {
            let mut s = tx
                .prepare(
                    "SELECT host FROM fleet_host WHERE state IN ('active','draining') AND last_beat<?1",
                )
                .map_err(sql)?;
            let rows = s
                .query_map([now.saturating_sub(heartbeat_timeout) as i64], |r| r.get(0))
                .map_err(sql)?;
            rows.collect::<rusqlite::Result<_>>().map_err(sql)?
        };
        for h in &silent {
            tx.execute("UPDATE fleet_host SET state='lost' WHERE host=?1", [h])
                .map_err(sql)?;
            incident(
                &tx,
                now,
                "host_lost",
                "",
                "",
                h,
                &format!("silent over {heartbeat_timeout}s"),
            )?;
            report.hosts_lost += 1;
            fail_over(&tx, Some(h), now, max_attempts, &mut report)?;
        }
        fail_over(&tx, None, now, max_attempts, &mut report)?;
        tx.commit().map_err(sql)?;
        Ok(report)
    }

    /// Capacity, queue and wait numbers. `slo_wait_secs` counts queued jobs already waiting longer;
    /// `window_secs` bounds the recent-wait statistics.
    pub fn fleet_status(
        &self,
        now: u64,
        slo_wait_secs: u64,
        window_secs: u64,
    ) -> Result<FleetStatus> {
        let mut hosts = Vec::new();
        {
            let mut s = self
                .db
                .prepare(
                    "SELECT h.host,h.state,h.capacity,h.last_beat,
                       (SELECT COUNT(*) FROM fleet_job j WHERE j.state='running' AND j.host=h.host)
                     FROM fleet_host h ORDER BY h.host LIMIT 1001",
                )
                .map_err(sql)?;
            let rows = s
                .query_map([], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, u32>(2)?,
                        r.get::<_, i64>(3)? as u64,
                        r.get::<_, u32>(4)?,
                    ))
                })
                .map_err(sql)?;
            for row in rows {
                let (host, state, capacity, beat, running) = row.map_err(sql)?;
                hosts.push(HostStatus {
                    host,
                    state,
                    capacity,
                    running,
                    seconds_since_beat: now.saturating_sub(beat),
                });
            }
        }
        if hosts.len() > 1000 {
            return Err("FLEET_REPORT_TOO_LARGE".into());
        }
        let active_capacity = hosts
            .iter()
            .filter(|h| h.state == "active")
            .map(|h| h.capacity)
            .sum();
        let (queued, running, oldest, over, review): (u32, u32, i64, u32, u32) = self
            .db
            .query_row(
                "SELECT COALESCE(SUM(state='queued'),0), COALESCE(SUM(state='running'),0),
                   COALESCE(MAX(CASE WHEN state='queued' THEN ?1-enqueued_at END),0),
                   COALESCE(SUM(state='queued' AND ?1-enqueued_at>?2),0),
                   COALESCE(SUM(state='lost_uncertain'),0)
                 FROM fleet_job",
                params![now as i64, slo_wait_secs as i64],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )
            .map_err(sql)?;
        let (mean, max): (f64, i64) = self
            .db
            .query_row(
                "SELECT COALESCE(AVG(wait_secs),0.0), COALESCE(MAX(wait_secs),0) FROM fleet_job
                 WHERE started_at IS NOT NULL AND started_at>=?1",
                [now.saturating_sub(window_secs) as i64],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .map_err(sql)?;
        let mut tenants = Vec::new();
        {
            let mut s = self
                .db
                .prepare(
                    "SELECT tenant,SUM(state='queued'),SUM(state='running') FROM fleet_job
                     WHERE state IN ('queued','running') GROUP BY tenant ORDER BY tenant LIMIT 1001",
                )
                .map_err(sql)?;
            let rows = s
                .query_map([], |r| {
                    Ok(TenantQueue {
                        tenant: r.get(0)?,
                        queued: r.get(1)?,
                        running: r.get(2)?,
                    })
                })
                .map_err(sql)?;
            for t in rows {
                tenants.push(t.map_err(sql)?);
            }
        }
        Ok(FleetStatus {
            hosts,
            active_capacity,
            running,
            queued,
            oldest_queued_wait_secs: oldest.max(0) as u64,
            queued_over_slo: over,
            recent_mean_wait_secs: mean,
            recent_max_wait_secs: max.max(0) as u64,
            needs_review: review,
            tenants,
        })
    }

    /// Incident log in commit order, bounded.
    pub fn fleet_incidents(&self, after: u64, limit: u32) -> Result<Vec<FleetIncident>> {
        if !(1..=500).contains(&limit) {
            return Err("FLEET_REQUEST_INVALID".into());
        }
        let mut s = self
            .db
            .prepare(
                "SELECT seq,at,kind,tenant,job,host,detail FROM fleet_incident WHERE seq>?1 ORDER BY seq LIMIT ?2",
            )
            .map_err(sql)?;
        let rows = s
            .query_map(params![after as i64, limit], |r| {
                Ok(FleetIncident {
                    seq: r.get::<_, i64>(0)? as u64,
                    at: r.get::<_, i64>(1)? as u64,
                    kind: r.get(2)?,
                    tenant: r.get(3)?,
                    job: r.get(4)?,
                    host: r.get(5)?,
                    detail: r.get(6)?,
                })
            })
            .map_err(sql)?;
        rows.collect::<rusqlite::Result<_>>().map_err(sql)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    const LIM: QueueLimits = QueueLimits {
        max_queued: 100,
        max_queued_per_tenant: 50,
    };
    const HB: u64 = 30;
    const LEASE: u64 = 60;

    fn db() -> DispatchStore {
        DispatchStore::open(Path::new(":memory:")).unwrap()
    }

    fn kinds(db: &DispatchStore) -> Vec<String> {
        db.fleet_incidents(0, 500)
            .unwrap()
            .into_iter()
            .map(|i| i.kind)
            .collect()
    }

    #[test]
    fn enqueue_is_idempotent_scoped_and_bounded() {
        let mut d = db();
        assert!(!d.fleet_enqueue("a", "risk", "j1", true, LIM, 1).unwrap());
        assert!(d.fleet_enqueue("a", "risk", "j1", true, LIM, 2).unwrap());
        assert_eq!(
            d.fleet_enqueue("a", "ops", "j1", true, LIM, 3).unwrap_err(),
            "FLEET_IDEMPOTENCY_CONFLICT"
        );
        assert_eq!(
            d.fleet_enqueue("a", "risk", "j1", false, LIM, 3)
                .unwrap_err(),
            "FLEET_IDEMPOTENCY_CONFLICT"
        );
        // the same job name in another tenant is a different job
        assert!(!d.fleet_enqueue("b", "risk", "j1", true, LIM, 3).unwrap());
    }

    #[test]
    fn queue_limits_apply_per_tenant_and_globally() {
        let mut d = db();
        let lim = QueueLimits {
            max_queued: 4,
            max_queued_per_tenant: 2,
        };
        d.fleet_enqueue("a", "r", "1", true, lim, 1).unwrap();
        d.fleet_enqueue("a", "r", "2", true, lim, 1).unwrap();
        assert_eq!(
            d.fleet_enqueue("a", "r", "3", true, lim, 1).unwrap_err(),
            "FLEET_QUEUE_FULL"
        );
        d.fleet_enqueue("b", "r", "1", true, lim, 1).unwrap();
        d.fleet_enqueue("c", "r", "1", true, lim, 1).unwrap();
        assert_eq!(
            d.fleet_enqueue("d", "r", "1", true, lim, 1).unwrap_err(),
            "FLEET_QUEUE_FULL"
        );
        assert!(kinds(&d).iter().filter(|k| *k == "queue_full").count() == 2);
        assert!(d.fleet_enqueue("", "r", "1", true, lim, 1).is_err());
    }

    #[test]
    fn a_small_tenant_is_not_starved_by_a_large_backlog() {
        let mut d = db();
        let e = d.fleet_register_host("h1", "", 10, 0, 3).unwrap();
        for i in 0..5 {
            d.fleet_enqueue("big", "r", &format!("b{i}"), true, LIM, i)
                .unwrap();
        }
        d.fleet_enqueue("small", "r", "s1", true, LIM, 10).unwrap();
        let first = d.fleet_claim("h1", e, 11, LEASE, HB).unwrap().unwrap();
        assert_eq!(first.tenant, "big", "oldest first when nobody is running");
        let second = d.fleet_claim("h1", e, 11, LEASE, HB).unwrap().unwrap();
        assert_eq!(
            second.tenant, "small",
            "the tenant with fewer running jobs goes next"
        );
        let third = d.fleet_claim("h1", e, 11, LEASE, HB).unwrap().unwrap();
        assert_eq!(third.tenant, "big");
    }

    #[test]
    fn tenant_cap_holds_even_when_capacity_is_free() {
        let mut d = db();
        let e = d.fleet_register_host("h1", "", 10, 0, 3).unwrap();
        d.fleet_set_tenant_cap("a", Some(1)).unwrap();
        d.fleet_enqueue("a", "r", "1", true, LIM, 1).unwrap();
        d.fleet_enqueue("a", "r", "2", true, LIM, 1).unwrap();
        let c1 = d.fleet_claim("h1", e, 2, LEASE, HB).unwrap().unwrap();
        assert!(
            d.fleet_claim("h1", e, 2, LEASE, HB).unwrap().is_none(),
            "cap of 1 reached"
        );
        d.fleet_complete(&c1, true, 3).unwrap();
        assert_eq!(
            d.fleet_claim("h1", e, 3, LEASE, HB).unwrap().unwrap().job,
            "2"
        );
        d.fleet_set_tenant_cap("a", None).unwrap();
        assert!(d.fleet_set_tenant_cap("bad id", Some(1)).is_err());
    }

    #[test]
    fn host_capacity_and_state_gate_claims() {
        let mut d = db();
        let e = d.fleet_register_host("h1", "", 2, 0, 3).unwrap();
        for i in 0..4 {
            d.fleet_enqueue("a", "r", &format!("j{i}"), true, LIM, 1)
                .unwrap();
        }
        assert!(d.fleet_claim("h1", e, 2, LEASE, HB).unwrap().is_some());
        assert!(d.fleet_claim("h1", e, 2, LEASE, HB).unwrap().is_some());
        assert!(
            d.fleet_claim("h1", e, 2, LEASE, HB).unwrap().is_none(),
            "capacity 2"
        );
        // a host that has gone quiet gets nothing, even before it is reaped
        let e2 = d.fleet_register_host("h2", "", 5, 0, 3).unwrap();
        assert!(d.fleet_claim("h2", e2, 100, LEASE, HB).unwrap().is_none());
        // a draining host takes no new work but keeps what it has
        d.fleet_heartbeat("h2", e2, 100, LEASE).unwrap();
        d.fleet_drain_host("h2", 100).unwrap();
        assert!(d.fleet_claim("h2", e2, 100, LEASE, HB).unwrap().is_none());
        assert!(d.fleet_claim("nope", 1, 100, LEASE, HB).is_err());
        d.fleet_retire_host("h2", 101).unwrap();
        assert_eq!(
            d.fleet_retire_host("h1", 101).unwrap_err(),
            "FLEET_HOST_BUSY"
        );
    }

    #[test]
    fn a_stale_epoch_cannot_heartbeat_claim_or_complete() {
        let mut d = db();
        let e1 = d.fleet_register_host("h1", "", 2, 0, 3).unwrap();
        d.fleet_enqueue("a", "r", "j", true, LIM, 1).unwrap();
        let claim = d.fleet_claim("h1", e1, 2, LEASE, HB).unwrap().unwrap();
        // the host restarts and registers again: its old work is failed over and the epoch moves on
        let e2 = d.fleet_register_host("h1", "", 2, 5, 3).unwrap();
        assert_eq!(e2, e1 + 1);
        assert_eq!(
            d.fleet_heartbeat("h1", e1, 6, LEASE).unwrap_err(),
            "FLEET_STALE_FENCE"
        );
        assert_eq!(
            d.fleet_claim("h1", e1, 6, LEASE, HB).unwrap_err(),
            "FLEET_STALE_FENCE"
        );
        assert_eq!(
            d.fleet_complete(&claim, true, 6).unwrap_err(),
            "FLEET_STALE_FENCE"
        );
        // the retry-safe job went back to the queue and runs again as attempt 2 under the new epoch
        let again = d.fleet_claim("h1", e2, 7, LEASE, HB).unwrap().unwrap();
        assert_eq!((again.job.as_str(), again.attempt), ("j", 2));
        assert_eq!(
            d.fleet_complete(&claim, true, 8).unwrap_err(),
            "FLEET_STALE_FENCE",
            "old attempt stays dead"
        );
        d.fleet_complete(&again, true, 9).unwrap();
        assert_eq!(
            d.fleet_complete(&again, true, 10).unwrap_err(),
            "FLEET_STALE_FENCE",
            "no double completion"
        );
        assert!(kinds(&d).contains(&"stale_fence_rejected".to_string()));
    }

    #[test]
    fn a_lost_host_requeues_safe_jobs_and_parks_uncertain_ones() {
        let mut d = db();
        let e = d.fleet_register_host("h1", "", 5, 0, 3).unwrap();
        d.fleet_enqueue("a", "r", "safe", true, LIM, 1).unwrap();
        d.fleet_enqueue("a", "r", "risky", false, LIM, 1).unwrap();
        let c1 = d.fleet_claim("h1", e, 2, LEASE, HB).unwrap().unwrap();
        let c2 = d.fleet_claim("h1", e, 2, LEASE, HB).unwrap().unwrap();
        // silence for longer than the timeout
        let r = d.fleet_reap(100, HB, 3).unwrap();
        assert_eq!(
            (r.hosts_lost, r.requeued, r.uncertain, r.failed),
            (1, 1, 1, 0)
        );
        let st = d.fleet_status(100, 10, 3600).unwrap();
        assert_eq!((st.queued, st.running, st.needs_review), (1, 0, 1));
        assert_eq!(st.hosts[0].state, "lost");
        // the lost host cannot continue
        assert_eq!(
            d.fleet_heartbeat("h1", e, 101, LEASE).unwrap_err(),
            "FLEET_HOST_NOT_ACTIVE"
        );
        for c in [&c1, &c2] {
            assert_eq!(
                d.fleet_complete(c, true, 101).unwrap_err(),
                "FLEET_STALE_FENCE"
            );
        }
        let k = kinds(&d);
        for want in ["host_lost", "job_requeued", "job_lost_uncertain"] {
            assert!(k.contains(&want.to_string()), "{want} in {k:?}");
        }
        // a replacement host picks up only the retry-safe job; the uncertain one is never offered
        let e2 = d.fleet_register_host("h2", "", 5, 101, 3).unwrap();
        assert_eq!(
            d.fleet_claim("h2", e2, 102, LEASE, HB)
                .unwrap()
                .unwrap()
                .job,
            "safe"
        );
        assert!(d.fleet_claim("h2", e2, 102, LEASE, HB).unwrap().is_none());
    }

    #[test]
    fn retry_safe_jobs_stop_after_max_attempts() {
        let mut d = db();
        d.fleet_enqueue("a", "r", "j", true, LIM, 0).unwrap();
        let mut now = 1;
        for attempt in 1..=2u32 {
            let e = d
                .fleet_register_host(&format!("h{attempt}"), "", 1, now, 2)
                .unwrap();
            let c = d
                .fleet_claim(&format!("h{attempt}"), e, now, LEASE, HB)
                .unwrap()
                .unwrap();
            assert_eq!(c.attempt, attempt);
            now += 1000;
            let r = d.fleet_reap(now, HB, 2).unwrap();
            assert_eq!(r.requeued + r.failed, 1);
        }
        let st = d.fleet_status(now, 1, 10).unwrap();
        assert_eq!(
            (st.queued, st.running),
            (0, 0),
            "second loss exhausted the attempts"
        );
        assert!(kinds(&d).contains(&"job_failed_attempts".to_string()));
    }

    #[test]
    fn heartbeats_renew_leases_and_an_expired_lease_fails_over_without_a_lost_host() {
        let mut d = db();
        let e = d.fleet_register_host("h1", "", 2, 0, 3).unwrap();
        d.fleet_enqueue("a", "r", "j", false, LIM, 1).unwrap();
        let c = d.fleet_claim("h1", e, 2, 10, HB).unwrap().unwrap();
        assert_eq!(c.lease_expires, 12);
        d.fleet_heartbeat("h1", e, 10, 10).unwrap();
        assert_eq!(
            d.fleet_reap(15, HB, 3).unwrap(),
            ReapReport::default(),
            "lease renewed to 20"
        );
        // the host still beats the host-level clock but stops renewing this job's lease
        d.db.execute("UPDATE fleet_host SET last_beat=24 WHERE host='h1'", [])
            .unwrap();
        let r = d.fleet_reap(25, HB, 3).unwrap();
        assert_eq!((r.hosts_lost, r.uncertain), (0, 1));
    }

    #[test]
    fn cancel_works_on_queued_and_running_and_fences_the_host() {
        let mut d = db();
        let e = d.fleet_register_host("h1", "", 2, 0, 3).unwrap();
        d.fleet_enqueue("a", "r", "q", true, LIM, 1).unwrap();
        d.fleet_enqueue("a", "r", "run", true, LIM, 1).unwrap();
        let c = d.fleet_claim("h1", e, 2, LEASE, HB).unwrap().unwrap();
        let other = if c.job == "q" { "run" } else { "q" };
        d.fleet_cancel("a", other, 3).unwrap();
        d.fleet_cancel("a", &c.job, 3).unwrap();
        assert_eq!(
            d.fleet_complete(&c, true, 4).unwrap_err(),
            "FLEET_STALE_FENCE"
        );
        assert_eq!(
            d.fleet_cancel("a", "q", 5).unwrap_err(),
            "FLEET_JOB_NOT_CANCELLABLE"
        );
        assert_eq!(
            d.fleet_cancel("a", "ghost", 5).unwrap_err(),
            "FLEET_JOB_NOT_CANCELLABLE"
        );
    }

    #[test]
    fn status_reports_capacity_waits_slo_and_per_tenant_load() {
        let mut d = db();
        let e = d.fleet_register_host("h1", "", 4, 0, 3).unwrap();
        let e2 = d.fleet_register_host("h2", "", 6, 0, 3).unwrap();
        d.fleet_drain_host("h2", 0).unwrap();
        let _ = e2;
        for (t, j, at) in [("a", "1", 10u64), ("a", "2", 20), ("b", "1", 30)] {
            d.fleet_enqueue(t, "r", j, true, LIM, at).unwrap();
        }
        d.fleet_claim("h1", e, 40, LEASE, 1000).unwrap().unwrap(); // waited 30s
        let st = d.fleet_status(100, 75, 3600).unwrap();
        assert_eq!(st.active_capacity, 4, "a draining host is not capacity");
        assert_eq!((st.running, st.queued), (1, 2));
        assert_eq!(st.oldest_queued_wait_secs, 100 - 20);
        assert_eq!(
            st.queued_over_slo, 1,
            "only the job waiting 80s exceeds 75s; the one waiting 70s does not"
        );
        assert_eq!(
            (st.recent_mean_wait_secs, st.recent_max_wait_secs),
            (30.0, 30)
        );
        let a = st.tenants.iter().find(|t| t.tenant == "a").unwrap();
        assert_eq!((a.queued, a.running), (1, 1));
        let h1 = st.hosts.iter().find(|h| h.host == "h1").unwrap();
        assert_eq!((h1.running, h1.seconds_since_beat), (1, 100));
        // an empty window reports zeros
        let empty = d.fleet_status(10_000_000, 60, 10).unwrap();
        assert_eq!(
            (empty.recent_mean_wait_secs, empty.recent_max_wait_secs),
            (0.0, 0)
        );
    }

    #[test]
    fn incidents_are_append_only_and_paged() {
        let mut d = db();
        d.fleet_register_host("h1", "", 1, 0, 3).unwrap();
        d.fleet_register_host("h1", "", 1, 1, 3).unwrap();
        let all = d.fleet_incidents(0, 10).unwrap();
        assert_eq!(all.len(), 2);
        assert_eq!(d.fleet_incidents(all[0].seq, 10).unwrap().len(), 1);
        assert!(d.fleet_incidents(0, 0).is_err());
        assert!(d.db.execute("DELETE FROM fleet_incident", []).is_err());
        assert!(d
            .db
            .execute("UPDATE fleet_incident SET kind='x'", [])
            .is_err());
        assert!(d.fleet_register_host("bad host", "", 1, 0, 3).is_err());
        assert!(d.fleet_register_host("h", "", 0, 0, 3).is_err());
    }

    #[test]
    fn a_regional_tenant_only_runs_on_hosts_in_its_region_and_only_in_an_attested_store() {
        use super::super::Role;
        let mut d = db();
        let boss = "1".repeat(64);
        d.provision("eu-org", "risk", &boss, Role::Manager).unwrap();
        d.set_tenant_region(&boss, "eu-org", Some("eu"), 1).unwrap();
        // the store has not been attested to the tenant's region: nothing may be queued
        assert_eq!(
            d.fleet_enqueue("eu-org", "risk", "j1", true, LIM, 2)
                .unwrap_err(),
            "RESIDENCY_MISMATCH"
        );
        d.attest_store_region("eu", 3).unwrap();
        d.fleet_enqueue("eu-org", "risk", "j1", true, LIM, 4)
            .unwrap();
        d.fleet_enqueue("free-org", "risk", "f1", true, LIM, 4)
            .unwrap();
        let us = d
            .fleet_register_host("us-host", "us-east", 5, 5, 3)
            .unwrap();
        let eu = d.fleet_register_host("eu-host", "eu", 5, 5, 3).unwrap();
        // a US host skips the EU tenant's job and takes only the unconstrained one
        let got = d.fleet_claim("us-host", us, 6, LEASE, HB).unwrap().unwrap();
        assert_eq!(got.tenant, "free-org");
        assert!(d
            .fleet_claim("us-host", us, 6, LEASE, HB)
            .unwrap()
            .is_none());
        // the EU host gets the EU job
        assert_eq!(
            d.fleet_claim("eu-host", eu, 6, LEASE, HB)
                .unwrap()
                .unwrap()
                .tenant,
            "eu-org"
        );
        assert!(d.fleet_register_host("bad", "no good", 1, 0, 3).is_err());
    }
}
