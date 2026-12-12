use chrono::{DateTime, Utc};
use serde_json::Value;

use super::{Blind, Hit, Rule, Severity, Subject};

fn time(value: &Value) -> Option<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(value.as_str()?)
        .ok()
        .map(|at| at.to_utc())
}

fn day(at: DateTime<Utc>) -> String {
    at.format("%Y-%m-%d").to_string()
}

/// RDS announces maintenance (OS patches, engine upgrades, certificate
/// rotation) that waits for the window or an opt-in. An update with a forced
/// date will be applied whether or not anyone plans for it.
fn rds_pending_maintenance(subject: &Subject<'_>) -> Option<Hit> {
    if !subject.is("rds", &["db-instance", "db-cluster"]) {
        return None;
    }
    let actions = subject.metadata["pending_maintenance"].as_array()?;
    if actions.is_empty() {
        return None;
    }
    let mut forced = false;
    let described: Vec<String> = actions
        .iter()
        .map(|action| {
            let name = action["action"].as_str().unwrap_or("unknown action");
            if let Some(at) = time(&action["forced_apply_date"]) {
                forced = true;
                return format!("{name} (forced on {})", day(at));
            }
            let when = time(&action["current_apply_date"])
                .or_else(|| time(&action["auto_applied_after"]))
                .map_or_default(|at| format!(", after {}", day(at)));
            let opt_in = action["opt_in_status"].as_str().unwrap_or("none");
            format!("{name} (opt-in: {opt_in}{when})")
        })
        .collect();
    Some(Hit {
        severity: if forced {
            Severity::High
        } else {
            Severity::Medium
        },
        detail: format!(
            "{} pending maintenance action{}: {}",
            actions.len(),
            if actions.len() == 1 { "" } else { "s" },
            described.join("; ")
        ),
        evidence: Value::Array(actions.clone()),
    })
}

fn rds_blind(subject: &Subject<'_>) -> bool {
    subject.is("rds", &["db-instance", "db-cluster"])
        && subject.metadata["pending_maintenance"].is_null()
}

pub const RDS_PENDING_MAINTENANCE: Rule = Rule {
    id: "rds-pending-maintenance",
    title: "RDS has unapplied maintenance",
    service: "rds",
    check: rds_pending_maintenance,
    blind: Some(Blind {
        when: rds_blind,
        permission: "rds:DescribePendingMaintenanceActions",
    }),
};

fn update_severity(label: Option<&str>) -> Severity {
    match label {
        Some("critical") => Severity::Critical,
        Some("important") => Severity::High,
        Some("low") => Severity::Low,
        _ => Severity::Medium,
    }
}

/// An `ElastiCache` service update is as severe as AWS rates it, and one step
/// worse once its recommended apply-by date has passed.
fn elasticache_pending_update(subject: &Subject<'_>) -> Option<Hit> {
    if !subject.is("elasticache", &["replication-group", "cache-cluster"]) {
        return None;
    }
    let updates = subject.metadata["pending_updates"].as_array()?;
    if updates.is_empty() {
        return None;
    }
    let mut worst = Severity::Low;
    let described: Vec<String> = updates
        .iter()
        .map(|update| {
            let name = update["service_update"]
                .as_str()
                .unwrap_or("unnamed update");
            let label = update["severity"].as_str();
            let mut severity = update_severity(label);
            let mut notes = vec![label.unwrap_or("unrated").to_string()];
            if let Some(by) = time(&update["recommended_apply_by"]) {
                if by < subject.now {
                    severity = severity.raised();
                    notes.push(format!("overdue since {}", day(by)));
                } else {
                    notes.push(format!("apply by {}", day(by)));
                }
            }
            worst = worst.max(severity);
            format!("{name} ({})", notes.join(", "))
        })
        .collect();
    Some(Hit {
        severity: worst,
        detail: format!(
            "{} unapplied service update{}: {}",
            updates.len(),
            if updates.len() == 1 { "" } else { "s" },
            described.join("; ")
        ),
        evidence: Value::Array(updates.clone()),
    })
}

fn elasticache_blind(subject: &Subject<'_>) -> bool {
    subject.is("elasticache", &["replication-group", "cache-cluster"])
        && subject.metadata["pending_updates"].is_null()
}

pub const ELASTICACHE_PENDING_UPDATE: Rule = Rule {
    id: "elasticache-pending-update",
    title: "ElastiCache has unapplied service updates",
    service: "elasticache",
    check: elasticache_pending_update,
    blind: Some(Blind {
        when: elasticache_blind,
        permission: "elasticache:DescribeUpdateActions",
    }),
};

#[cfg(test)]
mod tests {
    use chrono::TimeZone;
    use serde_json::json;

    use super::*;

    fn now() -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 12, 13, 12, 0, 0).unwrap()
    }

    fn check(rule: &Rule, service: &str, kind: &str, metadata: &Value) -> Option<Hit> {
        (rule.check)(&Subject {
            service,
            resource_type: kind,
            metadata,
            now: now(),
        })
    }

    #[test]
    fn rds_maintenance_is_medium_unless_a_date_is_forced() {
        let routine = json!({"pending_maintenance": [{
            "action": "system-update", "opt_in_status": "next-maintenance",
            "current_apply_date": "2026-12-20T03:00:00Z", "forced_apply_date": null}]});
        let hit = check(&RDS_PENDING_MAINTENANCE, "rds", "db-instance", &routine).unwrap();
        assert_eq!(hit.severity, Severity::Medium);
        assert_eq!(
            hit.detail,
            "1 pending maintenance action: system-update (opt-in: next-maintenance, after 2026-12-20)"
        );
        assert_eq!(hit.evidence[0]["action"], "system-update");

        let forced = json!({"pending_maintenance": [
            {"action": "ca-certificate-rotation", "opt_in_status": "immediate",
             "forced_apply_date": "2027-01-01T00:00:00Z"},
            {"action": "db-upgrade", "opt_in_status": "next-maintenance"}]});
        let hit = check(&RDS_PENDING_MAINTENANCE, "rds", "db-cluster", &forced).unwrap();
        assert_eq!(hit.severity, Severity::High);
        assert!(hit.detail.starts_with("2 pending maintenance actions:"));
        assert!(
            hit.detail
                .contains("ca-certificate-rotation (forced on 2027-01-01)")
        );
    }

    #[test]
    fn rds_without_pending_maintenance_is_quiet() {
        assert_eq!(
            check(
                &RDS_PENDING_MAINTENANCE,
                "rds",
                "db-instance",
                &json!({"pending_maintenance": []})
            ),
            None
        );
        assert_eq!(
            check(&RDS_PENDING_MAINTENANCE, "rds", "db-instance", &json!({})),
            None
        );
        let other = json!({"pending_maintenance": [{"action": "x"}]});
        assert_eq!(
            check(&RDS_PENDING_MAINTENANCE, "rds", "db-subnet-group", &other),
            None
        );
    }

    #[test]
    fn elasticache_updates_take_aws_severity_and_overdue_ones_are_raised() {
        let on_time = json!({"pending_updates": [{
            "service_update": "elasticache-20261201", "severity": "important",
            "recommended_apply_by": "2027-01-15T00:00:00Z"}]});
        let hit = check(
            &ELASTICACHE_PENDING_UPDATE,
            "elasticache",
            "replication-group",
            &on_time,
        )
        .unwrap();
        assert_eq!(hit.severity, Severity::High);
        assert_eq!(
            hit.detail,
            "1 unapplied service update: elasticache-20261201 (important, apply by 2027-01-15)"
        );

        let overdue = json!({"pending_updates": [
            {"service_update": "old", "severity": "medium",
             "recommended_apply_by": "2026-11-01T00:00:00Z"},
            {"service_update": "minor", "severity": "low"}]});
        let hit = check(
            &ELASTICACHE_PENDING_UPDATE,
            "elasticache",
            "cache-cluster",
            &overdue,
        )
        .unwrap();
        assert_eq!(hit.severity, Severity::High, "medium raised once overdue");
        assert!(
            hit.detail
                .contains("old (medium, overdue since 2026-11-01)")
        );
        assert!(hit.detail.starts_with("2 unapplied service updates"));

        let critical = json!({"pending_updates": [
            {"service_update": "c", "severity": "critical",
             "recommended_apply_by": "2026-01-01T00:00:00Z"}]});
        let hit = check(
            &ELASTICACHE_PENDING_UPDATE,
            "elasticache",
            "replication-group",
            &critical,
        )
        .unwrap();
        assert_eq!(hit.severity, Severity::Critical);
    }

    #[test]
    fn a_resource_whose_updates_were_never_collected_is_blind_not_clean() {
        let blind = RDS_PENDING_MAINTENANCE.blind.as_ref().unwrap();
        let probe = |service: &'static str, kind: &'static str, metadata: &Value| {
            (blind.when)(&Subject {
                service,
                resource_type: kind,
                metadata,
                now: now(),
            })
        };
        assert!(probe(
            "rds",
            "db-instance",
            &json!({"pending_maintenance": null})
        ));
        assert!(
            probe("rds", "db-cluster", &json!({})),
            "an old row without the key is unknown too"
        );
        assert!(!probe(
            "rds",
            "db-instance",
            &json!({"pending_maintenance": []})
        ));
        assert!(
            !probe("rds", "db-subnet-group", &json!({})),
            "other resource types are not its business"
        );
        assert_eq!(blind.permission, "rds:DescribePendingMaintenanceActions");

        let cache = ELASTICACHE_PENDING_UPDATE.blind.as_ref().unwrap();
        let metadata = json!({"pending_updates": null});
        assert!((cache.when)(&Subject {
            service: "elasticache",
            resource_type: "replication-group",
            metadata: &metadata,
            now: now(),
        }));
        assert_eq!(cache.permission, "elasticache:DescribeUpdateActions");
    }

    #[test]
    fn elasticache_without_updates_is_quiet() {
        let none = json!({"pending_updates": []});
        assert_eq!(
            check(
                &ELASTICACHE_PENDING_UPDATE,
                "elasticache",
                "replication-group",
                &none
            ),
            None
        );
        assert_eq!(
            check(
                &ELASTICACHE_PENDING_UPDATE,
                "elasticache",
                "replication-group",
                &json!({})
            ),
            None
        );
    }
}
