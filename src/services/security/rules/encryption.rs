use serde_json::json;

use super::{Hit, Rule, Severity, Subject};

/// An aurora instance reports its cluster's encryption, so only the cluster is
/// judged; a standalone instance is judged on its own.
fn rds_unencrypted(subject: &Subject<'_>) -> Option<Hit> {
    if !subject.is("rds", &["db-instance", "db-cluster"]) {
        return None;
    }
    let member_of_cluster =
        subject.resource_type == "db-instance" && !subject.metadata["cluster_identifier"].is_null();
    if member_of_cluster || subject.metadata["storage_encrypted"] != false {
        return None;
    }
    Some(Hit {
        severity: Severity::Medium,
        detail:
            "Storage is not encrypted at rest; this cannot be turned on for an existing database"
                .to_string(),
        evidence: json!({"storage_encrypted": false}),
    })
}

pub const RDS_UNENCRYPTED: Rule = Rule {
    id: "rds-storage-unencrypted",
    title: "RDS storage is not encrypted",
    service: "rds",
    check: rds_unencrypted,
    blind: None,
};

fn ebs_unencrypted(subject: &Subject<'_>) -> Option<Hit> {
    if !subject.is("ec2", &["volume"]) || subject.metadata["encrypted"] != false {
        return None;
    }
    Some(Hit {
        severity: Severity::Medium,
        detail: "The volume is not encrypted".to_string(),
        evidence: json!({
            "encrypted": false,
            "attached_instances": subject.metadata["attached_instances"],
        }),
    })
}

pub const EBS_UNENCRYPTED: Rule = Rule {
    id: "ebs-volume-unencrypted",
    title: "EBS volume is not encrypted",
    service: "ec2",
    check: ebs_unencrypted,
    blind: None,
};

fn elasticache_unencrypted(subject: &Subject<'_>) -> Option<Hit> {
    if !subject.is("elasticache", &["replication-group", "cache-cluster"]) {
        return None;
    }
    let off: Vec<&str> = [
        ("at_rest_encryption", "at rest"),
        ("transit_encryption", "in transit"),
    ]
    .into_iter()
    .filter(|(key, _)| subject.metadata[*key] == false)
    .map(|(_, label)| label)
    .collect();
    if off.is_empty() {
        return None;
    }
    Some(Hit {
        severity: Severity::Medium,
        detail: format!("Data is not encrypted {}", off.join(" or ")),
        evidence: json!({
            "at_rest_encryption": subject.metadata["at_rest_encryption"],
            "transit_encryption": subject.metadata["transit_encryption"],
        }),
    })
}

pub const ELASTICACHE_UNENCRYPTED: Rule = Rule {
    id: "elasticache-unencrypted",
    title: "ElastiCache is not fully encrypted",
    service: "elasticache",
    check: elasticache_unencrypted,
    blind: None,
};

#[cfg(test)]
mod tests {
    use chrono::Utc;
    use serde_json::Value;

    use super::*;

    fn check(rule: &Rule, service: &str, kind: &str, metadata: &Value) -> Option<Hit> {
        (rule.check)(&Subject {
            service,
            resource_type: kind,
            metadata,
            now: Utc::now(),
        })
    }

    #[test]
    fn unencrypted_rds_is_flagged_once_per_cluster() {
        let standalone = json!({"storage_encrypted": false, "cluster_identifier": null});
        assert!(check(&RDS_UNENCRYPTED, "rds", "db-instance", &standalone).is_some());

        let member = json!({"storage_encrypted": false, "cluster_identifier": "aurora"});
        assert_eq!(check(&RDS_UNENCRYPTED, "rds", "db-instance", &member), None);

        let cluster = json!({"storage_encrypted": false});
        assert!(check(&RDS_UNENCRYPTED, "rds", "db-cluster", &cluster).is_some());

        let encrypted = json!({"storage_encrypted": true});
        assert_eq!(
            check(&RDS_UNENCRYPTED, "rds", "db-instance", &encrypted),
            None
        );
        let unknown = json!({"storage_encrypted": null});
        assert_eq!(
            check(&RDS_UNENCRYPTED, "rds", "db-instance", &unknown),
            None
        );
    }

    #[test]
    fn only_a_volume_known_to_be_unencrypted_is_flagged() {
        let off = json!({"encrypted": false, "attached_instances": ["i-1"]});
        let hit = check(&EBS_UNENCRYPTED, "ec2", "volume", &off).unwrap();
        assert_eq!(hit.evidence["attached_instances"], json!(["i-1"]));
        assert_eq!(
            check(
                &EBS_UNENCRYPTED,
                "ec2",
                "volume",
                &json!({"encrypted": true})
            ),
            None
        );
        assert_eq!(check(&EBS_UNENCRYPTED, "ec2", "volume", &json!({})), None);
    }

    #[test]
    fn elasticache_names_what_is_unencrypted() {
        let transit = json!({"at_rest_encryption": true, "transit_encryption": false});
        let hit = check(
            &ELASTICACHE_UNENCRYPTED,
            "elasticache",
            "replication-group",
            &transit,
        )
        .unwrap();
        assert_eq!(hit.detail, "Data is not encrypted in transit");

        let both = json!({"at_rest_encryption": false, "transit_encryption": false});
        let hit = check(
            &ELASTICACHE_UNENCRYPTED,
            "elasticache",
            "cache-cluster",
            &both,
        )
        .unwrap();
        assert_eq!(hit.detail, "Data is not encrypted at rest or in transit");

        let ok = json!({"at_rest_encryption": true, "transit_encryption": true});
        assert_eq!(
            check(
                &ELASTICACHE_UNENCRYPTED,
                "elasticache",
                "replication-group",
                &ok
            ),
            None
        );
    }
}
