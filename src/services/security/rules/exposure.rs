use serde_json::{Value, json};

use super::{Hit, Rule, Severity, Subject};

const INTERNET_V4: &str = "0.0.0.0/0";
const INTERNET_V6: &str = "::/0";

/// Ports that should not face the internet: remote administration, file
/// sharing and databases.
const SENSITIVE_PORTS: [(i64, &str); 12] = [
    (22, "SSH"),
    (445, "SMB"),
    (1433, "SQL Server"),
    (1521, "Oracle"),
    (2049, "NFS"),
    (3306, "MySQL"),
    (3389, "RDP"),
    (5432, "PostgreSQL"),
    (6379, "Redis"),
    (9200, "Elasticsearch"),
    (11211, "Memcached"),
    (27017, "MongoDB"),
];
const WEB_PORTS: [i64; 2] = [80, 443];
const LAST_PORT: i64 = 65_535;

/// How exposed one ingress permission is, with a label for it; `None` for what
/// is expected to face the internet (web ports, ping).
fn classify(protocol: &str, from: Option<i64>, to: Option<i64>) -> Option<(Severity, String)> {
    match protocol {
        "-1" => return Some((Severity::Critical, "all traffic".to_string())),
        "icmp" | "icmpv6" | "1" | "58" => return None,
        _ => {}
    }
    let (from, to) = (from.unwrap_or(0), to.unwrap_or(LAST_PORT));
    let range = if from == to {
        format!("{protocol} {from}")
    } else {
        format!("{protocol} {from}-{to}")
    };
    if from == 0 && to >= LAST_PORT {
        return Some((Severity::Critical, format!("{range} (every port)")));
    }
    let named: Vec<&str> = SENSITIVE_PORTS
        .iter()
        .filter(|(port, _)| (from..=to).contains(port))
        .map(|(_, name)| *name)
        .collect();
    if !named.is_empty() {
        return Some((Severity::High, format!("{range} ({})", named.join(", "))));
    }
    if from == to && WEB_PORTS.contains(&from) {
        return None;
    }
    Some((Severity::Medium, range))
}

fn open_cidrs(permission: &Value) -> Vec<&'static str> {
    let has = |key: &str, cidr: &str| {
        permission[key]
            .as_array()
            .is_some_and(|list| list.iter().any(|c| c == cidr))
    };
    let mut open = Vec::new();
    if has("ipv4", INTERNET_V4) {
        open.push(INTERNET_V4);
    }
    if has("ipv6", INTERNET_V6) {
        open.push(INTERNET_V6);
    }
    open
}

fn security_group_open(subject: &Subject<'_>) -> Option<Hit> {
    if !subject.is("ec2", &["security-group"]) {
        return None;
    }
    let mut exposures = Vec::new();
    let mut worst = Severity::Low;
    for permission in subject.metadata["ingress"].as_array()? {
        let protocol = permission["protocol"].as_str().unwrap_or("-1");
        let Some((severity, label)) = classify(
            protocol,
            permission["from_port"].as_i64(),
            permission["to_port"].as_i64(),
        ) else {
            continue;
        };
        for cidr in open_cidrs(permission) {
            worst = worst.max(severity);
            exposures.push((severity, label.clone(), cidr));
        }
    }
    if exposures.is_empty() {
        return None;
    }
    let mut labels: Vec<&str> = exposures
        .iter()
        .map(|(_, label, _)| label.as_str())
        .collect();
    labels.dedup();
    Some(Hit {
        severity: worst,
        detail: format!("Open to the internet: {}", labels.join("; ")),
        evidence: Value::Array(
            exposures
                .iter()
                .map(|(severity, label, cidr)| {
                    json!({"exposure": label, "cidr": cidr, "severity": severity.as_str()})
                })
                .collect(),
        ),
    })
}

pub const SECURITY_GROUP_OPEN: Rule = Rule {
    id: "sg-open-to-internet",
    title: "Security group open to the internet",
    service: "ec2",
    check: security_group_open,
    blind: None,
};

fn rds_public(subject: &Subject<'_>) -> Option<Hit> {
    if !subject.is("rds", &["db-instance"]) || subject.metadata["publicly_accessible"] != true {
        return None;
    }
    Some(Hit {
        severity: Severity::High,
        detail:
            "The database has a public endpoint; network rules are all that keep the internet out"
                .to_string(),
        evidence: json!({"publicly_accessible": true, "endpoint": subject.metadata["endpoint"]}),
    })
}

pub const RDS_PUBLIC: Rule = Rule {
    id: "rds-publicly-accessible",
    title: "RDS instance is publicly accessible",
    service: "rds",
    check: rds_public,
    blind: None,
};

const PUBLIC_ACCESS_FLAGS: [&str; 4] = [
    "block_public_acls",
    "ignore_public_acls",
    "block_public_policy",
    "restrict_public_buckets",
];

fn s3_public_access_not_blocked(subject: &Subject<'_>) -> Option<Hit> {
    if !subject.is("s3", &["bucket"]) {
        return None;
    }
    let block = &subject.metadata["public_access_block"];
    let off: Vec<&str> = if block.is_null() {
        PUBLIC_ACCESS_FLAGS.to_vec()
    } else {
        PUBLIC_ACCESS_FLAGS
            .into_iter()
            .filter(|flag| block[*flag] != true)
            .collect()
    };
    if off.is_empty() {
        return None;
    }
    let detail = if block.is_null() {
        "The bucket has no public access block (an account-level block is not checked)".to_string()
    } else {
        format!(
            "The bucket's public access block leaves off: {}",
            off.join(", ")
        )
    };
    Some(Hit {
        severity: Severity::Medium,
        detail,
        evidence: json!({"public_access_block": block, "not_blocked": off}),
    })
}

pub const S3_PUBLIC_ACCESS_NOT_BLOCKED: Rule = Rule {
    id: "s3-public-access-not-blocked",
    title: "S3 bucket does not block public access",
    service: "s3",
    check: s3_public_access_not_blocked,
    blind: None,
};

#[cfg(test)]
mod tests {
    use chrono::Utc;

    use super::*;

    fn check(rule: &Rule, service: &str, kind: &str, metadata: &Value) -> Option<Hit> {
        (rule.check)(&Subject {
            service,
            resource_type: kind,
            metadata,
            now: Utc::now(),
        })
    }

    fn group(ingress: &Value) -> Option<Hit> {
        check(
            &SECURITY_GROUP_OPEN,
            "ec2",
            "security-group",
            &json!({ "ingress": ingress }),
        )
    }

    fn permission(protocol: &str, from: Option<i64>, to: Option<i64>, v4: &[&str]) -> Value {
        json!({"protocol": protocol, "from_port": from, "to_port": to, "ipv4": v4, "ipv6": []})
    }

    #[test]
    fn open_ssh_is_high_and_all_traffic_is_critical() {
        let ssh = group(&json!([permission(
            "tcp",
            Some(22),
            Some(22),
            &["0.0.0.0/0"]
        )]))
        .unwrap();
        assert_eq!(ssh.severity, Severity::High);
        assert!(ssh.detail.contains("tcp 22 (SSH)"), "{}", ssh.detail);
        assert_eq!(ssh.evidence[0]["cidr"], "0.0.0.0/0");

        let all = group(&json!([
            permission("tcp", Some(443), Some(443), &["0.0.0.0/0"]),
            permission("-1", None, None, &["0.0.0.0/0"]),
        ]))
        .unwrap();
        assert_eq!(all.severity, Severity::Critical);
        assert!(all.detail.contains("all traffic"));
    }

    #[test]
    fn a_range_is_judged_by_the_sensitive_ports_it_covers() {
        let range = group(&json!([permission(
            "tcp",
            Some(5400),
            Some(5500),
            &["0.0.0.0/0"]
        )]))
        .unwrap();
        assert_eq!(range.severity, Severity::High);
        assert!(range.detail.contains("PostgreSQL"));

        let every = group(&json!([permission(
            "tcp",
            Some(0),
            Some(65535),
            &["0.0.0.0/0"]
        )]))
        .unwrap();
        assert_eq!(every.severity, Severity::Critical);

        let app = group(&json!([permission(
            "tcp",
            Some(8080),
            Some(8080),
            &["0.0.0.0/0"]
        )]))
        .unwrap();
        assert_eq!(app.severity, Severity::Medium);
    }

    #[test]
    fn web_ports_ping_and_private_sources_are_fine() {
        let ok = json!([
            permission("tcp", Some(80), Some(80), &["0.0.0.0/0"]),
            permission("tcp", Some(443), Some(443), &["0.0.0.0/0"]),
            permission("icmp", Some(-1), Some(-1), &["0.0.0.0/0"]),
            permission("tcp", Some(22), Some(22), &["10.0.0.0/8"]),
        ]);
        assert_eq!(group(&ok), None);
        assert_eq!(group(&json!([])), None);
    }

    #[test]
    fn ipv6_any_counts_as_the_internet() {
        let v6 = json!([{"protocol": "tcp", "from_port": 3389, "to_port": 3389,
                         "ipv4": [], "ipv6": ["::/0"]}]);
        let hit = group(&v6).unwrap();
        assert_eq!(
            (hit.severity, hit.evidence[0]["cidr"].as_str()),
            (Severity::High, Some("::/0"))
        );
    }

    #[test]
    fn public_rds_instances_are_flagged_but_clusters_and_private_ones_are_not() {
        let public = json!({"publicly_accessible": true, "endpoint": "db.example.com"});
        assert_eq!(
            check(&RDS_PUBLIC, "rds", "db-instance", &public)
                .unwrap()
                .severity,
            Severity::High
        );
        assert_eq!(check(&RDS_PUBLIC, "rds", "db-cluster", &public), None);
        let private = json!({"publicly_accessible": false});
        assert_eq!(check(&RDS_PUBLIC, "rds", "db-instance", &private), None);
    }

    #[test]
    fn s3_buckets_must_block_public_access() {
        let none = check(
            &S3_PUBLIC_ACCESS_NOT_BLOCKED,
            "s3",
            "bucket",
            &json!({"public_access_block": null}),
        )
        .unwrap();
        assert!(none.detail.contains("no public access block"));

        let partial = json!({"public_access_block": {
            "block_public_acls": true, "ignore_public_acls": true,
            "block_public_policy": false, "restrict_public_buckets": true}});
        let hit = check(&S3_PUBLIC_ACCESS_NOT_BLOCKED, "s3", "bucket", &partial).unwrap();
        assert_eq!(hit.evidence["not_blocked"], json!(["block_public_policy"]));

        let full = json!({"public_access_block": {
            "block_public_acls": true, "ignore_public_acls": true,
            "block_public_policy": true, "restrict_public_buckets": true}});
        assert_eq!(
            check(&S3_PUBLIC_ACCESS_NOT_BLOCKED, "s3", "bucket", &full),
            None
        );
    }
}
