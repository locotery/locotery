use std::collections::BTreeMap;

use serde_json::Value;

use super::FeedError;
use crate::settings::SecurityConfig;

/// A CVE CISA lists as exploited in the wild.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KevEntry {
    pub due_date: Option<String>,
    pub ransomware: bool,
}

/// Reads the CISA Known Exploited Vulnerabilities catalog.
///
/// # Errors
///
/// When the body is not a KEV catalog.
pub fn parse_catalog(body: &Value) -> Result<BTreeMap<String, KevEntry>, FeedError> {
    let entries = body["vulnerabilities"]
        .as_array()
        .ok_or_else(|| FeedError::new("KEV catalog has no vulnerabilities"))?;
    Ok(entries
        .iter()
        .filter_map(|entry| {
            let id = entry["cveID"].as_str()?.to_string();
            Some((
                id,
                KevEntry {
                    due_date: entry["dueDate"].as_str().map(str::to_string),
                    ransomware: entry["knownRansomwareCampaignUse"] == "Known",
                },
            ))
        })
        .collect())
}

/// # Errors
///
/// When the catalog cannot be downloaded or read.
pub async fn fetch(config: &SecurityConfig) -> Result<BTreeMap<String, KevEntry>, FeedError> {
    let response = super::http_client()?
        .get(&config.kev_url)
        .send()
        .await
        .map_err(|e| FeedError::new(format!("KEV request failed: {e}")))?;
    if !response.status().is_success() {
        return Err(FeedError::new(format!(
            "KEV answered {}",
            response.status()
        )));
    }
    let body: Value = response
        .json()
        .await
        .map_err(|e| FeedError::new(format!("KEV sent unreadable JSON: {e}")))?;
    parse_catalog(&body)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn catalog_maps_cve_to_due_date_and_ransomware_use() {
        let body = json!({"vulnerabilities": [
            {"cveID": "CVE-2022-0543", "dueDate": "2022-06-08", "knownRansomwareCampaignUse": "Unknown"},
            {"cveID": "CVE-2024-1", "dueDate": "2024-01-02", "knownRansomwareCampaignUse": "Known"},
            {"vulnerabilityName": "no id"}
        ]});
        let catalog = parse_catalog(&body).unwrap();
        assert_eq!(catalog.len(), 2);
        assert_eq!(
            catalog["CVE-2022-0543"].due_date.as_deref(),
            Some("2022-06-08")
        );
        assert!(!catalog["CVE-2022-0543"].ransomware);
        assert!(catalog["CVE-2024-1"].ransomware);
        assert!(parse_catalog(&json!({})).is_err());
    }
}
