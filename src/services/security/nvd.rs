use std::time::Duration;

use chrono::{DateTime, FixedOffset, NaiveDateTime, Utc};
use serde_json::Value;

use super::{FeedError, component::Component, version::Range};
use crate::settings::SecurityConfig;

const PAGE_SIZE: usize = 2000;
const MAX_ATTEMPTS: u32 = 4;
/// NVD allows 5 requests per 30 seconds without a key and 50 with one.
const PAUSE_WITHOUT_KEY: Duration = Duration::from_millis(6500);
const PAUSE_WITH_KEY: Duration = Duration::from_millis(700);
const RETRY_BACKOFF: Duration = Duration::from_secs(15);

/// One vulnerable software range of a CVE.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Affected {
    pub vendor: String,
    pub product: String,
    pub range: Range,
}

#[derive(Debug, Clone, PartialEq)]
pub struct CveRecord {
    pub id: String,
    pub description: String,
    pub cvss_score: Option<f64>,
    pub severity: Option<String>,
    pub published_at: Option<DateTime<FixedOffset>>,
    pub modified_at: Option<DateTime<FixedOffset>>,
    pub affected: Vec<Affected>,
}

fn nvd_time(text: &str) -> Option<DateTime<FixedOffset>> {
    NaiveDateTime::parse_from_str(text, "%Y-%m-%dT%H:%M:%S%.f")
        .ok()
        .map(|naive| naive.and_utc().fixed_offset())
}

fn cvss(cve: &Value) -> (Option<f64>, Option<String>) {
    let metrics = &cve["metrics"];
    [
        "cvssMetricV40",
        "cvssMetricV31",
        "cvssMetricV30",
        "cvssMetricV2",
    ]
    .iter()
    .find_map(|key| metrics.get(*key)?.as_array()?.first())
    .map_or((None, None), |metric| {
        let data = &metric["cvssData"];
        let severity = data["baseSeverity"]
            .as_str()
            .or_else(|| metric["baseSeverity"].as_str())
            .map(str::to_ascii_lowercase);
        (data["baseScore"].as_f64(), severity)
    })
}

fn version_field(text: &str) -> Option<String> {
    (text != "*" && text != "-").then(|| text.to_string())
}

/// A vulnerable application CPE match as an [`Affected`]. Hardware, operating
/// system and not-vulnerable matches carry no finding of their own.
fn affected_from_match(entry: &Value) -> Option<Affected> {
    if !entry["vulnerable"].as_bool()? {
        return None;
    }
    let criteria = entry["criteria"].as_str()?;
    if criteria.contains("\\:") {
        return None;
    }
    let mut fields = criteria.split(':');
    let (prefix, spec, part) = (fields.next()?, fields.next()?, fields.next()?);
    if prefix != "cpe" || spec != "2.3" || part != "a" {
        return None;
    }
    let (vendor, product, version) = (fields.next()?, fields.next()?, fields.next()?);
    let bound = |key: &str| entry[key].as_str().map(str::to_string);
    let range = Range {
        exact: version_field(version),
        start_including: bound("versionStartIncluding"),
        start_excluding: bound("versionStartExcluding"),
        end_including: bound("versionEndIncluding"),
        end_excluding: bound("versionEndExcluding"),
    };
    if version == "-" {
        return None;
    }
    Some(Affected {
        vendor: vendor.to_string(),
        product: product.to_string(),
        range,
    })
}

/// Reads one `vulnerabilities[].cve` object of an NVD 2.0 response.
#[must_use]
pub fn parse_cve(cve: &Value) -> Option<CveRecord> {
    let id = cve["id"].as_str()?.to_string();
    let description = cve["descriptions"]
        .as_array()?
        .iter()
        .find(|d| d["lang"] == "en")
        .and_then(|d| d["value"].as_str())
        .unwrap_or_default()
        .to_string();
    let (cvss_score, severity) = cvss(cve);
    let mut affected: Vec<Affected> = cve["configurations"]
        .as_array()
        .into_iter()
        .flatten()
        .flat_map(|configuration| configuration["nodes"].as_array().into_iter().flatten())
        .flat_map(|node| node["cpeMatch"].as_array().into_iter().flatten())
        .filter_map(affected_from_match)
        .collect();
    affected.dedup();
    Some(CveRecord {
        id,
        description,
        cvss_score,
        severity,
        published_at: cve["published"].as_str().and_then(nvd_time),
        modified_at: cve["lastModified"].as_str().and_then(nvd_time),
        affected,
    })
}

/// Reads a whole response page: the records, and the paging counters.
///
/// # Errors
///
/// When the body is not an NVD 2.0 response.
pub fn parse_page(body: &Value) -> Result<(Vec<CveRecord>, usize), FeedError> {
    let total = body["totalResults"]
        .as_u64()
        .ok_or_else(|| FeedError::new("NVD response has no totalResults"))?;
    let records = body["vulnerabilities"]
        .as_array()
        .ok_or_else(|| FeedError::new("NVD response has no vulnerabilities"))?
        .iter()
        .filter_map(|v| parse_cve(&v["cve"]))
        .collect();
    Ok((records, usize::try_from(total).unwrap_or(usize::MAX)))
}

pub struct NvdClient {
    http: reqwest::Client,
    url: String,
    api_key: Option<String>,
    pause: Duration,
}

impl NvdClient {
    /// # Errors
    ///
    /// When the HTTP client cannot be built.
    pub fn new(config: &SecurityConfig) -> Result<Self, FeedError> {
        let api_key = config
            .nvd_api_key
            .clone()
            .filter(|key| !key.trim().is_empty());
        Ok(Self {
            http: super::http_client()?,
            url: config.nvd_url.clone(),
            pause: if api_key.is_some() {
                PAUSE_WITH_KEY
            } else {
                PAUSE_WITHOUT_KEY
            },
            api_key,
        })
    }

    async fn get_page(&self, cpe_name: &str, start_index: usize) -> Result<Value, FeedError> {
        let mut last_error = FeedError::new("no attempt was made");
        for attempt in 1..=MAX_ATTEMPTS {
            let mut request = self.http.get(&self.url).query(&[
                ("cpeName", cpe_name),
                ("resultsPerPage", &PAGE_SIZE.to_string()),
                ("startIndex", &start_index.to_string()),
            ]);
            if let Some(key) = &self.api_key {
                request = request.header("apiKey", key);
            }
            match request.send().await {
                Ok(response) if response.status().is_success() => {
                    return response
                        .json()
                        .await
                        .map_err(|e| FeedError::new(format!("NVD sent unreadable JSON: {e}")));
                }
                Ok(response) => {
                    let status = response.status();
                    last_error = FeedError::new(format!("NVD answered {status} for {cpe_name}"));
                    if !matches!(status.as_u16(), 403 | 429 | 502 | 503 | 504) {
                        return Err(last_error);
                    }
                }
                Err(e) => last_error = FeedError::new(format!("NVD request failed: {e}")),
            }
            tokio::time::sleep(RETRY_BACKOFF * attempt).await;
        }
        Err(last_error)
    }

    /// Every CVE NVD considers a candidate for the component. NVD also returns
    /// CVEs whose vulnerable ranges exclude the version, so callers must still
    /// evaluate the ranges.
    ///
    /// # Errors
    ///
    /// When NVD cannot be reached or answers with something unreadable.
    pub async fn candidates(&self, component: &Component) -> Result<Vec<CveRecord>, FeedError> {
        let cpe_name = component.cpe_name();
        let mut records = Vec::new();
        let mut start_index = 0;
        loop {
            let body = self.get_page(&cpe_name, start_index).await?;
            let (page, total) = parse_page(&body)?;
            let returned = body["vulnerabilities"].as_array().map_or(0, Vec::len);
            records.extend(page);
            start_index += returned;
            if returned == 0 || start_index >= total {
                return Ok(records);
            }
            tokio::time::sleep(self.pause).await;
        }
    }

    /// The pause that keeps consecutive component lookups under the rate limit.
    pub async fn rest(&self) {
        tokio::time::sleep(self.pause).await;
    }
}

#[must_use]
pub fn fetched_at() -> DateTime<FixedOffset> {
    Utc::now().fixed_offset()
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn sample() -> Value {
        json!({
            "id": "CVE-2026-0001",
            "published": "2026-02-09T15:15:14.250",
            "lastModified": "2026-03-01T10:00:00.000",
            "descriptions": [
                {"lang": "es", "value": "hola"},
                {"lang": "en", "value": "A flaw."}
            ],
            "metrics": {
                "cvssMetricV31": [{"cvssData": {"baseScore": 8.8, "baseSeverity": "HIGH"}}],
                "cvssMetricV2": [{"cvssData": {"baseScore": 6.0}, "baseSeverity": "MEDIUM"}]
            },
            "configurations": [{"nodes": [{"operator": "OR", "cpeMatch": [
                {"vulnerable": true,
                 "criteria": "cpe:2.3:a:postgresql:postgresql:*:*:*:*:*:*:*:*",
                 "versionStartIncluding": "16.0", "versionEndExcluding": "16.14"},
                {"vulnerable": true,
                 "criteria": "cpe:2.3:a:redis:redis:7.0.7:*:*:*:*:*:*:*"},
                {"vulnerable": false,
                 "criteria": "cpe:2.3:a:postgresql:postgresql:*:*:*:*:*:*:*:*"},
                {"vulnerable": true,
                 "criteria": "cpe:2.3:o:linux:linux_kernel:*:*:*:*:*:*:*:*",
                 "versionEndExcluding": "6.1"},
                {"vulnerable": true,
                 "criteria": "cpe:2.3:a:vendor:product:-:*:*:*:*:*:*:*"}
            ]}]}]
        })
    }

    #[test]
    fn cve_is_read_with_best_cvss_and_only_vulnerable_application_ranges() {
        let record = parse_cve(&sample()).unwrap();
        assert_eq!(record.id, "CVE-2026-0001");
        assert_eq!(record.description, "A flaw.");
        assert_eq!(record.cvss_score, Some(8.8));
        assert_eq!(record.severity.as_deref(), Some("high"));
        assert_eq!(
            record.published_at.unwrap().to_rfc3339(),
            "2026-02-09T15:15:14.250+00:00"
        );

        assert_eq!(record.affected.len(), 2);
        let pg = &record.affected[0];
        assert_eq!(
            (pg.vendor.as_str(), pg.product.as_str()),
            ("postgresql", "postgresql")
        );
        assert_eq!(pg.range.start_including.as_deref(), Some("16.0"));
        assert_eq!(pg.range.end_excluding.as_deref(), Some("16.14"));
        assert!(pg.range.exact.is_none());
        assert_eq!(record.affected[1].range.exact.as_deref(), Some("7.0.7"));
    }

    #[test]
    fn cvss_falls_back_to_v2_and_tolerates_no_metrics() {
        let v2_only = json!({
            "id": "CVE-2010-1",
            "descriptions": [],
            "metrics": {"cvssMetricV2": [{"cvssData": {"baseScore": 5.0}, "baseSeverity": "MEDIUM"}]},
        });
        let record = parse_cve(&v2_only).unwrap();
        assert_eq!(record.cvss_score, Some(5.0));
        assert_eq!(record.severity.as_deref(), Some("medium"));

        let bare = json!({"id": "CVE-2026-2", "descriptions": []});
        let record = parse_cve(&bare).unwrap();
        assert_eq!(record.cvss_score, None);
        assert_eq!(record.affected, Vec::new());
    }

    #[test]
    fn a_page_reports_its_total_and_rejects_foreign_bodies() {
        let body = json!({"totalResults": 3, "vulnerabilities": [{"cve": sample()}]});
        let (records, total) = parse_page(&body).unwrap();
        assert_eq!((records.len(), total), (1, 3));
        assert!(parse_page(&json!({"message": "rate limited"})).is_err());
    }
}
