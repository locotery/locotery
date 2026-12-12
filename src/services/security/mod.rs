pub mod component;
pub mod kev;
pub mod nvd;
pub mod rules;
pub mod scan;
pub mod version;

use std::{fmt, time::Duration};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FeedError(String);

impl FeedError {
    #[must_use]
    pub fn new(message: impl Into<String>) -> Self {
        Self(message.into())
    }
}

impl fmt::Display for FeedError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for FeedError {}

fn http_client() -> Result<reqwest::Client, FeedError> {
    reqwest::Client::builder()
        .user_agent("locotery-security-scan")
        .timeout(Duration::from_secs(60))
        .build()
        .map_err(|e| FeedError::new(format!("cannot build HTTP client: {e}")))
}
