use std::cmp::Ordering;

/// A dotted numeric version such as `16.2` or `8.0.35`. Anything with a
/// non-numeric segment is not comparable and does not parse.
#[derive(Debug, Clone)]
pub struct Version(Vec<u64>);

impl PartialEq for Version {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other).is_eq()
    }
}

impl Eq for Version {}

impl Version {
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        let segments = text
            .trim()
            .split('.')
            .map(|segment| segment.parse::<u64>().ok())
            .collect::<Option<Vec<_>>>()?;
        (!segments.is_empty()).then_some(Self(segments))
    }

    #[must_use]
    pub const fn segment_count(&self) -> usize {
        self.0.len()
    }

    #[must_use]
    pub fn major(&self) -> u64 {
        self.0.first().copied().unwrap_or(0)
    }
}

impl Ord for Version {
    fn cmp(&self, other: &Self) -> Ordering {
        let len = self.0.len().max(other.0.len());
        (0..len)
            .map(|i| {
                let a = self.0.get(i).copied().unwrap_or(0);
                let b = other.0.get(i).copied().unwrap_or(0);
                a.cmp(&b)
            })
            .find(|ordering| ordering.is_ne())
            .unwrap_or(Ordering::Equal)
    }
}

impl PartialOrd for Version {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// The version constraint of one vulnerable CPE match.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Range {
    pub exact: Option<String>,
    pub start_including: Option<String>,
    pub start_excluding: Option<String>,
    pub end_including: Option<String>,
    pub end_excluding: Option<String>,
}

/// Why a version fell inside a range, ordered from most to least specific.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Basis {
    Exact,
    Range,
    AllVersions,
}

impl Basis {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Exact => "exact",
            Self::Range => "range",
            Self::AllVersions => "all-versions",
        }
    }
}

impl Range {
    #[must_use]
    pub const fn is_unbounded(&self) -> bool {
        self.exact.is_none()
            && self.start_including.is_none()
            && self.start_excluding.is_none()
            && self.end_including.is_none()
            && self.end_excluding.is_none()
    }

    /// `None` when the version is outside the range, or when a bound cannot be
    /// compared; an unreadable bound never produces a finding.
    #[must_use]
    pub fn matches(&self, version: &Version) -> Option<Basis> {
        if self.is_unbounded() {
            return Some(Basis::AllVersions);
        }
        if let Some(exact) = &self.exact {
            return (Version::parse(exact)? == *version).then_some(Basis::Exact);
        }
        let bound = |text: &Option<String>| text.as_deref().map(Version::parse);
        let checks = [
            (
                bound(&self.start_including),
                Ordering::is_ge as fn(Ordering) -> bool,
            ),
            (bound(&self.start_excluding), Ordering::is_gt),
            (bound(&self.end_including), Ordering::is_le),
            (bound(&self.end_excluding), Ordering::is_lt),
        ];
        for (limit, accepts) in checks {
            match limit {
                Some(None) => return None,
                Some(Some(limit)) if !accepts(version.cmp(&limit)) => return None,
                _ => {}
            }
        }
        Some(Basis::Range)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(text: &str) -> Version {
        Version::parse(text).unwrap()
    }

    #[test]
    fn versions_compare_numerically_and_ignore_trailing_zeros() {
        assert!(v("16.10") > v("16.2"));
        assert!(v("8.0.35") > v("8.0.4"));
        assert_eq!(v("7.0"), v("7.0.0"));
        assert!(Version::parse("8.0.mysql_aurora.3.05.2").is_none());
        assert!(Version::parse("6.x").is_none());
        assert!(Version::parse("").is_none());
    }

    #[test]
    fn range_bounds_are_inclusive_or_exclusive_as_declared() {
        let range = Range {
            start_including: Some("16.0".to_string()),
            end_excluding: Some("16.14".to_string()),
            ..Range::default()
        };
        assert_eq!(range.matches(&v("16.0")), Some(Basis::Range));
        assert_eq!(range.matches(&v("16.13")), Some(Basis::Range));
        assert_eq!(range.matches(&v("16.14")), None);
        assert_eq!(range.matches(&v("15.9")), None);

        let open_start = Range {
            end_including: Some("14.5".to_string()),
            ..Range::default()
        };
        assert_eq!(open_start.matches(&v("9.6.24")), Some(Basis::Range));
        assert_eq!(open_start.matches(&v("14.5")), Some(Basis::Range));
        assert_eq!(open_start.matches(&v("14.6")), None);

        let after = Range {
            start_excluding: Some("7.0".to_string()),
            ..Range::default()
        };
        assert_eq!(after.matches(&v("7.0")), None);
        assert_eq!(after.matches(&v("7.0.1")), Some(Basis::Range));
    }

    #[test]
    fn exact_and_unbounded_matches_are_labelled() {
        let exact = Range {
            exact: Some("7.2.4".to_string()),
            ..Range::default()
        };
        assert_eq!(exact.matches(&v("7.2.4")), Some(Basis::Exact));
        assert_eq!(exact.matches(&v("7.2.5")), None);
        assert_eq!(
            Range::default().matches(&v("1.0")),
            Some(Basis::AllVersions)
        );
    }

    #[test]
    fn an_unreadable_bound_never_matches() {
        let range = Range {
            end_excluding: Some("8.0.x".to_string()),
            ..Range::default()
        };
        assert_eq!(range.matches(&v("1.0")), None);
    }
}
