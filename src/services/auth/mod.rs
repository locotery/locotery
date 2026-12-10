pub mod entra;

/// `value` if it is a path on this site, else `None`. Guards every
/// post-sign-in redirect against open redirects (`//evil.example`,
/// `/\evil.example`, absolute URLs).
#[must_use]
pub fn safe_return_to(value: Option<&str>) -> Option<String> {
    let value = value?.trim();
    let is_local_path = value.starts_with('/')
        && !value.starts_with("//")
        && !value.contains('\\')
        && !value.chars().any(char::is_control);
    is_local_path.then(|| value.to_string())
}

#[cfg(test)]
mod tests {
    use super::safe_return_to;

    #[test]
    fn only_same_site_paths_survive() {
        assert_eq!(
            safe_return_to(Some("/infra?stack=prod")),
            Some("/infra?stack=prod".into())
        );
        assert_eq!(safe_return_to(Some("//evil.example")), None);
        assert_eq!(safe_return_to(Some("/\\evil.example")), None);
        assert_eq!(safe_return_to(Some("https://evil.example")), None);
        assert_eq!(safe_return_to(Some("/ok\r\nSet-Cookie: x")), None);
        assert_eq!(safe_return_to(None), None);
    }
}
