//! Read the `opt:` list that protoc and buf pass to the plugin.

/// The entries of a comma-separated `opt:` list, trimmed, as a key and the value after
/// `=`. A bare key has no value. Empty entries are skipped.
pub(crate) fn pairs(parameter: &str) -> impl Iterator<Item = (&str, Option<&str>)> {
    parameter
        .split(',')
        .map(str::trim)
        .filter(|part| !part.is_empty())
        .map(|part| match part.split_once('=') {
            Some((key, value)) => (key.trim(), Some(value.trim())),
            None => (part, None),
        })
}

/// The value of the flag `key`: `true`, `false`, or a bare key, which means `true`.
pub(crate) fn flag(key: &str, value: Option<&str>) -> anyhow::Result<bool> {
    match value {
        None | Some("true") => Ok(true),
        Some("false") => Ok(false),
        Some(value) => anyhow::bail!("{key} must be true or false, got {value:?}"),
    }
}
