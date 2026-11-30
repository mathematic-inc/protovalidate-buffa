//! Read the `opt:` list that protoc and buf pass to the plugin.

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

pub(crate) fn flag(key: &str, value: Option<&str>) -> anyhow::Result<bool> {
    match value {
        None | Some("true") => Ok(true),
        Some("false") => Ok(false),
        Some(value) => anyhow::bail!("{key} must be true or false, got {value:?}"),
    }
}
