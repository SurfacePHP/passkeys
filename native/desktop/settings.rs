use serde_json::Value;
use std::io::Read;

// Keep this module local to the package so standalone Composer archives work.
pub(super) fn read(name: &str) -> Result<Value, &'static str> {
    let Some(dir) = std::env::var_os("SURFACE_PLUGIN_DIR") else {
        return Ok(Value::Null);
    };
    let path = std::path::PathBuf::from(dir).join(format!("{name}.settings.json"));
    if !path.is_absolute() {
        return Err("invalid plugin directory");
    }
    let meta = match path.symlink_metadata() {
        Ok(meta) => meta,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Value::Null),
        Err(_) => return Err("cannot read plugin settings"),
    };
    if !meta.is_file() || meta.len() > 131072 {
        return Err("invalid plugin settings");
    }
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .and_then(|file| file.take(131073).read_to_end(&mut bytes))
        .map_err(|_| "cannot read plugin settings")?;
    let settings: Value = serde_json::from_slice(&bytes).map_err(|_| "invalid plugin settings")?;
    if bytes.len() > 131072
        || !settings.as_object().is_some_and(|map| {
            map.values()
                .all(|v| v.as_str().is_some_and(|s| !s.is_empty()))
        })
    {
        return Err("invalid plugin settings");
    }
    Ok(settings)
}
