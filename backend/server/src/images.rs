//! Images in the conversation: screenshots the operator attaches and files the
//! agent asks to look at with `view_image`.
//!
//! The history keeps a reference by digest; the bytes live in the state
//! directory and are put into a request only at the moment it is sent. Data
//! governance cannot read what is in a picture, so governed runs refuse them.

use crate::config::JResult;
use crate::types::sha256_hex;
use base64::{engine::general_purpose::STANDARD, Engine as _};
use serde_json::{json, Value};
use std::path::Path;

/// On a history message: the images that belong to it.
pub const FIELD: &str = "jani_images";
/// Set on the message Jani adds to carry what `view_image` opened. It is not
/// something the operator said, so it does not start a new request.
pub const FROM_TOOL: &str = "jani_tool_images";
pub const MAX_IMAGE_BYTES: u64 = 4 * 1024 * 1024;
/// The newest images are sent; older ones are named instead.
pub const MAX_PER_REQUEST: usize = 8;
/// What one image counts for when making room: roughly its cost in tokens,
/// which has nothing to do with the size of its file.
pub const WEIGHT: usize = 6_000;
const DIRECTORY: &str = "images";

fn kind(bytes: &[u8]) -> Option<&'static str> {
    if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        Some("image/png")
    } else if bytes.starts_with(&[0xff, 0xd8, 0xff]) {
        Some("image/jpeg")
    } else if bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a") {
        Some("image/gif")
    } else if bytes.len() > 12 && bytes.starts_with(b"RIFF") && &bytes[8..12] == b"WEBP" {
        Some("image/webp")
    } else {
        None
    }
}

/// Check and store an image, returning the reference the history keeps.
pub fn keep(state_dir: &Path, name: &str, bytes: &[u8]) -> JResult<Value> {
    if bytes.len() as u64 > MAX_IMAGE_BYTES {
        return Err(format!(
            "{name} is larger than the {} MB image limit",
            MAX_IMAGE_BYTES / (1024 * 1024)
        ));
    }
    let mime =
        kind(bytes).ok_or_else(|| format!("{name} is not a PNG, JPEG, GIF or WEBP image"))?;
    let digest = sha256_hex(bytes);
    let directory = state_dir.join(DIRECTORY);
    std::fs::create_dir_all(&directory).map_err(|e| format!("cannot keep the image: {e}"))?;
    let target = directory.join(&digest);
    if std::fs::read(&target).map_or(true, |kept| sha256_hex(&kept) != digest) {
        let partial = directory.join(format!("{digest}.{}", crate::process::unique_id()));
        std::fs::write(&partial, bytes)
            .and_then(|()| std::fs::rename(&partial, &target))
            .map_err(|e| format!("cannot keep the image: {e}"))?;
    }
    let name: String = name.chars().filter(|c| !c.is_control()).take(120).collect();
    Ok(json!({"sha256": digest, "mime": mime, "name": name, "bytes": bytes.len()}))
}

/// An image the operator named on the command line or with `/image`.
pub fn attach(state_dir: &Path, path: &Path) -> JResult<Value> {
    let shown = path.display().to_string();
    let info = std::fs::metadata(path).map_err(|e| format!("cannot open {shown}: {e}"))?;
    if !info.is_file() {
        return Err(format!("{shown} is not a file"));
    }
    if info.len() > MAX_IMAGE_BYTES {
        return Err(format!(
            "{shown} is larger than the {} MB image limit",
            MAX_IMAGE_BYTES / (1024 * 1024)
        ));
    }
    let bytes = std::fs::read(path).map_err(|e| format!("cannot read {shown}: {e}"))?;
    let name = path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or(shown);
    keep(state_dir, &name, &bytes)
}

fn references(message: &Value) -> &[Value] {
    message[FIELD].as_array().map_or(&[], Vec::as_slice)
}

pub fn count(message: &Value) -> usize {
    references(message).len()
}

/// True when the operator has put an image into this conversation.
pub fn operator_sent_any(messages: &[Value]) -> bool {
    messages
        .iter()
        .any(|message| count(message) > 0 && message[FROM_TOOL] != true)
}

fn load(state_dir: &Path, reference: &Value) -> Option<String> {
    let digest = reference["sha256"].as_str()?;
    if digest.len() != 64 || !digest.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let bytes = std::fs::read(state_dir.join(DIRECTORY).join(digest)).ok()?;
    if bytes.len() as u64 > MAX_IMAGE_BYTES || sha256_hex(&bytes) != digest {
        return None;
    }
    let mime = kind(&bytes)?;
    Some(format!("data:{mime};base64,{}", STANDARD.encode(bytes)))
}

/// Turn the history's references into what a provider accepts. `originals` and
/// `redacted` are the same messages before and after inspection: references are
/// read from the first, text is sent from the second. `state_dir` is `None` when
/// no image may be sent.
pub fn expand(
    originals: &[Value],
    mut redacted: Vec<Value>,
    state_dir: Option<&Path>,
) -> Vec<Value> {
    let mut allowance = MAX_PER_REQUEST;
    for (original, message) in originals.iter().zip(redacted.iter_mut()).rev() {
        let Some(object) = message.as_object_mut() else {
            continue;
        };
        object.remove(FIELD);
        object.remove(FROM_TOOL);
        let references = references(original);
        if references.is_empty() {
            continue;
        }
        let mut text = object
            .get("content")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let mut pictures = Vec::new();
        for reference in references.iter().rev() {
            let url = match state_dir {
                None => Err("this run does not send images"),
                Some(_) if allowance == 0 => Err("only the newest images are sent"),
                Some(directory) => load(directory, reference).ok_or("its file is gone"),
            };
            match url {
                Ok(url) => {
                    allowance -= 1;
                    pictures.push(json!({"type": "image_url", "image_url": {"url": url}}));
                }
                Err(why) => {
                    let name = reference["name"].as_str().unwrap_or("image");
                    text.push_str(&format!("\n[image {name} is not attached: {why}]"));
                }
            }
        }
        if pictures.is_empty() {
            object.insert("content".into(), json!(text));
        } else {
            pictures.reverse();
            let mut parts = vec![json!({"type": "text", "text": text})];
            parts.append(&mut pictures);
            object.insert("content".into(), Value::Array(parts));
        }
    }
    redacted
}

#[cfg(test)]
mod tests {
    use super::*;

    const PNG: &[u8] = b"\x89PNG\r\n\x1a\nnot much of a picture";

    fn state() -> std::path::PathBuf {
        let path =
            std::env::temp_dir().join(format!("jani-images-{}", crate::process::unique_id()));
        std::fs::create_dir_all(&path).unwrap();
        path
    }

    #[test]
    fn only_real_images_of_modest_size_are_kept() {
        let dir = state();
        assert_eq!(keep(&dir, "a.png", PNG).unwrap()["mime"], "image/png");
        for bytes in [&b"<svg></svg>"[..], b"plain text", b"", b"RIFF0000WAVEfmt "] {
            assert!(keep(&dir, "x", bytes).is_err());
        }
        let mut big = PNG.to_vec();
        big.resize(MAX_IMAGE_BYTES as usize + 1, 0);
        assert!(keep(&dir, "big.png", &big).is_err());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn requests_carry_the_newest_images_and_name_the_rest() {
        let dir = state();
        let reference = keep(&dir, "a.png", PNG).unwrap();
        let message = |n: usize| json!({"role": "user", "content": "look", FIELD: vec![reference.clone(); n], FROM_TOOL: true});
        let history = vec![message(3), message(MAX_PER_REQUEST - 1)];
        let sent = expand(&history, history.clone(), Some(&dir));
        let pictures = |m: &Value| m["content"].as_array().map_or(0, |parts| parts.len() - 1);
        assert_eq!(pictures(&sent[1]), MAX_PER_REQUEST - 1);
        assert_eq!(pictures(&sent[0]), 1);
        assert!(sent[0]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("only the newest"));
        for message in &sent {
            assert!(message.get(FIELD).is_none() && message.get(FROM_TOOL).is_none());
        }
        let none = expand(&history, history.clone(), None);
        assert!(none[1]["content"]
            .as_str()
            .unwrap()
            .contains("does not send"));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_reference_cannot_point_outside_the_store_or_at_changed_bytes() {
        let dir = state();
        let reference = keep(&dir, "a.png", PNG).unwrap();
        for bad in ["../../etc/passwd", "zz", ""] {
            assert!(load(&dir, &json!({"sha256": bad})).is_none());
        }
        let path = dir
            .join(DIRECTORY)
            .join(reference["sha256"].as_str().unwrap());
        std::fs::write(path, b"\x89PNG\r\n\x1a\nswapped").unwrap();
        assert!(load(&dir, &reference).is_none());
        let _ = std::fs::remove_dir_all(dir);
    }
}
