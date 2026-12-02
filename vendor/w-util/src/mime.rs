//! `mime` — file-extension / stored-hint → MIME content-type.
//!
//! A **superset** of the inline `match extension { … }` maps the fleet hand-rolled
//! independently: legacy consumer `files.rs::detect_mime` (images/video/audio/pdf/markdown/
//! office), w-transfer's THREE copies (`guess_mime` / `content_type_from_filename`
//! / `extract_content_type` — web assets), omni-nvr (`ppm`), OneMan (`gif`), and
//! w-maas (fonts + web assets). One table instead of five drifting ones.
//!
//! Deliberately returns **base** MIME types with **no `; charset=utf-8` suffix**:
//! the fleet disagrees on which types get a charset (legacy consumer suffixes md/txt/html;
//! w-maas additionally suffixes css/js/json/xml), so that policy stays local to
//! each consumer — append it yourself after calling this. The extension match is
//! case-insensitive. `md` → `text/markdown` (the canonical answer; a consumer that
//! historically returned `text/plain` for `.md` should special-case it locally if
//! byte-identical output matters).
//!
//! std-only, zero dependencies — like the rest of `w-util`.

use std::path::Path;

/// The fallback content-type when nothing matches (every surveyed consumer uses
/// exactly this).
pub const DEFAULT_MIME: &str = "application/octet-stream";

/// Map a bare file extension (no leading dot, any case) to a base MIME type.
///
/// Returns `None` for an unknown extension — callers fall back to [`DEFAULT_MIME`].
///
/// ```
/// # use w_util::mime::extension_to_mime;
/// assert_eq!(extension_to_mime("PNG"), Some("image/png"));
/// assert_eq!(extension_to_mime("md"), Some("text/markdown"));
/// assert_eq!(extension_to_mime("woff2"), Some("font/woff2"));
/// assert_eq!(extension_to_mime("nope"), None);
/// ```
pub fn extension_to_mime(ext: &str) -> Option<&'static str> {
    Some(match ext.to_ascii_lowercase().as_str() {
        // images
        "jpg" | "jpeg" => "image/jpeg",
        "png" => "image/png",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "bmp" => "image/bmp",
        "svg" => "image/svg+xml",
        "ico" => "image/x-icon",
        "ppm" => "image/x-portable-pixmap",
        // video
        "mp4" => "video/mp4",
        "mov" => "video/quicktime",
        "webm" => "video/webm",
        "avi" => "video/x-msvideo",
        "mkv" => "video/x-matroska",
        // audio
        "wav" => "audio/wav",
        "mp3" => "audio/mpeg",
        "flac" => "audio/flac",
        "m4a" => "audio/mp4",
        "aac" => "audio/aac",
        "ogg" => "audio/ogg",
        "opus" => "audio/opus",
        // documents
        "pdf" => "application/pdf",
        "epub" => "application/epub+zip",
        "tex" | "latex" => "application/x-tex",
        "doc" => "application/msword",
        "docx" => "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        "pptx" => "application/vnd.openxmlformats-officedocument.presentationml.presentation",
        "xlsx" => "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        // text / web (base types — apply "; charset=utf-8" locally if your consumer does)
        "md" | "markdown" => "text/markdown",
        "txt" | "log" => "text/plain",
        "html" | "htm" => "text/html",
        "css" => "text/css",
        "js" | "mjs" => "application/javascript",
        "json" | "map" => "application/json",
        "xml" => "application/xml",
        "webmanifest" => "application/manifest+json",
        // archives
        "zip" => "application/zip",
        "tar" => "application/x-tar",
        "gz" | "gzip" => "application/gzip",
        // fonts
        "woff" => "font/woff",
        "woff2" => "font/woff2",
        "ttf" => "font/ttf",
        "otf" => "font/otf",
        _ => return None,
    })
}

/// Resolve a content-type from an optional **stored hint**, then the filename
/// extension — legacy consumer `detect_mime` semantics.
///
/// Precedence:
/// 1. A non-empty `hint` that already looks like a full MIME type (contains `/`)
///    is returned as-is with any `; …` parameters stripped (e.g. a stored
///    `"image/jpeg; q=1"` → `"image/jpeg"`).
/// 2. A non-empty `hint` that is a bare alias (`"jpg"`) is normalized via
///    [`extension_to_mime`].
/// 3. Otherwise the `filename`'s extension is mapped via [`extension_to_mime`].
/// 4. Failing all, [`DEFAULT_MIME`].
///
/// ```
/// # use w_util::mime::detect_mime;
/// assert_eq!(detect_mime(Some("jpg"), "x.bin"), "image/jpeg");        // alias hint wins
/// assert_eq!(detect_mime(Some("image/png; x=1"), "x.bin"), "image/png"); // full-mime hint, params stripped
/// assert_eq!(detect_mime(None, "report.pdf"), "application/pdf");      // extension fallback
/// assert_eq!(detect_mime(None, "noext"), "application/octet-stream");  // default
/// ```
pub fn detect_mime(hint: Option<&str>, filename: &str) -> String {
    if let Some(h) = hint.map(str::trim).filter(|h| !h.is_empty()) {
        if h.contains('/') {
            return h.split(';').next().unwrap_or(h).trim().to_string();
        }
        if let Some(m) = extension_to_mime(h) {
            return m.to_string();
        }
    }
    let ext = Path::new(filename)
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("");
    extension_to_mime(ext).unwrap_or(DEFAULT_MIME).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn covers_every_surveyed_family() {
        // images / video / audio / docs / web / archives / fonts — one per family
        for (ext, want) in [
            ("jpeg", "image/jpeg"),
            ("ppm", "image/x-portable-pixmap"), // omni-nvr
            ("gif", "image/gif"),               // OneMan
            ("mkv", "video/x-matroska"),
            ("opus", "audio/opus"),
            ("docx", "application/vnd.openxmlformats-officedocument.wordprocessingml.document"),
            ("epub", "application/epub+zip"),
            ("css", "text/css"),                // w-transfer / w-maas
            ("js", "application/javascript"),
            ("tar", "application/x-tar"),       // w-transfer
            ("woff2", "font/woff2"),            // w-maas
            ("webmanifest", "application/manifest+json"),
        ] {
            assert_eq!(extension_to_mime(ext), Some(want), "{ext}");
        }
    }

    #[test]
    fn extension_match_is_case_insensitive() {
        assert_eq!(extension_to_mime("PNG"), Some("image/png"));
        assert_eq!(extension_to_mime("JPG"), Some("image/jpeg"));
    }

    #[test]
    fn markdown_is_canonical_text_markdown() {
        assert_eq!(extension_to_mime("md"), Some("text/markdown"));
        assert_eq!(extension_to_mime("markdown"), Some("text/markdown"));
    }

    #[test]
    fn unknown_extension_is_none() {
        assert_eq!(extension_to_mime("xyz"), None);
        assert_eq!(extension_to_mime(""), None);
    }

    #[test]
    fn detect_prefers_alias_hint_then_full_mime_then_extension_then_default() {
        assert_eq!(detect_mime(Some("jpg"), "x.bin"), "image/jpeg");
        assert_eq!(detect_mime(Some("image/png"), "x.bin"), "image/png");
        assert_eq!(detect_mime(Some("image/png; charset=binary"), "x.bin"), "image/png");
        assert_eq!(detect_mime(Some("  "), "report.pdf"), "application/pdf"); // blank hint ignored
        assert_eq!(detect_mime(None, "a/b/c.webp"), "image/webp");
        assert_eq!(detect_mime(None, "noext"), DEFAULT_MIME);
        assert_eq!(detect_mime(Some("totally-unknown"), "noext"), DEFAULT_MIME);
    }
}
