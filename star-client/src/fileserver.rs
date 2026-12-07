//! `star serve` — host a local directory as a web file manager + WebDAV,
//! tunneled out via the Star connect path.
//!
//! This module is the embedded HTTP service that `star serve` binds on a
//! local ephemeral port. The Star tunnel (reusing the connect-token path)
//! then exposes that port publicly.
//!
//! This file implements the **human web file-manager** half of the spec
//! (`§3.1`/`§3.2`/`§4`):
//!
//! * Basic-auth middleware (any username, password must match `cfg.password`).
//! * A read-only gate that rejects every write method with `405`.
//! * Path confinement: every request path is joined to the canonical root and
//!   re-canonicalized; anything that escapes the root is rejected.
//! * A server-rendered HTML directory listing (breadcrumb + folders/files with
//!   sizes + download links + an upload form).
//! * Streamed file downloads through the WebDAV handler, including byte ranges
//!   and conditional requests.
//! * A multipart upload handler (`POST /__upload`).
//! * A WebDAV fallback (`dav-server`): every method the UI does not own (GET) —
//!   `PROPFIND`, `PROPPATCH`, `MKCOL`, `MOVE`, `COPY`, `LOCK`, `UNLOCK`,
//!   `OPTIONS`, `PUT`, `DELETE`, `HEAD` — is routed to a [`DavHandler`] backed
//!   by `LocalFs` rooted at the served dir (confinement) + `FakeLs` (no-op
//!   locks). It runs behind the SAME Basic-auth + read-only middleware, so a
//!   read-only server rejects the WebDAV write verbs before they reach dav.
//!
//! The tunnel wiring lands in a later phase — see
//! `docs/superpowers/specs/2026-05-30-star-serve-fileserver-webdav.md`.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use axum::{
    Router,
    body::Body,
    extract::{DefaultBodyLimit, Multipart, State},
    http::{HeaderMap, Method, Request, StatusCode, header},
    middleware::{self, Next},
    response::{Html, IntoResponse, Redirect, Response},
    routing::{any, post},
};
use base64::Engine as _;
use dav_server::{
    DavHandler,
    davpath::DavPath,
    fakels::FakeLs,
    fs::{
        DavDirEntry, DavFile, DavFileSystem, DavMetaData, FsError, FsFuture, FsStream, OpenOptions,
        ReadDirMeta,
    },
    localfs::LocalFs,
};

/// Configuration for the embedded file-serving HTTP app.
pub struct ServeConfig {
    /// Directory to serve as the WebDAV / file-manager root (canonicalized by
    /// the caller / later phases). All file access is confined to this root.
    pub dir: PathBuf,
    /// HTTP Basic-auth password (required; username is ignored). Public
    /// exposure boundary = tunnel URL + this password.
    pub password: String,
    /// When `true`, all write methods (PUT/POST/DELETE/MKCOL/MOVE/COPY/...)
    /// and the web upload form are rejected. Default is read-write.
    pub read_only: bool,
}

/// Shared, cheaply-cloneable state handed to handlers/middleware.
#[derive(Clone)]
struct AppState {
    /// Canonical absolute root directory; all access is confined here.
    root: PathBuf,
    password: String,
    read_only: bool,
    /// WebDAV handler. ConfinedFs checks paths before delegating to LocalFs.
    /// FakeLs advertises no-op locks for WebDAV client compatibility.
    dav: DavHandler,
}

/// Apply the same root boundary to every DAV operation, including recursive
/// COPY and both paths of MOVE. A lexical LocalFs root alone follows symlinks.
/// These path checks do not serialize changes made by other local processes.
#[derive(Clone)]
struct ConfinedFs {
    root: PathBuf,
    inner: Box<LocalFs>,
}

impl ConfinedFs {
    async fn check(&self, path: &DavPath) -> Result<(), FsError> {
        let relative = path.as_rel_ospath();
        if relative.components().any(|part| {
            !matches!(
                part,
                std::path::Component::Normal(_) | std::path::Component::CurDir
            )
        }) {
            return Err(FsError::Forbidden);
        }
        let mut candidate = self.root.join(relative);
        loop {
            match tokio::fs::canonicalize(&candidate).await {
                Ok(resolved) => {
                    return if resolved.starts_with(&self.root) {
                        Ok(())
                    } else {
                        Err(FsError::Forbidden)
                    };
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    // New files are allowed under an existing confined parent;
                    // a dangling symlink is not a new path and must not be followed.
                    match tokio::fs::symlink_metadata(&candidate).await {
                        Ok(_) => return Err(FsError::Forbidden),
                        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                        Err(error) => return Err(error.into()),
                    }
                    if candidate == self.root || !candidate.pop() {
                        return Err(FsError::Forbidden);
                    }
                }
                Err(error) => return Err(error.into()),
            }
        }
    }
}

impl DavFileSystem for ConfinedFs {
    fn open<'a>(
        &'a self,
        path: &'a DavPath,
        options: OpenOptions,
    ) -> FsFuture<'a, Box<dyn DavFile>> {
        Box::pin(async move {
            self.check(path).await?;
            self.inner.open(path, options).await
        })
    }

    fn read_dir<'a>(
        &'a self,
        path: &'a DavPath,
        _meta: ReadDirMeta,
    ) -> FsFuture<'a, FsStream<Box<dyn DavDirEntry>>> {
        Box::pin(async move {
            self.check(path).await?;
            // Directory entries must not dereference a link before its own
            // filesystem operation passes check(). DAV already hides symlinks.
            self.inner.read_dir(path, ReadDirMeta::DataSymlink).await
        })
    }

    fn metadata<'a>(&'a self, path: &'a DavPath) -> FsFuture<'a, Box<dyn DavMetaData>> {
        Box::pin(async move {
            self.check(path).await?;
            self.inner.metadata(path).await
        })
    }

    fn symlink_metadata<'a>(&'a self, path: &'a DavPath) -> FsFuture<'a, Box<dyn DavMetaData>> {
        Box::pin(async move {
            self.check(path).await?;
            self.inner.symlink_metadata(path).await
        })
    }

    fn create_dir<'a>(&'a self, path: &'a DavPath) -> FsFuture<'a, ()> {
        Box::pin(async move {
            self.check(path).await?;
            self.inner.create_dir(path).await
        })
    }

    fn remove_dir<'a>(&'a self, path: &'a DavPath) -> FsFuture<'a, ()> {
        Box::pin(async move {
            self.check(path).await?;
            self.inner.remove_dir(path).await
        })
    }

    fn remove_file<'a>(&'a self, path: &'a DavPath) -> FsFuture<'a, ()> {
        Box::pin(async move {
            self.check(path).await?;
            self.inner.remove_file(path).await
        })
    }

    fn rename<'a>(&'a self, from: &'a DavPath, to: &'a DavPath) -> FsFuture<'a, ()> {
        Box::pin(async move {
            self.check(from).await?;
            self.check(to).await?;
            self.inner.rename(from, to).await
        })
    }

    fn copy<'a>(&'a self, from: &'a DavPath, to: &'a DavPath) -> FsFuture<'a, ()> {
        Box::pin(async move {
            self.check(from).await?;
            self.check(to).await?;
            self.inner.copy(from, to).await
        })
    }
}

// ─── §4 / §3.1 pure helpers (unit-tested) ───────────────────────────────────

/// Validate an HTTP Basic `Authorization` header against the configured
/// password. The username portion is ignored entirely — any user with the
/// correct password is accepted.
///
/// Returns `true` only when the header is present, well-formed
/// (`Basic <base64("user:pass")>`), decodes to valid UTF-8 of the form
/// `user:pass`, and `pass == password`.
fn check_basic_auth(header: Option<&str>, password: &str) -> bool {
    let Some(value) = header else {
        return false;
    };
    // Scheme is case-insensitive per RFC 7617; require a single space sep.
    let Some((scheme, b64)) = value.split_once(' ') else {
        return false;
    };
    if !scheme.eq_ignore_ascii_case("Basic") {
        return false;
    }
    let b64 = b64.trim();
    let Ok(decoded) = base64::engine::general_purpose::STANDARD.decode(b64) else {
        return false;
    };
    let Ok(creds) = String::from_utf8(decoded) else {
        return false;
    };
    // Split on the FIRST colon: the username may be empty, and a password may
    // itself contain colons.
    let Some((_user, pass)) = creds.split_once(':') else {
        return false;
    };
    pass == password
}

/// Whether an HTTP method is a write method that the read-only gate must
/// reject. Covers plain HTTP writes plus the WebDAV write verbs.
fn is_write_method(method: &Method) -> bool {
    if matches!(method, &Method::PUT | &Method::POST | &Method::DELETE) {
        return true;
    }
    // WebDAV verbs are not in `http::Method`'s constants, so match by name.
    matches!(
        method.as_str(),
        "MKCOL" | "MOVE" | "COPY" | "PROPPATCH" | "LOCK" | "UNLOCK"
    )
}

/// Join `req_path` to `root`, canonicalize, and confirm the result stays
/// inside the canonical `root`. Rejects `..` traversal, absolute paths, and
/// symlink escapes.
///
/// `req_path` is the request path *relative to the root* (leading slashes are
/// stripped). For directory targets that may not yet need to exist (e.g. the
/// upload destination dir), callers pass an existing directory; this fn
/// canonicalizes the joined path, so the target must exist on disk.
fn resolve_within(root: &Path, req_path: &str) -> Result<PathBuf, ()> {
    // Percent-decoding is the caller's job; here we only treat the textual
    // path. Reject absolute request paths outright.
    let rel = req_path.trim_start_matches('/');

    // Reject any `..` component up front — defence in depth before we even
    // touch the filesystem.
    for component in Path::new(rel).components() {
        use std::path::Component;
        match component {
            Component::ParentDir => return Err(()),
            // An absolute component (root or a Windows prefix) means the path
            // tried to escape via an absolute path.
            Component::RootDir | Component::Prefix(_) => return Err(()),
            _ => {}
        }
    }

    let candidate = root.join(rel);
    let canonical = candidate.canonicalize().map_err(|_| ())?;
    let canonical_root = root.canonicalize().map_err(|_| ())?;
    if canonical.starts_with(&canonical_root) {
        Ok(canonical)
    } else {
        Err(())
    }
}

/// Render the server-side HTML listing for an already-confined directory.
/// `url_path` is the request path that maps to `dir` (always begins
/// and ends with `/`), used to build the breadcrumb and per-entry links.
fn render_listing(dir: &Path, url_path: &str, read_only: bool) -> std::io::Result<String> {
    let mut entries: Vec<(String, bool, u64)> = Vec::new();
    for entry in std::fs::read_dir(dir)? {
        let Ok(entry) = entry else { continue };
        let name = entry.file_name().to_string_lossy().into_owned();
        // Don't fail the whole listing on one unreadable entry (e.g. a dangling
        // symlink whose target metadata can't be read): fall back to the
        // no-follow file type and 0 size so the rest of the directory renders.
        let (is_dir, size) = match entry.metadata() {
            Ok(meta) => {
                let is_dir = meta.is_dir();
                (is_dir, if is_dir { 0 } else { meta.len() })
            }
            Err(_) => (entry.file_type().map(|t| t.is_dir()).unwrap_or(false), 0),
        };
        entries.push((name, is_dir, size));
    }
    // Folders first, then files, each alphabetically.
    entries.sort_by(|a, b| match (a.1, b.1) {
        (true, false) => std::cmp::Ordering::Less,
        (false, true) => std::cmp::Ordering::Greater,
        _ => a.0.to_lowercase().cmp(&b.0.to_lowercase()),
    });

    // Breadcrumb. `url_path` like "/" or "/sub/dir/".
    let mut breadcrumb = String::from("<nav class=\"crumb\"><a href=\"/\">root</a>");
    let mut acc = String::from("/");
    for seg in url_path.split('/').filter(|s| !s.is_empty()) {
        acc.push_str(seg);
        acc.push('/');
        breadcrumb.push_str(" / ");
        breadcrumb.push_str(&format!(
            "<a href=\"{}\">{}</a>",
            encode_url_path(&acc),
            html_escape(seg)
        ));
    }
    breadcrumb.push_str("</nav>");

    let mut rows = String::new();
    // Parent-directory link (unless we are at the root).
    if url_path != "/" {
        let parent = parent_url(url_path);
        rows.push_str(&format!(
            "<li class=\"dir\"><a href=\"{}\">../</a></li>",
            encode_url_path(&parent)
        ));
    }
    for (name, is_dir, size) in &entries {
        if *is_dir {
            let href = format!("{}{}/", url_path, name);
            rows.push_str(&format!(
                "<li class=\"dir\"><a href=\"{}\">{}/</a></li>",
                encode_url_path(&href),
                html_escape(name)
            ));
        } else {
            let href = format!("{}{}", url_path, name);
            rows.push_str(&format!(
                "<li class=\"file\"><a href=\"{}\" download>{}</a> <span class=\"size\">{}</span></li>",
                encode_url_path(&href),
                html_escape(name),
                human_size(*size)
            ));
        }
    }

    let upload = if read_only {
        "<p class=\"upload\">Read-only share. Browse and download files.</p>".to_string()
    } else {
        format!(
            "<form class=\"upload\" method=\"post\" action=\"/__upload\" enctype=\"multipart/form-data\">\
<input type=\"hidden\" name=\"dir\" value=\"{}\">\
<label>Upload to this folder: <input type=\"file\" name=\"file\" required></label>\
<button type=\"submit\">upload</button></form>",
            html_escape(url_path.trim_start_matches('/')),
        )
    };

    let body = format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">\
<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\
<title>star serve — {title}</title>\
<style>body{{font-family:system-ui,sans-serif;margin:2rem;max-width:48rem}}\
.crumb{{margin-bottom:1rem;color:#555}}ul{{list-style:none;padding:0}}\
li{{padding:.25rem 0;border-bottom:1px solid #eee}}.size{{color:#999;float:right}}\
.upload{{margin-top:2rem;padding:1rem;border:1px dashed #bbb}}</style>\
</head><body>{breadcrumb}<ul>{rows}</ul>{upload}\
</body></html>",
        title = html_escape(url_path),
        breadcrumb = breadcrumb,
        rows = rows,
    );
    Ok(body)
}

/// Compute the parent URL of a directory URL like "/a/b/" → "/a/".
fn parent_url(url_path: &str) -> String {
    let trimmed = url_path.trim_end_matches('/');
    match trimmed.rfind('/') {
        Some(idx) => format!("{}/", &trimmed[..idx]),
        None => "/".to_string(),
    }
}

/// Minimal HTML attribute/text escaping.
fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

/// Encode a decoded path, retaining separators and URL-unreserved bytes.
/// The resulting ASCII is also safe inside an HTML attribute.
fn encode_url_path(path: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut encoded = String::with_capacity(path.len());
    for byte in path.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'/' | b'-' | b'.' | b'_' | b'~') {
            encoded.push(byte as char);
        } else {
            encoded.push('%');
            encoded.push(HEX[(byte >> 4) as usize] as char);
            encoded.push(HEX[(byte & 15) as usize] as char);
        }
    }
    encoded
}

/// Human-readable byte size.
fn human_size(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut size = bytes as f64;
    let mut unit = 0;
    while size >= 1024.0 && unit < UNITS.len() - 1 {
        size /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{} {}", bytes, UNITS[0])
    } else {
        format!("{:.1} {}", size, UNITS[unit])
    }
}

// ─── middleware ──────────────────────────────────────────────────────────────

/// Basic-auth middleware: reject every request lacking a valid
/// `Authorization: Basic` header for the configured password.
async fn auth_middleware(
    State(state): State<Arc<AppState>>,
    req: Request<Body>,
    next: Next,
) -> Response {
    let header = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok());
    if check_basic_auth(header, &state.password) {
        next.run(req).await
    } else {
        let mut resp = StatusCode::UNAUTHORIZED.into_response();
        resp.headers_mut().insert(
            header::WWW_AUTHENTICATE,
            header::HeaderValue::from_static("Basic realm=\"star\""),
        );
        resp
    }
}

/// Read-only gate: when enabled, reject every write method with `405`.
async fn read_only_middleware(
    State(state): State<Arc<AppState>>,
    req: Request<Body>,
    next: Next,
) -> Response {
    if state.read_only && is_write_method(req.method()) {
        return StatusCode::METHOD_NOT_ALLOWED.into_response();
    }
    next.run(req).await
}

// ─── handlers ────────────────────────────────────────────────────────────────

/// `GET /` and `GET /<path>`: if the resolved path is a directory, render the
/// HTML listing; if it's a file, use the existing streaming WebDAV response.
async fn get_handler(State(state): State<Arc<AppState>>, req: Request<Body>) -> Response {
    let raw_path = req.uri().path().to_string();
    let decoded = percent_decode(&raw_path);

    // Confine to the root. The root itself ("/") maps to the root dir.
    let target = if decoded.trim_start_matches('/').is_empty() {
        state.root.clone()
    } else {
        match resolve_within(&state.root, &decoded) {
            Ok(p) => p,
            Err(()) => return StatusCode::FORBIDDEN.into_response(),
        }
    };

    let meta = match std::fs::metadata(&target) {
        Ok(m) => m,
        Err(_) => return StatusCode::NOT_FOUND.into_response(),
    };

    if meta.is_dir() {
        // Normalise the URL path to end with a trailing slash for link-building.
        let mut url_path = decoded.clone();
        if !url_path.starts_with('/') {
            url_path.insert(0, '/');
        }
        if !url_path.ends_with('/') {
            url_path.push('/');
        }
        match render_listing(&target, &url_path, state.read_only) {
            Ok(html) => Html(html).into_response(),
            Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
        }
    } else {
        dav_handler(State(state), req).await
    }
}

/// Fallback dispatcher for every route the explicit handlers don't own.
///
/// The web UI keeps `GET` (the browser asks for `GET /`, `GET /<dir>/`,
/// `GET /<file>`); everything else — `PROPFIND`, `PROPPATCH`, `MKCOL`, `MOVE`,
/// `COPY`, `LOCK`, `UNLOCK`, `OPTIONS`, `PUT`, `DELETE`, and `HEAD` for
/// non-browser clients — is handed to the WebDAV [`DavHandler`]. The read-only
/// gate and Basic-auth middleware have already run before we get here, so a
/// read-only server has rejected the WebDAV write verbs with `405` upstream.
async fn dispatch_handler(state: State<Arc<AppState>>, req: Request<Body>) -> Response {
    if req.method() == Method::GET {
        get_handler(state, req).await
    } else {
        dav_handler(state, req).await
    }
}

/// Bridge the axum request/response to `dav-server`.
///
/// `dav-server` (>= 0.11) speaks the `http` 1.x / `http-body` 1.x types that
/// axum 0.8 also uses, so the axum request body (`axum::body::Body`, an
/// `http_body::Body<Data = Bytes, Error = axum::Error>`) is accepted by
/// [`DavHandler::handle`] verbatim — no manual body buffering. The response
/// body it returns (`dav_server::body::Body`, an `http_body::Body<Data = Bytes,
/// Error = io::Error>`) is wrapped back into an `axum::body::Body`.
async fn dav_handler(State(state): State<Arc<AppState>>, req: Request<Body>) -> Response {
    let dav_resp = state.dav.handle(req).await;
    let (parts, body) = dav_resp.into_parts();
    Response::from_parts(parts, Body::new(body))
}

/// `POST /__upload`: stream the file part to a temp file under the root, then
/// rename it into `resolve_within(root, dir)/<filename>`. Streaming — rather
/// than buffering the whole upload in RAM — keeps this public endpoint safe for
/// large files. The read-only gate rejects this before we ever get here when
/// `read_only` is set. Redirects (303) back to the destination listing.
async fn upload_handler(
    State(state): State<Arc<AppState>>,
    _headers: HeaderMap,
    mut multipart: Multipart,
) -> Response {
    use tokio::io::AsyncWriteExt as _;

    let mut dir_field = None;
    let mut file_name: Option<String> = None;
    // The file part is streamed to this temp file (under the root → same
    // filesystem as the destination, so the final move is an atomic rename); it
    // is removed on every error path.
    let mut temp_path: Option<tempfile::TempPath> = None;

    loop {
        let mut field = match multipart.next_field().await {
            Ok(Some(field)) => field,
            Ok(None) => break,
            Err(_) => return StatusCode::BAD_REQUEST.into_response(),
        };
        match field.name() {
            Some("dir") => {
                if dir_field.is_some() {
                    return StatusCode::BAD_REQUEST.into_response();
                }
                let mut bytes = Vec::new();
                loop {
                    match field.chunk().await {
                        Ok(Some(chunk)) => {
                            if bytes.len() + chunk.len() > 4096 {
                                return StatusCode::PAYLOAD_TOO_LARGE.into_response();
                            }
                            bytes.extend_from_slice(&chunk);
                        }
                        Ok(None) => break,
                        Err(_) => return StatusCode::BAD_REQUEST.into_response(),
                    }
                }
                dir_field = match String::from_utf8(bytes) {
                    Ok(dir) => Some(dir),
                    Err(_) => return StatusCode::BAD_REQUEST.into_response(),
                };
            }
            Some("file") => {
                if temp_path.is_some() {
                    return StatusCode::BAD_REQUEST.into_response();
                }
                file_name = field.file_name().map(|s| s.to_string());
                let temp = match tempfile::Builder::new()
                    .prefix(".star-upload.")
                    .suffix(".part")
                    .tempfile_in(&state.root)
                {
                    Ok(temp) => temp,
                    Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
                };
                let (file, path) = temp.into_parts();
                temp_path = Some(path);
                let mut f = tokio::fs::File::from_std(file);
                loop {
                    match field.chunk().await {
                        Ok(Some(chunk)) => {
                            if f.write_all(&chunk).await.is_err() {
                                return StatusCode::INTERNAL_SERVER_ERROR.into_response();
                            }
                        }
                        Ok(None) => break,
                        Err(_) => {
                            return StatusCode::BAD_REQUEST.into_response();
                        }
                    }
                }
                if f.flush().await.is_err() {
                    return StatusCode::INTERNAL_SERVER_ERROR.into_response();
                }
            }
            _ => {
                // Drain unknown fields without buffering.
                loop {
                    match field.chunk().await {
                        Ok(Some(_)) => {}
                        Ok(None) => break,
                        Err(_) => return StatusCode::BAD_REQUEST.into_response(),
                    }
                }
            }
        }
    }

    let Some(tmp) = temp_path else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let Some(name) = file_name else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let dir_field = dir_field.unwrap_or_default();

    // The filename must be a single, safe component (no path separators, no `..`).
    let file_basename = Path::new(&name)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    if file_basename.is_empty() || file_basename == ".." {
        return StatusCode::BAD_REQUEST.into_response();
    }

    // Resolve the destination directory within the root. An empty `dir` field
    // means the root itself.
    let dest_dir = if dir_field.trim_start_matches('/').is_empty() {
        state.root.clone()
    } else {
        match resolve_within(&state.root, &dir_field) {
            Ok(p) if p.is_dir() => p,
            _ => {
                return StatusCode::FORBIDDEN.into_response();
            }
        }
    };

    let dest = dest_dir.join(file_basename);
    if tmp.persist(&dest).is_err() {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    }

    // Redirect back to the listing for the destination directory.
    let mut redirect_to = String::from("/");
    let rel = dir_field.trim_start_matches('/');
    if !rel.is_empty() {
        redirect_to.push_str(rel);
        if !redirect_to.ends_with('/') {
            redirect_to.push('/');
        }
    }
    Redirect::to(&encode_url_path(&redirect_to)).into_response()
}

/// Minimal percent-decoding for request paths (`%XX` → byte). Invalid escapes
/// are passed through verbatim. Good enough for confinement + lookup; the
/// `resolve_within` canonicalize step is the real safety boundary.
fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hi = (bytes[i + 1] as char).to_digit(16);
            let lo = (bytes[i + 2] as char).to_digit(16);
            if let (Some(hi), Some(lo)) = (hi, lo) {
                out.push((hi * 16 + lo) as u8);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

// ─── router + wiring ─────────────────────────────────────────────────────────

/// Build the axum [`Router`] for the file-serving app.
///
/// Routes:
/// * `POST /__upload` — multipart upload handler.
/// * everything else under `GET` — directory listing or file serving via the
///   fallback handler (so arbitrary nested paths route to the same handler).
///
/// Two middleware layers wrap every route: the read-only gate (innermost) and
/// Basic auth (outermost — runs first).
fn build_router(cfg: &ServeConfig) -> Router {
    // Guard filesystem operations as well as request paths: recursive DAV
    // operations and Destination headers must obey the same root boundary.
    let dav = DavHandler::builder()
        .filesystem(Box::new(ConfinedFs {
            root: cfg.dir.clone(),
            inner: LocalFs::new(cfg.dir.clone(), false, false, false),
        }))
        .locksystem(FakeLs::new())
        .build_handler();

    let state = Arc::new(AppState {
        root: cfg.dir.clone(),
        password: cfg.password.clone(),
        read_only: cfg.read_only,
        dav,
    });

    Router::new()
        .route("/__upload", post(upload_handler))
        .fallback(any(dispatch_handler))
        // Lift axum's 2 MB default body cap: the upload handler streams to disk
        // and dav-server streams PUT bodies, so neither buffers in RAM. Without
        // this, any file >2 MB (web upload OR WebDAV PUT) fails silently.
        .layer(DefaultBodyLimit::disable())
        .layer(middleware::from_fn_with_state(
            state.clone(),
            read_only_middleware,
        ))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            auth_middleware,
        ))
        .with_state(state)
}

/// Bind the embedded file server on an ephemeral `127.0.0.1` port, serve it in a
/// background task, then tunnel that port out via the SAME connect-token path
/// `star http` uses ([`crate::connect_tunnel`] → `POST {control}/v1/connect` →
/// `run_tunnel_with_options`). DRY: there is one connect implementation, shared by `http`
/// and `serve`.
///
/// `cfg.dir` is expected to already be canonical (the caller canonicalizes it);
/// it is the WebDAV / file-manager confinement root. Returns when the tunnel
/// loop ends (unrecoverable server rejection) or on a setup error.
pub async fn serve_and_tunnel(
    cfg: ServeConfig,
    token: &str,
    control: &str,
    transport: &str,
    output: crate::tunnel::OutputFormat,
) -> anyhow::Result<()> {
    let app = build_router(&cfg);

    // Ephemeral local port: bind 127.0.0.1:0 and read back the OS-assigned port.
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .map_err(|e| anyhow::anyhow!("failed to bind local file server: {e}"))?;
    let local_addr = listener
        .local_addr()
        .map_err(|e| anyhow::anyhow!("failed to read local file server address: {e}"))?;
    let port = local_addr.port();

    tracing::info!(
        "star serve: file server bound on http://{} (read_only={})",
        local_addr,
        cfg.read_only,
    );

    // Serve the file-manager app in the background; the tunnel forwards public
    // traffic to this local port.
    let server = tokio::spawn(async move {
        if let Err(e) = axum::serve(listener, app).await {
            tracing::error!("local file server error: {e}");
        }
    });

    // Snapshot the bits the banner needs before the config is moved/dropped.
    let dir_display = cfg.dir.display().to_string();
    let read_only = cfg.read_only;

    // Tunnel the ephemeral port via the shared connect path. The banner is
    // printed once the connect token resolves, just before the tunnel loop.
    let tunnel = crate::connect_tunnel(control, token, port, transport, output, move |info| {
        let public = info
            .public_url
            .clone()
            .unwrap_or_else(|| format!("https://{}", info.subdomain));
        let mode = if read_only { "read-only" } else { "read-write" };
        eprintln!();
        eprintln!(
            "Serving {dir} ({mode}) -> {url}",
            dir = dir_display,
            mode = mode,
            url = public,
        );
        eprintln!("  password-protected (HTTP Basic), WebDAV enabled");
        eprintln!();
    });

    let result = tunnel.await;
    server.abort();
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    fn b64(s: &str) -> String {
        base64::engine::general_purpose::STANDARD.encode(s.as_bytes())
    }

    // ── §1 Basic auth ─────────────────────────────────────────────────────
    #[test]
    fn check_basic_auth_correct_pw_any_user() {
        let h = format!("Basic {}", b64("alice:s3cret"));
        assert!(check_basic_auth(Some(&h), "s3cret"));
        // Username genuinely ignored — empty user with right pw still passes.
        let h2 = format!("Basic {}", b64(":s3cret"));
        assert!(check_basic_auth(Some(&h2), "s3cret"));
    }

    #[test]
    fn check_basic_auth_wrong_pw() {
        let h = format!("Basic {}", b64("alice:nope"));
        assert!(!check_basic_auth(Some(&h), "s3cret"));
    }

    #[test]
    fn check_basic_auth_missing() {
        assert!(!check_basic_auth(None, "s3cret"));
    }

    #[test]
    fn check_basic_auth_malformed_base64() {
        // Not valid base64.
        assert!(!check_basic_auth(Some("Basic !!!notbase64!!!"), "s3cret"));
        // Valid base64 but no colon separator.
        let h = format!("Basic {}", b64("nocolonhere"));
        assert!(!check_basic_auth(Some(&h), "s3cret"));
        // Wrong scheme.
        let h2 = format!("Bearer {}", b64("alice:s3cret"));
        assert!(!check_basic_auth(Some(&h2), "s3cret"));
    }

    #[test]
    fn check_basic_auth_password_with_colon() {
        // Passwords may contain colons; split on the first colon only.
        let h = format!("Basic {}", b64("alice:pa:ss:word"));
        assert!(check_basic_auth(Some(&h), "pa:ss:word"));
    }

    // ── §2 read-only gate ─────────────────────────────────────────────────
    #[test]
    fn is_write_method_classification() {
        assert!(is_write_method(&Method::PUT));
        assert!(is_write_method(&Method::POST));
        assert!(is_write_method(&Method::DELETE));
        for verb in ["MKCOL", "MOVE", "COPY", "PROPPATCH", "LOCK", "UNLOCK"] {
            let m = Method::from_bytes(verb.as_bytes()).unwrap();
            assert!(is_write_method(&m), "{verb} should be a write method");
        }
        // Reads are not write methods.
        assert!(!is_write_method(&Method::GET));
        assert!(!is_write_method(&Method::HEAD));
        assert!(!is_write_method(&Method::OPTIONS));
        let propfind = Method::from_bytes(b"PROPFIND").unwrap();
        assert!(!is_write_method(&propfind));
    }

    // ── §3 path confinement ───────────────────────────────────────────────
    #[test]
    fn resolve_within_ok_relative() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        std::fs::create_dir(root.join("a")).unwrap();
        std::fs::write(root.join("a/b.txt"), b"hi").unwrap();
        let resolved = resolve_within(root, "a/b.txt").expect("should resolve");
        assert!(resolved.ends_with("b.txt"));
        assert!(resolved.starts_with(root.canonicalize().unwrap()));
    }

    #[test]
    fn resolve_within_rejects_dotdot() {
        let tmp = tempfile::tempdir().unwrap();
        assert!(resolve_within(tmp.path(), "../etc/passwd").is_err());
        assert!(resolve_within(tmp.path(), "a/../../etc/passwd").is_err());
    }

    #[test]
    fn resolve_within_rejects_absolute() {
        let tmp = tempfile::tempdir().unwrap();
        assert!(resolve_within(tmp.path(), "/etc/passwd").is_err());
    }

    #[test]
    fn resolve_within_rejects_symlink_escape() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        // A symlink inside the root that points OUTSIDE must be rejected.
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(outside.path().join("secret.txt"), b"x").unwrap();
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(outside.path().join("secret.txt"), root.join("link"))
                .unwrap();
            assert!(resolve_within(root, "link").is_err());
        }
    }

    // ── HTML listing render ───────────────────────────────────────────────
    #[test]
    fn render_listing_contains_files_and_upload_form() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        std::fs::write(root.join("hello.txt"), b"hi").unwrap();
        std::fs::create_dir(root.join("sub")).unwrap();
        let html = render_listing(root, "/", false).unwrap();
        assert!(html.contains("hello.txt"), "listing must show the file");
        assert!(html.contains("sub/"), "listing must show the subdir");
        assert!(
            html.contains("__upload"),
            "listing must include the upload form"
        );
        assert!(
            html.contains("type=\"file\""),
            "listing must have a file input"
        );
    }

    #[test]
    fn parent_url_walks_up() {
        assert_eq!(parent_url("/a/b/"), "/a/");
        assert_eq!(parent_url("/a/"), "/");
        assert_eq!(parent_url("/"), "/");
    }
}

#[cfg(test)]
mod integration_tests {
    use super::*;
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use http_body_util::BodyExt;
    use tower::ServiceExt; // for `oneshot`

    fn auth_header(user: &str, pass: &str) -> String {
        format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode(format!("{user}:{pass}"))
        )
    }

    fn seeded_app(read_only: bool) -> (Router, tempfile::TempDir) {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(tmp.path().join("seed.txt"), b"hello star").unwrap();
        let cfg = ServeConfig {
            dir: tmp.path().canonicalize().unwrap(),
            password: "s3cret".to_string(),
            read_only,
        };
        (build_router(&cfg), tmp)
    }

    #[tokio::test]
    async fn get_root_with_auth_lists_files() {
        let (app, _tmp) = seeded_app(false);
        let resp = app
            .oneshot(
                Request::builder()
                    .uri("/")
                    .header("Authorization", auth_header("anyuser", "s3cret"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        let text = String::from_utf8_lossy(&body);
        assert!(
            text.contains("seed.txt"),
            "listing must contain seeded file"
        );
        assert!(
            text.to_lowercase().contains("upload"),
            "listing must contain upload form"
        );
    }

    #[tokio::test]
    async fn get_root_no_auth_is_401() {
        let (app, _tmp) = seeded_app(false);
        let resp = app
            .oneshot(Request::builder().uri("/").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            resp.headers()
                .get("WWW-Authenticate")
                .and_then(|v| v.to_str().ok()),
            Some("Basic realm=\"star\"")
        );
    }

    #[tokio::test]
    async fn get_file_returns_bytes() {
        let (app, _tmp) = seeded_app(false);
        let resp = app
            .oneshot(
                Request::builder()
                    .uri("/seed.txt")
                    .header("Authorization", auth_header("u", "s3cret"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(&body[..], b"hello star");
    }

    #[tokio::test]
    async fn upload_then_get_roundtrips() {
        let (app, _tmp) = seeded_app(false);
        let boundary = "X-STAR-BOUNDARY";
        let body = format!(
            "--{b}\r\nContent-Disposition: form-data; name=\"dir\"\r\n\r\n\r\n--{b}\r\n\
Content-Disposition: form-data; name=\"file\"; filename=\"up.txt\"\r\n\
Content-Type: text/plain\r\n\r\nuploaded-content\r\n--{b}--\r\n",
            b = boundary
        );
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/__upload")
                    .header("Authorization", auth_header("u", "s3cret"))
                    .header(
                        "Content-Type",
                        format!("multipart/form-data; boundary={boundary}"),
                    )
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::SEE_OTHER);

        // Now GET the uploaded file back.
        let resp2 = app
            .oneshot(
                Request::builder()
                    .uri("/up.txt")
                    .header("Authorization", auth_header("u", "s3cret"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp2.status(), StatusCode::OK);
        let body = resp2.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(&body[..], b"uploaded-content");
    }

    #[tokio::test]
    async fn large_upload_over_2mb_succeeds() {
        // Regression: axum's 2 MB DefaultBodyLimit must be lifted so the file
        // manager accepts ordinary (large) files, and the streamed write must
        // round-trip the full payload. 3 MiB > the old default cap.
        let (app, _tmp) = seeded_app(false);
        let boundary = "X-STAR-BIG";
        let payload = vec![b'Z'; 3 * 1024 * 1024];
        let mut body: Vec<u8> = Vec::new();
        body.extend_from_slice(
            format!(
                "--{boundary}\r\nContent-Disposition: form-data; name=\"dir\"\r\n\r\n\r\n\
--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"big.bin\"\r\n\
Content-Type: application/octet-stream\r\n\r\n"
            )
            .as_bytes(),
        );
        body.extend_from_slice(&payload);
        body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());

        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/__upload")
                    .header("Authorization", auth_header("u", "s3cret"))
                    .header(
                        "Content-Type",
                        format!("multipart/form-data; boundary={boundary}"),
                    )
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::SEE_OTHER);

        let resp2 = app
            .oneshot(
                Request::builder()
                    .uri("/big.bin")
                    .header("Authorization", auth_header("u", "s3cret"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp2.status(), StatusCode::OK);
        let got = resp2.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(
            got.len(),
            3 * 1024 * 1024,
            "full large file must round-trip"
        );
    }

    // ── WebDAV (dav-server bridge) ────────────────────────────────────────
    #[tokio::test]
    async fn options_advertises_dav() {
        let (app, _tmp) = seeded_app(false);
        let resp = app
            .oneshot(
                Request::builder()
                    .method("OPTIONS")
                    .uri("/")
                    .header("Authorization", auth_header("u", "s3cret"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        // dav-server answers OPTIONS with a `DAV:` capability header.
        let dav = resp
            .headers()
            .get("DAV")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        assert!(
            dav.split(',').any(|c| c.trim() == "1"),
            "OPTIONS must advertise DAV class 1, got DAV: {dav:?}"
        );
    }

    #[tokio::test]
    async fn propfind_returns_multistatus_with_entry() {
        let (app, _tmp) = seeded_app(false);
        let resp = app
            .oneshot(
                Request::builder()
                    .method("PROPFIND")
                    .uri("/")
                    .header("Authorization", auth_header("u", "s3cret"))
                    .header("Depth", "1")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::MULTI_STATUS,
            "PROPFIND must return 207 Multi-Status"
        );
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        let text = String::from_utf8_lossy(&body);
        assert!(
            text.contains("seed.txt"),
            "PROPFIND body must list the seeded entry, got: {text}"
        );
    }

    #[tokio::test]
    async fn put_creates_file_then_get_roundtrips() {
        let (app, tmp) = seeded_app(false);
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri("/new.txt")
                    .header("Authorization", auth_header("u", "s3cret"))
                    .body(Body::from("dav-put-content"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert!(
            matches!(
                resp.status(),
                StatusCode::CREATED | StatusCode::NO_CONTENT | StatusCode::OK
            ),
            "PUT should create the file (201/204/200), got {}",
            resp.status()
        );
        // The file is on disk under the served root.
        let on_disk = std::fs::read_to_string(tmp.path().join("new.txt")).unwrap();
        assert_eq!(on_disk, "dav-put-content");

        // And the UI GET serves it back.
        let resp2 = app
            .oneshot(
                Request::builder()
                    .uri("/new.txt")
                    .header("Authorization", auth_header("u", "s3cret"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp2.status(), StatusCode::OK);
        let body = resp2.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(&body[..], b"dav-put-content");
    }

    #[tokio::test]
    async fn read_only_blocks_put() {
        let (app, tmp) = seeded_app(true);
        let resp = app
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri("/nope.txt")
                    .header("Authorization", auth_header("u", "s3cret"))
                    .body(Body::from("x"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::METHOD_NOT_ALLOWED);
        assert!(
            !tmp.path().join("nope.txt").exists(),
            "read-only PUT must not write to disk"
        );
    }

    #[tokio::test]
    async fn dav_put_no_auth_is_401() {
        let (app, _tmp) = seeded_app(false);
        let resp = app
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri("/x.txt")
                    .body(Body::from("x"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn read_only_blocks_post_upload() {
        let (app, _tmp) = seeded_app(true);
        let boundary = "B";
        let body = format!(
            "--{b}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"x.txt\"\r\n\r\nq\r\n--{b}--\r\n",
            b = boundary
        );
        let resp = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/__upload")
                    .header("Authorization", auth_header("u", "s3cret"))
                    .header(
                        "Content-Type",
                        format!("multipart/form-data; boundary={boundary}"),
                    )
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::METHOD_NOT_ALLOWED);
    }
}
