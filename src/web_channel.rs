//! Optional independently activated, signed same-origin Web artifacts.
//! Only immutable verified bytes enter the HTTP path. The embedded dashboard
//! remains available if no channel is configured or activation fails.
use anyhow::{Context, Result, ensure};
use axum::{
    body::Body,
    http::{HeaderMap, StatusCode, header},
    response::Response,
};
use bytes::Bytes;
use ring::signature::{ED25519, UnparsedPublicKey};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, HashMap},
    fs::{self, OpenOptions},
    io::Read,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    sync::{Arc, OnceLock, RwLock, mpsc},
    thread,
    time::Duration,
};

const DOMAIN: &[u8] = b"AI-COMMANDER/web-component-manifest/v1\0";
pub(crate) const API_CONTRACT: u32 = 1;
const MAX_FILE: usize = 16 * 1024 * 1024;
const MAX_BUNDLE: usize = 32 * 1024 * 1024;

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct Pointer {
    active: Option<String>,
    previous: Option<String>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Pin {
    sha256: String,
    size: usize,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Package {
    name: String,
    sha256: String,
    size: usize,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Release {
    component: String,
    version: String,
    tag: String,
    published: bool,
    publisher_public_key_id: String,
    source_commit: String,
    source_tree: String,
    build_ci_run: u64,
    api_contract: u32,
    package: Package,
    members: BTreeMap<String, Pin>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Index {
    path: String,
    sha256: String,
    size: usize,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StaticAsset {
    path: String,
    sha256: String,
    size: usize,
    content_type: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StaticManifest {
    format: u32,
    version: String,
    same_origin_config: String,
    api_contract: u32,
    index: Index,
    assets: Vec<StaticAsset>,
}
struct Asset {
    mime: &'static str,
    body: Bytes,
    etag: String,
}
struct Bundle {
    version: String,
    index: Bytes,
    assets: HashMap<String, Arc<Asset>>,
}
struct Config {
    root: PathBuf,
    public: [u8; 32],
}
#[derive(Default)]
struct State {
    pointer: Option<Vec<u8>>,
    active: Option<Arc<Bundle>>,
    previous: Option<Arc<Bundle>>,
}
static WEB: OnceLock<Arc<RwLock<State>>> = OnceLock::new();

fn hash(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}
fn valid_hex(raw: &str, len: usize) -> bool {
    raw.len() == len
        && raw
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn valid_version(raw: &str) -> bool {
    let Some(raw) = raw.strip_prefix('v') else {
        return false;
    };
    let parts: Vec<_> = raw.split('.').collect();
    parts.len() == 3
        && parts.iter().all(|p| {
            !p.is_empty()
                && p.len() <= 9
                && p.bytes().all(|b| b.is_ascii_digit())
                && (p.len() == 1 || !p.starts_with('0'))
        })
}
fn public_key(raw: &str) -> Result<[u8; 32]> {
    ensure!(valid_hex(raw, 64), "invalid Web publisher public key");
    let mut out = [0; 32];
    for (index, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&raw[index * 2..index * 2 + 2], 16)?;
    }
    Ok(out)
}
fn trusted_metadata(m: &fs::Metadata) -> bool {
    (m.uid() == 0 || m.uid() == unsafe { libc::geteuid() }) && m.mode() & 0o022 == 0
}
fn directory(path: &Path) -> Result<()> {
    let m = fs::symlink_metadata(path)?;
    ensure!(
        m.is_dir() && trusted_metadata(&m) && path.canonicalize()? == path,
        "untrusted Web directory"
    );
    Ok(())
}
fn read_regular(path: &Path, max: usize) -> Result<Vec<u8>> {
    let mut f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let m = f.metadata()?;
    ensure!(
        m.is_file()
            && m.nlink() == 1
            && trusted_metadata(&m)
            && m.len() > 0
            && m.len() <= max as u64,
        "invalid Web artifact file"
    );
    let mut bytes = Vec::with_capacity(m.len() as usize);
    f.by_ref().take(max as u64 + 1).read_to_end(&mut bytes)?;
    ensure!(bytes.len() == m.len() as usize, "Web artifact file changed");
    Ok(bytes)
}
fn verify_pin(bytes: &[u8], pin: &Pin) -> bool {
    pin.size == bytes.len() && valid_hex(&pin.sha256, 64) && pin.sha256 == hash(bytes)
}
fn asset_name<'a>(path: &'a str, digest: &str) -> Option<(&'a str, &'static str)> {
    if !valid_hex(digest, 64) {
        return None;
    }
    let file = path.strip_prefix("/assets/")?;
    for (base, ext, mime) in [
        ("commander-icon", "svg", "image/svg+xml"),
        ("theme-init", "js", "text/javascript; charset=utf-8"),
        ("dashboard", "js", "text/javascript; charset=utf-8"),
        ("dashboard", "css", "text/css; charset=utf-8"),
    ] {
        if file == format!("{base}.{digest}.{ext}") {
            return Some((file, mime));
        }
    }
    None
}
fn load_bundle(config: &Config, selected: &str) -> Result<Bundle> {
    ensure!(valid_version(selected), "invalid Web version");
    let versions = config.root.join("releases");
    directory(&versions)?;
    let dir = versions.join(selected);
    directory(&dir)?;
    directory(&dir.join("assets"))?;
    let raw = read_regular(&dir.join("web-release-manifest.json"), 128 * 1024)?;
    let signature = read_regular(&dir.join("web-release.sig"), 64)?;
    ensure!(signature.len() == 64, "invalid Web signature size");
    let authenticated = [DOMAIN, raw.as_slice()].concat();
    UnparsedPublicKey::new(&ED25519, config.public)
        .verify(&authenticated, &signature)
        .map_err(|_| anyhow::anyhow!("Web signature invalid"))?;
    let release: Release = serde_json::from_slice(&raw)?;
    ensure!(
        release.component == "web"
            && release.version == selected
            && release.tag == format!("web-{selected}")
            && release.published
            && release.api_contract == API_CONTRACT
            && release.publisher_public_key_id == hash(&config.public)
            && valid_hex(&release.source_commit, 40)
            && valid_hex(&release.source_tree, 40)
            && release.build_ci_run > 0
            && release.package.name == format!("ai-commander-web-{selected}.tar.gz")
            && valid_hex(&release.package.sha256, 64)
            && release.package.size > 0
            && release.package.size <= MAX_BUNDLE
            && release.members.len() == 7,
        "incompatible Web release identity"
    );
    let static_raw = read_regular(&dir.join("manifest.json"), 128 * 1024)?;
    ensure!(
        release
            .members
            .get("manifest.json")
            .is_some_and(|p| verify_pin(&static_raw, p)),
        "Web manifest pin mismatch"
    );
    let manifest: StaticManifest = serde_json::from_slice(&static_raw)?;
    ensure!(
        manifest.format == 1
            && manifest.version == selected
            && manifest.api_contract == API_CONTRACT
            && manifest.same_origin_config == "/assets/dashboard-config.js"
            && manifest.index.path == "/index.html"
            && manifest.assets.len() == 4,
        "incompatible Web static manifest"
    );
    let html = read_regular(&dir.join("index.html"), MAX_FILE)?;
    ensure!(
        release
            .members
            .get("index.html")
            .is_some_and(|p| verify_pin(&html, p))
            && manifest.index.size == html.len()
            && manifest.index.sha256 == hash(&html),
        "Web index pin mismatch"
    );
    let headers = read_regular(&dir.join("_headers"), 128 * 1024)?;
    ensure!(
        release
            .members
            .get("_headers")
            .is_some_and(|p| verify_pin(&headers, p)),
        "Web headers pin mismatch"
    );
    let mut total = html.len() + static_raw.len() + headers.len();
    let mut map = HashMap::new();
    let mut categories = std::collections::HashSet::new();
    for item in manifest.assets {
        let (file, mime) =
            asset_name(&item.path, &item.sha256).context("invalid Web asset path")?;
        ensure!(
            mime == item.content_type
                && categories.insert((
                    file.split('.').next().unwrap_or_default().to_owned(),
                    file.rsplit('.').next().unwrap_or_default().to_owned()
                )),
            "invalid Web asset category"
        );
        let bytes = read_regular(&dir.join("assets").join(file), MAX_FILE)?;
        ensure!(
            release
                .members
                .get(item.path.trim_start_matches('/'))
                .is_some_and(|p| verify_pin(&bytes, p))
                && item.size == bytes.len()
                && item.sha256 == hash(&bytes),
            "Web asset pin mismatch"
        );
        total = total
            .checked_add(bytes.len())
            .context("Web artifact size overflow")?;
        ensure!(total <= MAX_BUNDLE, "Web artifact exceeds memory limit");
        let name = file.to_owned();
        ensure!(
            map.insert(
                name,
                Arc::new(Asset {
                    mime,
                    body: Bytes::from(bytes),
                    etag: format!("\"{}\"", item.sha256)
                })
            )
            .is_none(),
            "duplicate Web asset"
        );
    }
    ensure!(
        map.len() == 4 && categories.len() == 4,
        "incomplete Web asset set"
    );
    Ok(Bundle {
        version: selected.to_owned(),
        index: Bytes::from(html),
        assets: map,
    })
}
fn load_selected(
    config: &Config,
    version: Option<&str>,
    state: &State,
) -> Result<Option<Arc<Bundle>>> {
    let Some(version) = version else {
        return Ok(None);
    };
    for prior in [&state.active, &state.previous].into_iter().flatten() {
        if prior.version == version {
            return Ok(Some(prior.clone()));
        }
    }
    Ok(Some(Arc::new(load_bundle(config, version)?)))
}
fn refresh(config: &Config, state: &mut State) -> Result<bool> {
    // Active pointer is atomically renamed by the operator. It is never
    // followed as a symlink and never identifies a free-form filesystem path.
    let raw = read_regular(&config.root.join("active.json"), 4096)?;
    if state.pointer.as_deref() == Some(raw.as_slice()) {
        return Ok(false);
    }
    let pointer: Pointer = serde_json::from_slice(&raw)?;
    ensure!(
        pointer.active.is_none() || pointer.active != pointer.previous,
        "duplicate Web release selection"
    );
    let active = load_selected(config, pointer.active.as_deref(), state)?;
    let previous = load_selected(config, pointer.previous.as_deref(), state)?;
    state.active = active;
    state.previous = previous;
    state.pointer = Some(raw);
    Ok(true)
}

pub(crate) struct Watch {
    stop: Option<mpsc::Sender<()>>,
    worker: Option<thread::JoinHandle<()>>,
}
impl Drop for Watch {
    fn drop(&mut self) {
        self.stop.take();
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}
pub(crate) fn start_from_env() -> Result<Option<Watch>> {
    let root = std::env::var_os("AIC_WEB_RELEASE_ROOT");
    let key = std::env::var_os("AIC_WEB_RELEASE_PUBLIC_KEY_HEX");
    let (Some(root), Some(key)) = (root, key) else {
        ensure!(
            std::env::var_os("AIC_WEB_RELEASE_ROOT").is_none()
                && std::env::var_os("AIC_WEB_RELEASE_PUBLIC_KEY_HEX").is_none(),
            "incomplete Web release configuration"
        );
        return Ok(None);
    };
    let root = PathBuf::from(root);
    ensure!(root.is_absolute(), "Web release root must be absolute");
    directory(&root)?;
    let public = public_key(key.to_str().context("invalid Web publisher public key")?)?;
    let config = Config { root, public };
    let shared = Arc::new(RwLock::new(State::default()));
    WEB.set(shared.clone())
        .map_err(|_| anyhow::anyhow!("Web channel already started"))?;
    // Only the watcher holds the reload mutex. Request handlers read bytes
    // from the last validated immutable snapshot, never from disk.
    let (stop, rx) = mpsc::channel();
    let worker=thread::Builder::new().name("web-channel-watch".into()).spawn(move || {
        let mut state=State::default();
        let mut warned=false;
        loop {
            match refresh(&config,&mut state) {
                Ok(changed) => {
                    warned=false;
                    if changed && let Ok(mut current)=shared.write() {
                        *current=State{pointer:state.pointer.clone(),active:state.active.clone(),previous:state.previous.clone()};
                    }
                }
                Err(_) => {
                    if !warned {
                        eprintln!("Web activation unavailable; retaining last verified dashboard or embedded fallback");
                        warned=true;
                    }
                }
            }
            match rx.recv_timeout(Duration::from_secs(1)) {
                Err(mpsc::RecvTimeoutError::Timeout)=>(),
                _=>break,
            }
        }
    })?;
    Ok(Some(Watch {
        stop: Some(stop),
        worker: Some(worker),
    }))
}
pub(super) fn index() -> Option<Response> {
    let dashboard = WEB.get()?.read().ok()?.active.clone()?;
    Some(super::web_asset(
        "text/html; charset=utf-8",
        dashboard.index.clone(),
    ))
}
#[derive(Clone)]
pub(crate) struct VerifiedImmutableWebAsset;

pub(super) async fn asset(
    axum::extract::Path(file): axum::extract::Path<String>,
    headers: HeaderMap,
) -> Response {
    let asset = WEB.get().and_then(|state| {
        let state = state.read().ok()?;
        state
            .active
            .as_ref()
            .and_then(|bundle| bundle.assets.get(&file).cloned())
            .or_else(|| {
                state
                    .previous
                    .as_ref()
                    .and_then(|bundle| bundle.assets.get(&file).cloned())
            })
    });
    let Some(asset) = asset else {
        return Response::builder()
            .status(StatusCode::NOT_FOUND)
            .header(header::CACHE_CONTROL, "no-store")
            .body(Body::empty())
            .unwrap();
    };
    let not_modified = headers
        .get_all(header::IF_NONE_MATCH)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .any(|tag| {
            tag.trim() == "*"
                || tag.trim().strip_prefix("W/").unwrap_or(tag.trim()) == asset.etag.as_str()
        });
    let response = Response::builder()
        .header(header::CONTENT_TYPE, asset.mime)
        .header(header::CACHE_CONTROL, "public, max-age=31536000, immutable")
        .header(header::CONTENT_SECURITY_POLICY, super::CSP)
        .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
        .header(header::ETAG, asset.etag.as_str());
    let mut result = if not_modified {
        response
            .status(StatusCode::NOT_MODIFIED)
            .body(Body::empty())
            .unwrap()
    } else {
        response
            .status(StatusCode::OK)
            .header(header::CONTENT_LENGTH, asset.body.len().to_string())
            .body(Body::from(asset.body.clone()))
            .unwrap()
    };
    result.extensions_mut().insert(VerifiedImmutableWebAsset);
    result
}
