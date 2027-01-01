//! Links into the wallet, from the OS (deep links: `openid-credential-offer://`, `haip-vci://`, `openid4vp://`,
//! `haip-vp://`, and the app's own scheme), a pasted text or a QR code; and the browser sign-in some credential
//! offers need.
//!
//! The OS can hand over a link before the wallet is open: links wait in [`Links`] until the window takes them
//! (`take_links`, after `links-waiting`).

use std::borrow::Cow;
use std::sync::Mutex;
use std::time::Duration;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use owt_holder::oid4vci::{self, LoopbackRedirect};
use owt_holder::protocols::{GOAL_CODE_ISSUE, GOAL_CODE_REQUEST_PROOF};
use owt_holder::{oid4vp, Agent, OutOfBandInvitation};
use serde::Serialize;
use serde_json::{json, Value};
use tauri::ipc::{InvokeBody, Request};
use tauri::{AppHandle, Emitter, Runtime, State};

use crate::{agent, err, CmdResult, Wallet};

/// The app's own link scheme (its identifier, as RFC 8252 suggests for private-use schemes): sign-in answers come
/// back on it on platforms where the app can't listen on the loopback interface.
pub const APP_SCHEME: &str = "org.openwallet.owt";

/// Links the OS handed over that the window hasn't taken yet.
#[derive(Default)]
pub struct Links(Mutex<Vec<String>>);

/// Queue links from the OS and tell the window.
pub fn arrived<R: Runtime>(app: &AppHandle<R>, links: &Links, urls: impl IntoIterator<Item = String>) {
    let mut queue = links.0.lock().unwrap();
    let before = queue.len();
    queue.extend(urls.into_iter().filter(|u| is_wallet_link(u)));
    if queue.len() > before {
        let _ = app.emit("links-waiting", ());
    }
}

fn is_wallet_link(link: &str) -> bool {
    oid4vci::is_offer_link(link) || oid4vp::is_request_link(link) || link.starts_with(&format!("{APP_SCHEME}:"))
}

#[tauri::command]
pub fn take_links(links: State<'_, Links>) -> Vec<String> {
    std::mem::take(&mut *links.0.lock().unwrap())
}

/// What a link turned out to be, and what the wallet now holds for it.
#[derive(Serialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum Opened {
    Offer { offer: Value },
    Request { request: Value },
    SignedIn { offer: Value },
    /// A CA's CAWG certificate enrollment invitation: the window asks for the email or an offer of the CA, then
    /// enrolls.
    Enrollment { invitation: String, ca: Option<String> },
    /// A CAWG sign-off (or delegation) request: the wallet connected, and the request follows as an event.
    Signoff { signoff: Value },
    /// An agent's invitation, or a service's to receive a credential or to show one: the wallet connected, and the offer or request
    /// follows as an event.
    Connected { connection: owt_holder::Connection },
}

/// Open any link the wallet takes: a credential offer, a presentation request, or a sign-in answer.
#[tauri::command]
pub async fn open_link(wallet: State<'_, Wallet>, link: String) -> CmdResult<Opened> {
    let agent = agent(&wallet).await?;
    open(&agent, link.trim()).await
}

async fn open(agent: &Agent, link: &str) -> CmdResult<Opened> {
    if link.starts_with(&format!("{APP_SCHEME}:")) {
        let offer = agent.complete_openid_sign_in(link).await.map_err(err)?;
        Ok(Opened::SignedIn { offer: offer.public() })
    } else if oid4vp::is_request_link(link) {
        let request = agent.receive_openid_request(link).await.map_err(err)?;
        Ok(Opened::Request { request: request.public() })
    } else if oid4vci::is_offer_link(link) {
        let offer = agent.receive_openid_offer(link).await.map_err(err)?;
        Ok(Opened::Offer { offer: offer.public() })
    } else if let Some(invitation) = OutOfBandInvitation::parse(link).ok().filter(|i| i.goal_code.as_deref() == Some(owt_holder::cawg::GOAL_CODE)) {
        Ok(Opened::Enrollment { invitation: link.to_string(), ca: invitation.goal })
    } else if OutOfBandInvitation::parse(link)
        .ok()
        .is_some_and(|i| matches!(i.goal_code.as_deref(), Some(owt_holder::signoff::GOAL_SIGNOFF | owt_holder::signoff::GOAL_DELEGATE)))
    {
        let signoff = agent.accept_signoff_invitation(link).await.map_err(err)?;
        Ok(Opened::Signoff { signoff: signoff.public() })
    } else if let Some(invitation) = OutOfBandInvitation::parse(link).ok().filter(|i| matches!(i.goal_code.as_deref(), Some(GOAL_CODE_ISSUE | GOAL_CODE_REQUEST_PROOF | owt_holder::agents::GOAL_CODE))) {
        // Connecting uses the invitation up, and the service's answer would have nowhere to go
        if agent.mediation().is_none() && agent.endpoint().is_none() && !invitation.is_websocket_only() {
            return Err("services can't reach this wallet yet: connect it to a mediator first (Settings)".into());
        }
        let connection = agent.accept_invitation(link).await.map_err(err)?;
        Ok(Opened::Connected { connection })
    } else {
        Err("this isn't a credential offer, a presentation request, a service's invitation, a certificate enrollment invitation or a sign-off request".into())
    }
}

/// How long the wallet waits for the browser to come back from a sign-in.
const SIGN_IN_WAIT: Duration = Duration::from_secs(15 * 60);

/// Sign in with an offer's issuer: open its sign-in page in the user's browser, and wait (in the background) for the
/// browser to come back on a loopback address (RFC 8252), then fetch the credentials. The outcome comes as
/// `sign-in-finished` (`{ ok, offer | error }`). Returns the page's URL, for the window to show.
#[tauri::command]
pub async fn sign_in_openid_offer<R: Runtime>(app: AppHandle<R>, wallet: State<'_, Wallet>, id: String) -> CmdResult<String> {
    let agent = agent(&wallet).await?;
    let redirect = LoopbackRedirect::bind().await.map_err(err)?;
    let url = agent.begin_openid_sign_in(&id, &redirect.redirect_uri()).await.map_err(err)?;
    open_in_browser(&app, &url)?;
    tauri::async_runtime::spawn(async move {
        let outcome = match tokio::time::timeout(SIGN_IN_WAIT, redirect.wait()).await {
            Ok(Ok(back)) => agent.complete_openid_sign_in(&back).await.map_err(err),
            Ok(Err(e)) => Err(err(e)),
            Err(_) => Err("the sign-in took too long; try again".into()),
        };
        let event = match outcome {
            Ok(offer) => json!({ "ok": true, "offer": offer.public() }),
            Err(error) => json!({ "ok": false, "error": error, "offer_id": id }),
        };
        let _ = app.emit("sign-in-finished", event);
    });
    Ok(url)
}

/// Open the page where the person links their card to a permission: until then it doesn't work. The wallet only keeps such
/// a page if it is the service's own.
#[tauri::command]
pub async fn open_grant_link<R: Runtime>(app: AppHandle<R>, wallet: State<'_, Wallet>, id: String) -> CmdResult<()> {
    let grants = agent(&wallet).await?.grants();
    let link = grants.into_iter().find(|g| g.id == id).and_then(|g| g.link_url).ok_or("this permission has no page to open")?;
    open_in_browser(&app, &link)
}

/// Open a page of a CA's offer: `page` (where it checks the person), `agreement`, `records` or `practices`. The offer is
/// read again, so that only a link of its own is opened.
#[tauri::command]
pub async fn open_offer_page<R: Runtime>(app: AppHandle<R>, wallet: State<'_, Wallet>, id: String, page: String) -> CmdResult<()> {
    let offer = agent(&wallet).await?.ca_offer(&id).await.map_err(err)?.public();
    let link = match page.as_str() {
        "page" => &offer["page"],
        "agreement" => &offer["agreement"]["url"],
        "records" => &offer["kept"]["url"],
        "practices" => &offer["practice_statement"],
        _ => &Value::Null,
    };
    open_in_browser(&app, link.as_str().ok_or("the offer has no such page")?)
}

/// Open a web page in the user's default browser.
fn open_in_browser<R: Runtime>(_app: &AppHandle<R>, url: &str) -> CmdResult<()> {
    if !(url.starts_with("https://") || url.starts_with("http://")) {
        return Err("only web pages are opened".into());
    }
    if std::env::var_os("OWT_NO_BROWSER").is_some() {
        // Tests: the page is fetched by the test instead
        return Ok(());
    }
    #[cfg(target_os = "android")]
    {
        use tauri_plugin_opener::OpenerExt;
        _app.opener().open_url(url, None::<&str>).map_err(|e| format!("couldn't open the browser: {e}"))
    }
    #[cfg(not(target_os = "android"))]
    {
        #[cfg(target_os = "macos")]
        let mut command = std::process::Command::new("open");
        #[cfg(target_os = "windows")]
        let mut command = {
            let mut c = std::process::Command::new("rundll32");
            c.arg("url.dll,FileProtocolHandler");
            c
        };
        #[cfg(all(unix, not(target_os = "macos")))]
        let mut command = std::process::Command::new("xdg-open");
        command.arg(url).spawn().map(|_| ()).map_err(|e| format!("couldn't open the browser: {e}"))
    }
}

// ---- QR codes

/// The bytes the window sent: as they are, or as `{ "base64": … }` where the web view can't do that (Android).
fn bytes<'a>(request: &'a Request<'_>) -> CmdResult<Cow<'a, [u8]>> {
    match request.body() {
        InvokeBody::Raw(bytes) => Ok(Cow::Borrowed(bytes)),
        InvokeBody::Json(value) => {
            let text = value["base64"].as_str().ok_or("send the image as bytes")?;
            STANDARD.decode(text).map(Cow::Owned).map_err(|_| "the image isn't base64".into())
        }
    }
}

/// Read a QR code from an image file's bytes (PNG or JPEG, as the raw request body).
#[tauri::command]
pub fn scan_image(request: Request<'_>) -> CmdResult<Option<String>> {
    let image = image::load_from_memory(&bytes(&request)?).map_err(|e| format!("not an image this wallet reads: {e}"))?.to_luma8();
    let (width, height) = image.dimensions();
    Ok(decode(width as usize, height as usize, image.as_raw()))
}

/// Read a QR code from a camera frame: the raw body is its luma (one byte per pixel), `width` and `height` are
/// headers.
#[tauri::command]
pub fn scan_frame(request: Request<'_>) -> CmdResult<Option<String>> {
    let luma = bytes(&request)?;
    let header = |name: &str| request.headers().get(name).and_then(|v| v.to_str().ok()).and_then(|v| v.parse::<usize>().ok());
    let (Some(width), Some(height)) = (header("width"), header("height")) else { return Err("the frame's width and height are missing".into()) };
    if width.checked_mul(height) != Some(luma.len()) {
        return Err("the frame's size doesn't match its width and height".into());
    }
    Ok(decode(width, height, &luma))
}

/// The widest picture that is tried again at twice its size.
const MAX_ENLARGED_WIDTH: usize = 1920;

fn decode(width: usize, height: usize, luma: &[u8]) -> Option<String> {
    let read = |width: usize, height: usize, luma: &[u8]| {
        let mut image = rqrr::PreparedImage::prepare_from_greyscale(width, height, |x, y| luma[y * width + x]);
        image.detect_grids().into_iter().find_map(|grid| grid.decode().ok().map(|(_, content)| content))
    };
    read(width, height, luma).or_else(|| {
        // A dense code in a small picture has only 3 or 4 pixels to a module: smoothly enlarged, it often reads
        if width > MAX_ENLARGED_WIDTH || height > MAX_ENLARGED_WIDTH {
            return None;
        }
        let small = image::GrayImage::from_raw(width as u32, height as u32, luma.to_vec())?;
        let large = image::imageops::resize(&small, 2 * width as u32, 2 * height as u32, image::imageops::FilterType::CatmullRom);
        read(2 * width, 2 * height, large.as_raw())
    })
}
