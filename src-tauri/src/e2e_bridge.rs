//! The end-to-end test harness's way into the running app. It evaluates any script it is sent
//! inside the webview, with no authentication, so it exists only in builds made with the non-default
//! `e2e` cargo feature (`pnpm test:e2e`, `pnpm test:e2e:mac`). Release builds do not contain it.

use std::io::{Read, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use tauri::Manager;

static E2E_PAGE_LOADED: AtomicBool = AtomicBool::new(false);

/// Even in an `e2e` build, nothing listens unless the harness asked for it.
pub fn requested() -> bool {
    std::env::var_os("KEYSTORE_STUDIO_E2E").is_some()
}

/// Adds the page-load hook and, once the app is up, the bridge.
pub fn install(builder: tauri::Builder<tauri::Wry>, data_dir: std::path::PathBuf) -> tauri::Builder<tauri::Wry> {
    if !requested() {
        return builder;
    }
    builder
        .on_page_load(|_, payload| {
            let url = payload.url().to_string();
            // The window finishes about:blank before the embedded page. Evaluating during that
            // gap is cancelled by the real navigation, so only the app document counts.
            if payload.event() == tauri::webview::PageLoadEvent::Finished && !url.starts_with("about:") {
                E2E_PAGE_LOADED.store(true, Ordering::SeqCst);
                eprintln!("e2e page ready {url}");
            }
        })
        .plugin(
            tauri::plugin::Builder::<tauri::Wry>::new("e2e-bridge")
                .setup(move |app, _| {
                    start(app.clone(), data_dir.clone());
                    Ok(())
                })
                .build(),
        )
}

/// Localhost JavaScript bridge used by `e2e/eval-drive.mjs`.
///
/// Started only when `KEYSTORE_STUDIO_E2E` is set (the same switch that lets the harness script file
/// dialogs). It binds `127.0.0.1` and writes the port to `e2e.port` in the data directory.
/// Each connection carries length-prefixed UTF-8 frames: a script in, a JSON value out.
fn start(app: tauri::AppHandle, data_dir: std::path::PathBuf) {
    std::thread::spawn(move || {
        if let Err(err) = e2e_listen(app, &data_dir) {
            eprintln!("e2e bridge: {err}");
        }
    });
}

fn e2e_listen(app: tauri::AppHandle, data_dir: &std::path::Path) -> Result<(), String> {
    std::fs::create_dir_all(data_dir).map_err(|err| err.to_string())?;
    let listener = std::net::TcpListener::bind("127.0.0.1:0").map_err(|err| err.to_string())?;
    let port = listener.local_addr().map_err(|err| err.to_string())?.port();
    e2e_wait_ready(&app, data_dir)?;
    std::fs::write(data_dir.join("e2e.port"), port.to_string()).map_err(|err| err.to_string())?;
    eprintln!("e2e bridge listening on 127.0.0.1:{port}");
    for conn in listener.incoming() {
        let mut conn = match conn {
            Ok(conn) => conn,
            Err(err) => {
                eprintln!("e2e bridge accept: {err}");
                continue;
            }
        };
        let _ = conn.set_read_timeout(Some(std::time::Duration::from_secs(60)));
        let _ = conn.set_write_timeout(Some(std::time::Duration::from_secs(60)));
        while let Ok(script) = e2e_read_frame(&mut conn) {
            let result = e2e_eval(&app, script).unwrap_or_else(|err| serde_json::json!({ "__e2eError": err }).to_string());
            if e2e_write_frame(&mut conn, &result).is_err() {
                break;
            }
        }
    }
    Ok(())
}

fn e2e_read_frame(conn: &mut std::net::TcpStream) -> Result<String, String> {
    let mut len_buf = [0u8; 4];
    conn.read_exact(&mut len_buf).map_err(|err| err.to_string())?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len > 1_000_000 {
        return Err("script is too large".into());
    }
    let mut buf = vec![0u8; len];
    conn.read_exact(&mut buf).map_err(|err| err.to_string())?;
    String::from_utf8(buf).map_err(|err| err.to_string())
}

fn e2e_write_frame(conn: &mut std::net::TcpStream, body: &str) -> Result<(), String> {
    let bytes = body.as_bytes();
    conn.write_all(&(bytes.len() as u32).to_be_bytes()).map_err(|err| err.to_string())?;
    conn.write_all(bytes).map_err(|err| err.to_string())?;
    Ok(())
}

enum EvalWait {
    Gone,
    Late,
}

const READINESS_HINT: &str = "the page never ran the readiness script. Build with the `custom-protocol` \
feature so the window serves the embedded frontend (cargo build --features custom-protocol, or \
`pnpm tauri build --debug --features e2e`); without it the webview loads devUrl and stays blank unless `pnpm dev` is running.";

/// Waits until the webview reports that the page finished loading, then confirms the document is
/// actually able to run scripts. The event alone is not proof: when the window never reaches the
/// foreground, macOS can withhold it even though the page is fine, so a missing event is reported
/// but not treated as fatal until the document itself fails to answer.
fn e2e_wait_ready(app: &tauri::AppHandle, _data_dir: &std::path::Path) -> Result<(), String> {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
    while !E2E_PAGE_LOADED.load(Ordering::SeqCst) && std::time::Instant::now() < deadline {
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    if !E2E_PAGE_LOADED.load(Ordering::SeqCst) {
        eprintln!("e2e bridge: no page load event yet; asking the document directly");
    }
    match e2e_eval_once(app, "return document.readyState".into(), std::time::Duration::from_secs(10))? {
        Ok(value) if value.contains("complete") || value.contains("interactive") => Ok(()),
        Ok(value) => Err(format!("the page answered unexpectedly: {value}")),
        // By far the most common cause: the binary was built without the `custom-protocol`
        // feature, so the webview is pointed at devUrl (the Vite server) instead of the embedded
        // frontend. With nothing serving that URL the page never loads and no script ever runs.
        Err(EvalWait::Gone) => Err(READINESS_HINT.into()),
        Err(EvalWait::Late) => Err(READINESS_HINT.into()),
    }
}

fn e2e_eval(app: &tauri::AppHandle, script: String) -> Result<String, String> {
    match e2e_eval_once(app, script, std::time::Duration::from_secs(90))? {
        Ok(value) => Ok(value),
        Err(EvalWait::Gone) => Err("the page dropped the script".into()),
        Err(EvalWait::Late) => Err("the page did not answer within 90s".into()),
    }
}

fn e2e_eval_once(app: &tauri::AppHandle, script: String, timeout: std::time::Duration) -> Result<Result<String, EvalWait>, String> {
    let (tx, rx) = std::sync::mpsc::channel();
    // Native evaluateJavaScript compiles this string itself. Calling eval() from the page would
    // be refused by the CSP (`script-src 'self'`), so the script is spliced in directly.
    // Synchronous on purpose. WKWebView's completion handler does not resolve a Promise, so an
    // async wrapper would report null and let the driver race ahead of the script.
    let wrapped =
        format!("(() => {{ try {{ const __v = (() => {{\n{script}\n}})(); return __v === undefined ? null : __v; }} catch (e) {{ return {{ __e2eError: String((e && e.message) || e) }}; }} }})()");
    let window_app = app.clone();
    let tx_fail = tx.clone();
    app.run_on_main_thread(move || {
        let Some(window) = window_app.get_webview_window("main") else {
            let _ = tx.send(r#"{"__e2eError":"the main window is not open"}"#.to_string());
            return;
        };
        if let Err(err) = window.eval_with_callback(wrapped, move |result| {
            let _ = tx.send(if result.is_empty() { "null".into() } else { result });
        }) {
            let _ = tx_fail.send(serde_json::json!({ "__e2eError": format!("eval failed: {err}") }).to_string());
        }
    })
    .map_err(|err| err.to_string())?;
    match rx.recv_timeout(timeout) {
        Ok(value) => Ok(Ok(value)),
        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => Ok(Err(EvalWait::Late)),
        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => Ok(Err(EvalWait::Gone)),
    }
}
