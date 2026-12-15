use jni::{
    objects::{JClass, JString},
    sys::{jboolean, jint, jlong, jstring, JNI_FALSE, JNI_TRUE},
    JNIEnv,
};
use nmapx_core::{
    capabilities, format_nmap_command, list_scripts, parse_nmap_command, parse_ports, scan,
    scan_with_control, ScanConfig, ScanControl, ScanReport,
};
use nmapx_output::{
    render_csv, render_grepable, render_json, render_normal, render_report_json, render_xml,
    RenderOptions,
};
use serde::Serialize;
use std::collections::HashMap;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;
use tokio::runtime::Runtime;

struct ScanSlot {
    control: Arc<ScanControl>,
    result: Arc<Mutex<Option<Result<ScanReport, String>>>>,
}

static RUNTIME: OnceLock<Runtime> = OnceLock::new();
static SCANS: OnceLock<Mutex<HashMap<i64, ScanSlot>>> = OnceLock::new();
static NEXT_SCAN_ID: AtomicI64 = AtomicI64::new(1);

fn runtime() -> Result<&'static Runtime, String> {
    if let Some(rt) = RUNTIME.get() {
        return Ok(rt);
    }
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("failed to build tokio runtime: {e}"))?;
    let _ = RUNTIME.set(rt);
    RUNTIME
        .get()
        .ok_or_else(|| "tokio runtime unavailable".to_string())
}

fn scan_map() -> &'static Mutex<HashMap<i64, ScanSlot>> {
    SCANS.get_or_init(|| Mutex::new(HashMap::new()))
}

#[derive(Serialize)]
struct PollResponse {
    status: &'static str,
    progress: nmapx_core::ScanProgress,
    #[serde(skip_serializing_if = "Option::is_none")]
    report: Option<ScanReport>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

fn spawn_scan_job(config: ScanConfig) -> Result<i64, String> {
    config.validate()?;
    let rt = runtime()?;
    let id = NEXT_SCAN_ID.fetch_add(1, Ordering::SeqCst);
    let control = ScanControl::new();
    let result_slot: Arc<Mutex<Option<Result<ScanReport, String>>>> = Arc::new(Mutex::new(None));

    {
        let mut map = scan_map()
            .lock()
            .map_err(|_| "scan registry lock poisoned".to_string())?;
        map.insert(
            id,
            ScanSlot {
                control: control.clone(),
                result: result_slot.clone(),
            },
        );
    }

    let ctrl_run = control.clone();
    rt.spawn(async move {
        let outcome = scan_with_control(config, ctrl_run).await;
        if let Ok(mut guard) = result_slot.lock() {
            *guard = Some(outcome);
        }
    });

    Ok(id)
}

fn return_jstring(env: &mut JNIEnv, text: String) -> jstring {
    match env.new_string(text) {
        Ok(s) => s.into_raw(),
        Err(_) => std::ptr::null_mut(),
    }
}

fn error_json(err: &str) -> String {
    serde_json::json!({ "error": err }).to_string()
}

/// Backward-compatible synchronous TCP connect scan entrypoint.
#[no_mangle]
pub extern "system" fn Java_com_manhavn_nmapx_NativeScanner_scanJson(
    mut env: JNIEnv,
    _class: JClass,
    target: JString,
    ports: JString,
) -> jstring {
    let output = std::panic::catch_unwind(std::panic::AssertUnwindSafe(
        || -> Result<String, String> {
            let target: String = env.get_string(&target).map_err(|e| e.to_string())?.into();
            let ports: String = env.get_string(&ports).map_err(|e| e.to_string())?.into();
            let parsed = parse_ports(&ports)?;
            let rt = runtime()?;
            let mut cfg = ScanConfig::default();
            cfg.targets = vec![target];
            cfg.tcp_ports = parsed;
            cfg.timeout = Duration::from_millis(1000);
            cfg.concurrency = Some(128);
            let results = rt.block_on(scan(cfg))?;
            render_json(&results).map_err(|e| e.to_string())
        },
    ))
    .unwrap_or_else(|_| Err("native scanner panic".into()));

    let text = match output {
        Ok(s) => s,
        Err(e) => error_json(&e),
    };
    return_jstring(&mut env, text)
}

#[no_mangle]
pub extern "system" fn Java_com_manhavn_nmapx_NativeScanner_scanConfigured(
    mut env: JNIEnv,
    _class: JClass,
    target: JString,
    ports: JString,
    timeout_ms: jint,
    concurrency: jint,
) -> jstring {
    let output = std::panic::catch_unwind(std::panic::AssertUnwindSafe(
        || -> Result<String, String> {
            let target: String = env.get_string(&target).map_err(|e| e.to_string())?.into();
            let ports: String = env.get_string(&ports).map_err(|e| e.to_string())?.into();
            let targets: Vec<String> = target
                .split(|c: char| c == ',' || c == '\n' || c.is_whitespace())
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .collect();
            if targets.is_empty() || targets.len() > 32 {
                return Err("provide 1..=32 hostnames or IP addresses".into());
            }
            if !(100..=30000).contains(&timeout_ms) {
                return Err("timeout must be 100..=30000 ms".into());
            }
            if !(1..=512).contains(&concurrency) {
                return Err("concurrency must be 1..=512".into());
            }
            let parsed = parse_ports(&ports)?;
            let rt = runtime()?;
            let mut cfg = ScanConfig::default();
            cfg.targets = targets;
            cfg.tcp_ports = parsed;
            cfg.timeout_ms = Some(timeout_ms as u64);
            cfg.concurrency = Some(concurrency as usize);
            let results = rt.block_on(scan(cfg))?;
            render_json(&results).map_err(|e| e.to_string())
        },
    ))
    .unwrap_or_else(|_| Err("native scanner panic".into()));

    let text = match output {
        Ok(s) => s,
        Err(e) => error_json(&e),
    };
    return_jstring(&mut env, text)
}

#[no_mangle]
pub extern "system" fn Java_com_manhavn_nmapx_NativeScanner_startScan(
    mut env: JNIEnv,
    _class: JClass,
    config_json: JString,
) -> jlong {
    let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| -> Result<i64, String> {
        let json: String = env
            .get_string(&config_json)
            .map_err(|e| e.to_string())?
            .into();
        let cfg: ScanConfig =
            serde_json::from_str(&json).map_err(|e| format!("invalid ScanConfig JSON: {e}"))?;
        spawn_scan_job(cfg)
    }))
    .unwrap_or_else(|_| Err("native panic in startScan".into()));

    match res {
        Ok(id) => id as jlong,
        Err(err) => {
            // Store an immediate failed slot with negative/new ID? Better: allocate a slot with pre-populated error
            if let Ok(mut map) = scan_map().lock() {
                let id = NEXT_SCAN_ID.fetch_add(1, Ordering::SeqCst);
                map.insert(
                    id,
                    ScanSlot {
                        control: ScanControl::new(),
                        result: Arc::new(Mutex::new(Some(Err(err)))),
                    },
                );
                return id as jlong;
            }
            -1
        }
    }
}

#[no_mangle]
pub extern "system" fn Java_com_manhavn_nmapx_NativeScanner_startCommandScan(
    mut env: JNIEnv,
    _class: JClass,
    command_line: JString,
) -> jlong {
    let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| -> Result<i64, String> {
        let cmd: String = env
            .get_string(&command_line)
            .map_err(|e| e.to_string())?
            .into();
        let cfg = parse_nmap_command(&cmd)?;
        spawn_scan_job(cfg)
    }))
    .unwrap_or_else(|_| Err("native panic in startCommandScan".into()));

    match res {
        Ok(id) => id as jlong,
        Err(err) => {
            if let Ok(mut map) = scan_map().lock() {
                let id = NEXT_SCAN_ID.fetch_add(1, Ordering::SeqCst);
                map.insert(
                    id,
                    ScanSlot {
                        control: ScanControl::new(),
                        result: Arc::new(Mutex::new(Some(Err(err)))),
                    },
                );
                return id as jlong;
            }
            -1
        }
    }
}

#[no_mangle]
pub extern "system" fn Java_com_manhavn_nmapx_NativeScanner_pollScan(
    mut env: JNIEnv,
    _class: JClass,
    scan_id: jlong,
) -> jstring {
    let text = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| -> String {
        let Ok(map) = scan_map().lock() else {
            return error_json("scan registry lock error");
        };
        let Some(slot) = map.get(&(scan_id as i64)) else {
            return error_json("unknown scan id");
        };
        let progress = slot.control.snapshot();
        let done_opt = slot.result.lock().ok().and_then(|g| g.clone());
        let resp = match done_opt {
            None => PollResponse {
                status: "running",
                progress,
                report: None,
                error: None,
            },
            Some(Ok(report)) => PollResponse {
                status: "done",
                progress,
                report: Some(report),
                error: None,
            },
            Some(Err(err)) => PollResponse {
                status: "error",
                progress,
                report: None,
                error: Some(err),
            },
        };
        serde_json::to_string(&resp).unwrap_or_else(|e| error_json(&e.to_string()))
    }))
    .unwrap_or_else(|_| error_json("native panic in pollScan"));

    return_jstring(&mut env, text)
}

#[no_mangle]
pub extern "system" fn Java_com_manhavn_nmapx_NativeScanner_cancelScan(
    _env: JNIEnv,
    _class: JClass,
    scan_id: jlong,
) -> jboolean {
    let ok = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| -> bool {
        let Ok(map) = scan_map().lock() else {
            return false;
        };
        if let Some(slot) = map.get(&(scan_id as i64)) {
            slot.control.cancel();
            true
        } else {
            false
        }
    }))
    .unwrap_or(false);

    if ok {
        JNI_TRUE
    } else {
        JNI_FALSE
    }
}

#[no_mangle]
pub extern "system" fn Java_com_manhavn_nmapx_NativeScanner_freeScan(
    _env: JNIEnv,
    _class: JClass,
    scan_id: jlong,
) {
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if let Ok(mut map) = scan_map().lock() {
            if let Some(slot) = map.remove(&(scan_id as i64)) {
                slot.control.cancel();
            }
        }
    }));
}

#[no_mangle]
pub extern "system" fn Java_com_manhavn_nmapx_NativeScanner_renderReport(
    mut env: JNIEnv,
    _class: JClass,
    report_json: JString,
    format: JString,
    open_only: jboolean,
    show_reason: jboolean,
    show_all: jboolean,
) -> jstring {
    let text = std::panic::catch_unwind(std::panic::AssertUnwindSafe(
        || -> Result<String, String> {
            let raw_json: String = env
                .get_string(&report_json)
                .map_err(|e| e.to_string())?
                .into();
            let fmt: String = env.get_string(&format).map_err(|e| e.to_string())?.into();
            let report: ScanReport =
                serde_json::from_str(&raw_json).map_err(|e| format!("invalid report JSON: {e}"))?;
            let opts = RenderOptions {
                open_only: open_only != JNI_FALSE,
                show_reason: show_reason != JNI_FALSE,
                show_all: show_all != JNI_FALSE,
                verbosity: 0,
            };
            match fmt.to_ascii_lowercase().as_str() {
                "normal" | "nmap" => Ok(render_normal(&report, &opts)),
                "xml" => Ok(render_xml(&report)),
                "grepable" | "gnmap" => Ok(render_grepable(&report)),
                "csv" => Ok(render_csv(&report, &opts)),
                "json" => render_report_json(&report).map_err(|e| e.to_string()),
                other => Err(format!("unsupported format: {other}")),
            }
        },
    ))
    .unwrap_or_else(|_| Err("native panic in renderReport".into()))
    .unwrap_or_else(|e| format!("Error: {e}"));

    return_jstring(&mut env, text)
}

#[no_mangle]
pub extern "system" fn Java_com_manhavn_nmapx_NativeScanner_listScriptsJson(
    mut env: JNIEnv,
    _class: JClass,
) -> jstring {
    let text = std::panic::catch_unwind(|| {
        serde_json::to_string(&list_scripts()).unwrap_or_else(|_| "[]".into())
    })
    .unwrap_or_else(|_| "[]".into());
    return_jstring(&mut env, text)
}

#[no_mangle]
pub extern "system" fn Java_com_manhavn_nmapx_NativeScanner_capabilitiesJson(
    mut env: JNIEnv,
    _class: JClass,
) -> jstring {
    let text = std::panic::catch_unwind(|| {
        serde_json::to_string(&capabilities()).unwrap_or_else(|_| "{}".into())
    })
    .unwrap_or_else(|_| "{}".into());
    return_jstring(&mut env, text)
}

#[no_mangle]
pub extern "system" fn Java_com_manhavn_nmapx_NativeScanner_previewCommand(
    mut env: JNIEnv,
    _class: JClass,
    config_json: JString,
) -> jstring {
    let text = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| -> String {
        let Ok(raw) = env.get_string(&config_json) else {
            return String::new();
        };
        let s: String = raw.into();
        match serde_json::from_str::<ScanConfig>(&s) {
            Ok(cfg) => format_nmap_command(&cfg),
            Err(_) => String::new(),
        }
    }))
    .unwrap_or_default();
    return_jstring(&mut env, text)
}
