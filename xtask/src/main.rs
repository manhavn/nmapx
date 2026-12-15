use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    env, fs,
    io::{self, Read},
    path::{Path, PathBuf},
    process::Command,
};

const TARGETS: &[(&str, &str)] = &[
    ("linux-amd64-musl", "x86_64-unknown-linux-musl"),
    ("linux-arm64-musl", "aarch64-unknown-linux-musl"),
    ("linux-amd64-gnu", "x86_64-unknown-linux-gnu"),
    ("linux-arm64-gnu", "aarch64-unknown-linux-gnu"),
    ("windows-amd64", "x86_64-pc-windows-gnu"),
    ("windows-arm64", "aarch64-pc-windows-msvc"),
    ("darwin-amd64", "x86_64-apple-darwin"),
    ("darwin-arm64", "aarch64-apple-darwin"),
    ("android-arm64", "aarch64-linux-android"),
    ("android-x86_64", "x86_64-linux-android"),
];

enum DetectedPath {
    Env(PathBuf),
    Auto(PathBuf),
}

impl DetectedPath {
    fn path(&self) -> &Path {
        match self {
            Self::Env(p) | Self::Auto(p) => p,
        }
    }

    fn display_with_source(&self) -> String {
        match self {
            Self::Env(p) => p.display().to_string(),
            Self::Auto(p) => format!("{} (auto-detected)", p.display()),
        }
    }
}

fn main() {
    let args: Vec<_> = env::args().skip(1).collect();
    let result = match args.first().map(String::as_str) {
        Some("doctor") => doctor(),
        Some("build") => build(args.get(1).map(String::as_str).unwrap_or("all")),
        Some("package") => package(),
        Some("release") if args.get(1).map(String::as_str) == Some("prepare") => package(),
        Some("release") if args.get(1).map(String::as_str) == Some("verify") => verify(),
        _ => {
            eprintln!("Usage: cargo xtask doctor | build [all|cli|android|linux-musl|TARGET] | package all | release prepare|verify");
            Ok(())
        }
    };
    if let Err(e) = result {
        eprintln!("xtask error: {e}");
        std::process::exit(1);
    }
}

fn release_dir() -> PathBuf {
    PathBuf::from(format!("release/v{}", env!("CARGO_PKG_VERSION")))
}

fn has(cmd: &str) -> bool {
    Command::new(cmd).arg("--version").output().is_ok()
}

fn has_cargo_ndk() -> bool {
    Command::new("cargo")
        .args(["ndk", "--version"])
        .output()
        .is_ok_and(|o| o.status.success())
        || has("cargo-ndk")
}

fn run(cmd: &str, args: &[&str]) -> Result<(), String> {
    run_with_env(cmd, args, &[], None)
}

fn run_with_env(
    cmd: &str,
    args: &[&str],
    envs: &[(&str, String)],
    cwd: Option<&Path>,
) -> Result<(), String> {
    println!("+ {cmd} {}", args.join(" "));
    let mut command = Command::new(cmd);
    command.args(args);
    for (k, v) in envs {
        command.env(k, v);
    }
    if let Some(dir) = cwd {
        command.current_dir(dir);
    }
    let status = command.status().map_err(|e| format!("{cmd}: {e}"))?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("{cmd} failed: {status}"))
    }
}

fn home_dir() -> Option<PathBuf> {
    env::var_os("HOME")
        .or_else(|| env::var_os("USERPROFILE"))
        .map(PathBuf::from)
}

fn detect_android_home() -> Option<DetectedPath> {
    for var in ["ANDROID_HOME", "ANDROID_SDK_ROOT"] {
        if let Some(val) = env::var_os(var) {
            let p = PathBuf::from(val);
            if p.is_dir() {
                return Some(DetectedPath::Env(p));
            }
        }
    }
    let mut candidates = Vec::new();
    if let Some(home) = home_dir() {
        candidates.push(home.join("Android/Sdk"));
        candidates.push(home.join("Library/Android/sdk"));
    }
    if let Some(local) = env::var_os("LOCALAPPDATA") {
        candidates.push(PathBuf::from(local).join("Android/Sdk"));
    }
    candidates
        .into_iter()
        .find(|p| p.is_dir())
        .map(DetectedPath::Auto)
}

fn detect_android_ndk(sdk: &Path) -> Option<DetectedPath> {
    for var in ["ANDROID_NDK_HOME", "ANDROID_NDK_ROOT"] {
        if let Some(val) = env::var_os(var) {
            let p = PathBuf::from(val);
            if p.is_dir() {
                return Some(DetectedPath::Env(p));
            }
        }
    }
    let ndk_root = sdk.join("ndk");
    let entries = fs::read_dir(ndk_root).ok()?;
    let mut versions: Vec<PathBuf> = entries
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.is_dir())
        .collect();
    versions.sort();
    versions.pop().map(DetectedPath::Auto)
}

fn detect_sdkmanager(sdk: Option<&Path>) -> Option<PathBuf> {
    if has("sdkmanager") {
        return Some(PathBuf::from("sdkmanager"));
    }
    let sdk = sdk?;
    let bin_name = if cfg!(windows) {
        "sdkmanager.bat"
    } else {
        "sdkmanager"
    };
    let latest = sdk.join("cmdline-tools/latest/bin").join(bin_name);
    if latest.is_file() {
        return Some(latest);
    }
    let cmdline_tools = sdk.join("cmdline-tools");
    let entries = fs::read_dir(cmdline_tools).ok()?;
    let mut dirs: Vec<PathBuf> = entries
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.is_dir())
        .collect();
    dirs.sort();
    while let Some(dir) = dirs.pop() {
        let candidate = dir.join("bin").join(bin_name);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

fn detect_macos_sdk() -> Option<DetectedPath> {
    if let Some(val) = env::var_os("SDKROOT") {
        let p = PathBuf::from(val);
        if p.is_dir() {
            return Some(DetectedPath::Env(p));
        }
    }
    let mut search_roots = Vec::new();
    if let Some(home) = home_dir() {
        search_roots.push(home.join(".sdk"));
    }
    search_roots.push(PathBuf::from("/opt/osxcross/target/SDK"));

    let mut sdks = Vec::new();
    for root in search_roots {
        if let Ok(entries) = fs::read_dir(root) {
            for entry in entries.filter_map(Result::ok) {
                let p = entry.path();
                if p.is_dir() {
                    if let Some(name) = p.file_name().and_then(|n| n.to_str()) {
                        if name.starts_with("MacOSX") && name.ends_with(".sdk") {
                            sdks.push(p);
                        }
                    }
                }
            }
        }
    }
    sdks.sort();
    sdks.pop().map(DetectedPath::Auto)
}

fn installed_rust_targets() -> BTreeSet<String> {
    let Ok(output) = Command::new("rustup")
        .args(["target", "list", "--installed"])
        .output()
    else {
        return BTreeSet::new();
    };
    if !output.status.success() {
        return BTreeSet::new();
    }
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

fn ensure_rust_target(triple: &str, installed: &mut BTreeSet<String>) -> Result<(), String> {
    if installed.contains(triple) {
        return Ok(());
    }
    run("rustup", &["target", "add", triple])?;
    installed.insert(triple.to_string());
    Ok(())
}

fn rustflags_allow_linker_messages() -> String {
    match env::var("RUSTFLAGS") {
        Ok(existing) if !existing.trim().is_empty() => {
            if existing.contains("linker_messages") {
                existing
            } else {
                format!("{existing} -A linker_messages")
            }
        }
        _ => "-A linker_messages".to_string(),
    }
}

fn cleanup_zig_artifacts() {
    let empty_obj = Path::new(".intentionally-empty-file.o");
    if empty_obj.exists() {
        let _ = fs::remove_file(empty_obj);
    }
}

fn doctor() -> Result<(), String> {
    let android_home = detect_android_home();
    let android_ndk = android_home
        .as_ref()
        .and_then(|sdk| detect_android_ndk(sdk.path()));
    let sdkmanager = detect_sdkmanager(android_home.as_ref().map(DetectedPath::path));
    let macos_sdk = detect_macos_sdk();

    for tool in [
        "mise",
        "cargo",
        "rustup",
        "rustc",
        "java",
        "gradle",
        "keytool",
        "sdkmanager",
        "cargo-ndk",
        "cargo-zigbuild",
        "cargo-xwin",
        "zig",
        "cmake",
        "podman",
    ] {
        let status = match tool {
            "sdkmanager" => match &sdkmanager {
                Some(p) if p != Path::new("sdkmanager") => {
                    format!("available ({})", p.display())
                }
                Some(_) => "available".to_string(),
                None => "missing / optional".to_string(),
            },
            "cargo-ndk" => {
                if has_cargo_ndk() {
                    "available".to_string()
                } else {
                    "missing / optional".to_string()
                }
            }
            _ => {
                if has(tool) {
                    "available".to_string()
                } else {
                    "missing / optional".to_string()
                }
            }
        };
        println!("{tool:16} {status}");
    }
    println!(
        "ANDROID_HOME={}",
        android_home
            .as_ref()
            .map_or_else(|| "not set".into(), DetectedPath::display_with_source)
    );
    println!(
        "ANDROID_NDK_HOME={}",
        android_ndk
            .as_ref()
            .map_or_else(|| "not set".into(), DetectedPath::display_with_source)
    );
    println!(
        "SDKROOT={}",
        macos_sdk
            .as_ref()
            .map_or_else(|| "not set".into(), DetectedPath::display_with_source)
    );
    let release_ks_status = if Path::new("apps/android/keystore.properties").is_file() {
        "apps/android/keystore.properties".to_string()
    } else if env::var_os("NMAPX_KEYSTORE_PATH").is_some() {
        env::var("NMAPX_KEYSTORE_PATH").unwrap_or_default()
    } else if let Some(home) = home_dir() {
        let ks = home.join(".android/nmapx-release.keystore");
        if ks.is_file() {
            format!("{} (auto-detected)", ks.display())
        } else {
            "not generated yet (auto-created on android build)".to_string()
        }
    } else {
        "not configured".to_string()
    };
    println!("ANDROID_RELEASE_KEYSTORE={release_ks_status}");
    println!("Build target support depends on host OS, linker, SDK/NDK and licenses.");
    Ok(())
}

fn bootstrap() -> Result<(), String> {
    if !has("mise") {
        return Err("mise missing: install from https://mise.jdx.dev/getting-started.html and rerun. Bootstrap scripts can install mise.".into());
    }
    run("mise", &["install"])?;
    if !has("cargo") {
        return Err("cargo not found after mise install; activate mise shell or run `mise exec -- cargo xtask build all`".into());
    }
    Ok(())
}

fn podman_volume_arg(host_path: &Path, container_path: &str, ro: bool) -> String {
    let suffix = if ro { ":ro,Z" } else { ":Z" };
    format!("{}:{container_path}{suffix}", host_path.display())
}

fn build_target(
    name: &str,
    triple: &str,
    installed_targets: &mut BTreeSet<String>,
) -> Result<(), String> {
    ensure_rust_target(triple, installed_targets)?;
    let cwd = env::current_dir().map_err(|e| e.to_string())?;
    let has_zigbuild = has("cargo-zigbuild") && has("zig");
    let has_podman = has("podman");

    if name.starts_with("android") {
        let sdk = detect_android_home()
            .ok_or_else(|| "Android SDK not found; set ANDROID_HOME".to_string())?;
        let ndk = detect_android_ndk(sdk.path())
            .ok_or_else(|| "Android NDK not found under ANDROID_HOME/ndk".to_string())?;
        if !has_cargo_ndk() {
            run("cargo", &["install", "cargo-ndk", "--locked"])?;
        }
        let abi = if name == "android-arm64" {
            "arm64-v8a"
        } else {
            "x86_64"
        };
        let envs = [
            ("ANDROID_HOME", sdk.path().display().to_string()),
            ("ANDROID_SDK_ROOT", sdk.path().display().to_string()),
            ("ANDROID_NDK_HOME", ndk.path().display().to_string()),
        ];
        return run_with_env(
            "cargo",
            &["ndk", "-t", abi, "build", "--release", "-p", "nmapx"],
            &envs,
            None,
        );
    }

    if triple == "aarch64-pc-windows-msvc" {
        if cfg!(target_os = "windows") {
            return run(
                "cargo",
                &["build", "--release", "-p", "nmapx", "--target", triple],
            );
        }
        if has("cargo-xwin") {
            return run(
                "cargo",
                &[
                    "xwin",
                    "build",
                    "--release",
                    "-p",
                    "nmapx",
                    "--target",
                    triple,
                ],
            );
        }
        if has_podman {
            let vol = podman_volume_arg(&cwd, "/io", false);
            return run(
                "podman",
                &[
                    "run",
                    "--rm",
                    "-v",
                    &vol,
                    "-w",
                    "/io",
                    "docker.io/messense/cargo-xwin:latest",
                    "cargo",
                    "xwin",
                    "build",
                    "--release",
                    "-p",
                    "nmapx",
                    "--target",
                    triple,
                ],
            );
        }
        return Err("windows-arm64 cross-build requires cargo-xwin or podman".into());
    }

    if triple.ends_with("-apple-darwin") {
        if cfg!(target_os = "macos") {
            return run(
                "cargo",
                &["build", "--release", "-p", "nmapx", "--target", triple],
            );
        }
        let sdk = detect_macos_sdk().ok_or_else(|| {
            "macOS SDK not found; set SDKROOT or place MacOSX*.sdk under ~/.sdk".to_string()
        })?;
        if has_zigbuild {
            let envs = [
                ("SDKROOT", sdk.path().display().to_string()),
                ("RUSTFLAGS", rustflags_allow_linker_messages()),
            ];
            return run_with_env(
                "cargo",
                &["zigbuild", "--release", "-p", "nmapx", "--target", triple],
                &envs,
                None,
            );
        }
        if has_podman {
            let io_vol = podman_volume_arg(&cwd, "/io", false);
            let sdk_vol = podman_volume_arg(sdk.path(), "/sdk", true);
            return run(
                "podman",
                &[
                    "run",
                    "--rm",
                    "-v",
                    &io_vol,
                    "-v",
                    &sdk_vol,
                    "-w",
                    "/io",
                    "-e",
                    "SDKROOT=/sdk",
                    "ghcr.io/rust-cross/cargo-zigbuild:latest",
                    "cargo",
                    "zigbuild",
                    "--release",
                    "-p",
                    "nmapx",
                    "--target",
                    triple,
                ],
            );
        }
        return Err("macOS cross-build requires SDKROOT + zig/cargo-zigbuild or podman".into());
    }

    if has_zigbuild {
        let envs = [("RUSTFLAGS", rustflags_allow_linker_messages())];
        return run_with_env(
            "cargo",
            &["zigbuild", "--release", "-p", "nmapx", "--target", triple],
            &envs,
            None,
        );
    }

    if has_podman {
        let io_vol = podman_volume_arg(&cwd, "/io", false);
        return run(
            "podman",
            &[
                "run",
                "--rm",
                "-v",
                &io_vol,
                "-w",
                "/io",
                "ghcr.io/rust-cross/cargo-zigbuild:latest",
                "cargo",
                "zigbuild",
                "--release",
                "-p",
                "nmapx",
                "--target",
                triple,
            ],
        );
    }

    run(
        "cargo",
        &["build", "--release", "-p", "nmapx", "--target", triple],
    )
}

fn build(which: &str) -> Result<(), String> {
    bootstrap()?;
    if which == "cli" {
        return run("cargo", &["build", "--release", "-p", "nmapx"]);
    }
    if which == "android" {
        return android_gui();
    }
    let chosen: Vec<_> = TARGETS
        .iter()
        .filter(|(name, _)| {
            which == "all"
                || which == *name
                || (which == "linux-musl" && name.contains("linux") && name.contains("musl"))
        })
        .collect();
    if chosen.is_empty() {
        return Err(format!("unknown build target: {which}"));
    }
    let mut installed_targets = installed_rust_targets();
    let mut failed = Vec::new();
    for (name, triple) in chosen {
        println!("=== {name} ({triple}) ===");
        let result = build_target(name, triple, &mut installed_targets);
        cleanup_zig_artifacts();
        if let Err(e) = result {
            eprintln!("FAILED {name}: {e}");
            failed.push(name.to_string());
        }
    }
    if which == "all" {
        println!("=== android-gui (apk) ===");
        if let Err(e) = android_gui() {
            eprintln!("FAILED Android GUI: {e}");
            failed.push("android-gui".into());
        }
    }
    if !failed.is_empty() {
        return Err(format!(
            "incomplete build: {}. Native OS/linker/SDK may be required. No release marked complete.",
            failed.join(", ")
        ));
    }
    package()
}

fn generate_random_hex_password() -> String {
    let mut bytes = [0u8; 24];
    if let Ok(mut f) = fs::File::open("/dev/urandom") {
        if f.read_exact(&mut bytes).is_ok() {
            return bytes.iter().map(|b| format!("{b:02x}")).collect();
        }
    }
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let seed = format!("{nanos}-{}", std::process::id());
    let digest = Sha256::digest(seed.as_bytes());
    digest[..24].iter().map(|b| format!("{b:02x}")).collect()
}

fn set_private_file_permissions(path: &Path) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("{}: {e}", path.display()))?;
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

fn parse_simple_properties(path: &Path) -> Result<(String, String, String), String> {
    let content =
        fs::read_to_string(path).map_err(|e| format!("failed to read {}: {e}", path.display()))?;
    let mut store_pw = None;
    let mut alias = None;
    let mut key_pw = None;
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = trimmed.split_once('=') {
            match k.trim() {
                "storePassword" => store_pw = Some(v.trim().to_string()),
                "keyAlias" => alias = Some(v.trim().to_string()),
                "keyPassword" => key_pw = Some(v.trim().to_string()),
                _ => {}
            }
        }
    }
    Ok((
        store_pw.ok_or_else(|| format!("missing storePassword in {}", path.display()))?,
        alias.ok_or_else(|| format!("missing keyAlias in {}", path.display()))?,
        key_pw.ok_or_else(|| format!("missing keyPassword in {}", path.display()))?,
    ))
}

fn ensure_android_release_signing() -> Result<Vec<(&'static str, String)>, String> {
    if Path::new("apps/android/keystore.properties").is_file() {
        return Ok(Vec::new());
    }
    let env_vars = [
        "NMAPX_KEYSTORE_PATH",
        "NMAPX_KEYSTORE_PASSWORD",
        "NMAPX_KEYSTORE_ALIAS",
        "NMAPX_KEY_PASSWORD",
    ];
    let env_vals: Vec<Option<String>> = env_vars
        .iter()
        .map(|k| env::var(k).ok().filter(|v| !v.trim().is_empty()))
        .collect();
    if env_vals.iter().all(Option::is_some) {
        return Ok(env_vars
            .into_iter()
            .zip(env_vals.into_iter().flatten())
            .collect());
    }

    let home = home_dir().ok_or_else(|| {
        "cannot determine home directory for Android release keystore".to_string()
    })?;
    let android_dir = home.join(".android");
    let ks_path = android_dir.join("nmapx-release.keystore");
    let props_path = android_dir.join("nmapx-release.properties");

    if ks_path.is_file() && props_path.is_file() {
        let (store_pw, alias, key_pw) = parse_simple_properties(&props_path)?;
        return Ok(vec![
            ("NMAPX_KEYSTORE_PATH", ks_path.display().to_string()),
            ("NMAPX_KEYSTORE_PASSWORD", store_pw),
            ("NMAPX_KEYSTORE_ALIAS", alias),
            ("NMAPX_KEY_PASSWORD", key_pw),
        ]);
    }
    if ks_path.exists() && !props_path.is_file() {
        return Err(format!(
            "{} exists without {}; set NMAPX_KEYSTORE_* env vars or remove the orphaned keystore",
            ks_path.display(),
            props_path.display()
        ));
    }

    fs::create_dir_all(&android_dir)
        .map_err(|e| format!("failed to create {}: {e}", android_dir.display()))?;
    let password = generate_random_hex_password();
    let alias = "nmapx".to_string();
    let ks_str = ks_path.display().to_string();
    println!("Generating local Android release keystore at {ks_str}");
    let output = Command::new("keytool")
        .args([
            "-genkeypair",
            "-noprompt",
            "-keystore",
            &ks_str,
            "-storetype",
            "PKCS12",
            "-alias",
            &alias,
            "-keyalg",
            "RSA",
            "-keysize",
            "4096",
            "-validity",
            "10000",
            "-storepass",
            &password,
            "-keypass",
            &password,
            "-dname",
            "CN=NmapX, O=manhavn, C=VN",
        ])
        .output()
        .map_err(|e| format!("keytool: {e}"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!(
            "keytool failed ({}): {}",
            output.status,
            stderr.trim()
        ));
    }
    set_private_file_permissions(&ks_path)?;
    let props_content = format!(
        "storeFile={ks_str}\nstorePassword={password}\nkeyAlias={alias}\nkeyPassword={password}\n"
    );
    fs::write(&props_path, props_content)
        .map_err(|e| format!("failed to write {}: {e}", props_path.display()))?;
    set_private_file_permissions(&props_path)?;

    Ok(vec![
        ("NMAPX_KEYSTORE_PATH", ks_str),
        ("NMAPX_KEYSTORE_PASSWORD", password.clone()),
        ("NMAPX_KEYSTORE_ALIAS", alias),
        ("NMAPX_KEY_PASSWORD", password),
    ])
}

fn android_gui() -> Result<(), String> {
    let sdk = detect_android_home()
        .ok_or_else(|| "set ANDROID_HOME to installed Android SDK (including NDK)".to_string())?;
    let ndk = detect_android_ndk(sdk.path())
        .ok_or_else(|| "Android NDK not found under ANDROID_HOME/ndk".to_string())?;
    let signing_envs = ensure_android_release_signing()?;
    if !has_cargo_ndk() {
        run("cargo", &["install", "cargo-ndk", "--locked"])?;
    }
    let mut installed_targets = installed_rust_targets();
    for triple in ["aarch64-linux-android", "x86_64-linux-android"] {
        ensure_rust_target(triple, &mut installed_targets)?;
    }
    let envs = [
        ("ANDROID_HOME", sdk.path().display().to_string()),
        ("ANDROID_SDK_ROOT", sdk.path().display().to_string()),
        ("ANDROID_NDK_HOME", ndk.path().display().to_string()),
    ];
    run_with_env(
        "cargo",
        &[
            "ndk",
            "-t",
            "arm64-v8a",
            "-t",
            "x86_64",
            "-o",
            "apps/android/app/src/main/jniLibs",
            "build",
            "--release",
            "-p",
            "nmapx-android",
        ],
        &envs,
        None,
    )?;

    let android_dir = Path::new("apps/android");
    let mut gradle_env = vec![
        ("ANDROID_HOME", sdk.path().display().to_string()),
        ("ANDROID_SDK_ROOT", sdk.path().display().to_string()),
    ];
    gradle_env.extend(signing_envs);
    let wrapper = if cfg!(windows) {
        "gradlew.bat"
    } else {
        "./gradlew"
    };
    if Path::new("apps/android/gradlew").exists() || Path::new("apps/android/gradlew.bat").exists()
    {
        run_with_env(
            wrapper,
            &["assembleRelease"],
            &gradle_env,
            Some(android_dir),
        )
        .map_err(|_| "Android Gradle release build failed".to_string())?;
    } else if has("gradle") {
        run_with_env(
            "gradle",
            &["assembleRelease"],
            &gradle_env,
            Some(android_dir),
        )
        .map_err(|_| "Android Gradle release build failed".to_string())?;
    } else {
        return Err(
            "Gradle missing; install via mise and run `gradle wrapper` in apps/android".into(),
        );
    }
    Ok(())
}

fn package() -> Result<(), String> {
    let version = env!("CARGO_PKG_VERSION");
    let dist = release_dir();
    if dist.exists() {
        fs::remove_dir_all(&dist).map_err(|e| format!("{}: {e}", dist.display()))?;
    }
    fs::create_dir_all(&dist).map_err(|e| format!("{}: {e}", dist.display()))?;
    let mut artifacts = Vec::new();
    for (name, triple) in TARGETS {
        let exe = if name.starts_with("windows") {
            "nmapx.exe"
        } else {
            "nmapx"
        };
        let src = PathBuf::from(format!("target/{triple}/release/{exe}"));
        if !src.is_file() {
            continue;
        }
        let suffix = if name.starts_with("windows") {
            "zip"
        } else {
            "tar.gz"
        };
        let dest = dist.join(format!("nmapx-v{version}-{name}.{suffix}"));
        if suffix == "zip" {
            let file = fs::File::create(&dest).map_err(|e| format!("{}: {e}", dest.display()))?;
            let mut zip = zip::ZipWriter::new(file);
            zip.start_file(
                exe,
                zip::write::SimpleFileOptions::default()
                    .compression_method(zip::CompressionMethod::Deflated),
            )
            .map_err(|e| e.to_string())?;
            io::copy(
                &mut fs::File::open(&src).map_err(|e| format!("{}: {e}", src.display()))?,
                &mut zip,
            )
            .map_err(|e| e.to_string())?;
            zip.finish().map_err(|e| e.to_string())?;
        } else {
            let file = fs::File::create(&dest).map_err(|e| format!("{}: {e}", dest.display()))?;
            let gz = flate2::write::GzEncoder::new(file, flate2::Compression::default());
            let mut tar = tar::Builder::new(gz);
            tar.append_path_with_name(&src, exe)
                .map_err(|e| e.to_string())?;
            tar.finish().map_err(|e| e.to_string())?;
        }
        artifacts.push(dest);
    }
    let apk = Path::new("apps/android/app/build/outputs/apk/release/app-release.apk");
    if apk.exists() {
        let dest = dist.join(format!("nmapx-v{version}-android-gui.apk"));
        fs::copy(apk, &dest).map_err(|e| format!("{}: {e}", dest.display()))?;
        artifacts.push(dest);
    }
    if artifacts.is_empty() {
        return Err("no artifacts found; build first".into());
    }
    let mut checksums = String::new();
    let mut manifest = Vec::new();
    for path in &artifacts {
        let mut f = fs::File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
        let mut digest = Sha256::new();
        let mut buf = [0u8; 65536];
        loop {
            let n = f.read(&mut buf).map_err(|e| e.to_string())?;
            if n == 0 {
                break;
            }
            digest.update(&buf[..n]);
        }
        let hash = format!("{:x}", digest.finalize());
        let filename = path.file_name().unwrap().to_string_lossy().to_string();
        checksums.push_str(&format!("{hash}  {filename}\n"));
        manifest.push(serde_json::json!({"file": filename, "sha256": hash}));
    }
    let sums_path = dist.join("SHA256SUMS");
    let manifest_path = dist.join("release-manifest.json");
    fs::write(&sums_path, checksums).map_err(|e| format!("{}: {e}", sums_path.display()))?;
    fs::write(
        &manifest_path,
        serde_json::to_vec_pretty(&serde_json::json!({
            "version": version,
            "artifacts": manifest,
            "complete": artifacts.len() == TARGETS.len() + 1
        }))
        .map_err(|e| e.to_string())?,
    )
    .map_err(|e| format!("{}: {e}", manifest_path.display()))?;
    println!(
        "Prepared {} artifacts in {} (no upload performed)",
        artifacts.len(),
        dist.display()
    );
    println!(
        "Manual upload: gh release create v{version} {}/*",
        dist.display()
    );
    Ok(())
}

fn verify() -> Result<(), String> {
    let dir = release_dir();
    let sums_path = dir.join("SHA256SUMS");
    let lines = fs::read_to_string(&sums_path)
        .map_err(|e| format!("failed to read {}: {e}", sums_path.display()))?;
    let mut sums_entries = Vec::new();
    for line in lines.lines() {
        if line.trim().is_empty() {
            continue;
        }
        let (expected, name) = line
            .split_once("  ")
            .ok_or_else(|| format!("invalid SHA256SUMS line in {}", sums_path.display()))?;
        let artifact_path = dir.join(name);
        let data = fs::read(&artifact_path)
            .map_err(|e| format!("failed to read {}: {e}", artifact_path.display()))?;
        let hash = format!("{:x}", Sha256::digest(&data));
        if hash != expected {
            return Err(format!("checksum mismatch: {}", artifact_path.display()));
        }
        sums_entries.push((name.to_string(), expected.to_string()));
    }
    if sums_entries.is_empty() {
        return Err(format!("{} is empty", sums_path.display()));
    }

    let manifest_path = dir.join("release-manifest.json");
    let manifest_raw = fs::read_to_string(&manifest_path)
        .map_err(|e| format!("failed to read {}: {e}", manifest_path.display()))?;
    let manifest_json: serde_json::Value = serde_json::from_str(&manifest_raw)
        .map_err(|e| format!("invalid JSON in {}: {e}", manifest_path.display()))?;
    let artifacts = manifest_json["artifacts"]
        .as_array()
        .ok_or_else(|| format!("missing artifacts array in {}", manifest_path.display()))?;
    let manifest_entries: Vec<(String, String)> = artifacts
        .iter()
        .map(|entry| {
            let file = entry["file"]
                .as_str()
                .ok_or_else(|| format!("missing artifact file in {}", manifest_path.display()))?;
            let sha256 = entry["sha256"]
                .as_str()
                .ok_or_else(|| format!("missing artifact sha256 in {}", manifest_path.display()))?;
            Ok((file.to_string(), sha256.to_string()))
        })
        .collect::<Result<_, String>>()?;
    if manifest_entries != sums_entries {
        return Err(format!(
            "manifest mismatch between {} and {}",
            manifest_path.display(),
            sums_path.display()
        ));
    }
    println!(
        "Verified {} artifacts in {}. This does not verify runtime compatibility or APK signing.",
        sums_entries.len(),
        dir.display()
    );
    Ok(())
}
