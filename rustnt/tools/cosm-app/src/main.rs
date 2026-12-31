//! cosm-app — clean-room RustNT/COSM-KERNEL application package pipeline.
//!
//! Stages: build/validate PE imports -> sign manifest (Ed25519) -> verify ->
//! install -> update/downgrade guard -> rollback -> publish/fetch/list via a
//! local distribution repository. No Microsoft OS/system DLLs are accepted:
//! payload imports must be a subset of our own clean-room DLL surface.

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::env;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

const SCHEMA: &str = "cosm-app/1";
const INDEX_SCHEMA: &str = "cosm-app-index/1";
const ALLOWED_DLLS: &[&str] = &["kernel32.dll", "user32.dll", "gdi32.dll"];

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("ERROR: {}", e);
            ExitCode::from(1)
        }
    }
}

fn run(args: &[String]) -> Result<(), String> {
    let cmd = args.first().map(|s| s.as_str()).unwrap_or("");
    let rest = if args.is_empty() { &[][..] } else { &args[1..] };
    match cmd {
        "keygen" => cmd_keygen(rest),
        "pack" => cmd_pack(rest),
        "verify" => cmd_verify(rest),
        "install" => cmd_install(rest),
        "update" => cmd_update(rest),
        "rollback" => cmd_rollback(rest),
        "publish" => cmd_publish(rest),
        "fetch" => cmd_fetch(rest),
        "list" => cmd_list(rest),
        "help" | "--help" | "-h" => {
            println!(
                "cosm-app commands:\n  keygen --out-dir DIR [--force]\n  pack EXE --name N --version V --entry E --out DIR --key FILE\n  verify PKG --pubkey FILE\n  install PKG --pubkey FILE --root DIR\n  update PKG --pubkey FILE --root DIR\n  rollback NAME --root DIR\n  publish PKG --pubkey FILE --repo DIR\n  fetch NAME --version V --repo DIR --out DIR\n  list --repo DIR"
            );
            Ok(())
        }
        _ => Err(format!("unknown command '{}'", cmd)),
    }
}

fn opt(args: &[String], flag: &str) -> Result<String, String> {
    for i in 0..args.len() {
        if args[i] == flag {
            return args
                .get(i + 1)
                .cloned()
                .ok_or_else(|| format!("missing value for {}", flag));
        }
    }
    Err(format!("missing required option {}", flag))
}

fn has_flag(args: &[String], flag: &str) -> bool {
    args.iter().any(|a| a == flag)
}

fn positional(args: &[String]) -> Option<String> {
    let mut skip = false;
    for a in args {
        if skip {
            skip = false;
            continue;
        }
        if a.starts_with("--") {
            if a != "--force" {
                skip = true;
            }
            continue;
        }
        return Some(a.clone());
    }
    None
}

fn sha256_hex(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    hex::encode(h.finalize())
}

fn read_file(path: &Path) -> Result<Vec<u8>, String> {
    fs::read(path).map_err(|e| format!("read {}: {}", path.display(), e))
}

fn write_file(path: &Path, data: &[u8]) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("mkdir {}: {}", parent.display(), e))?;
    }
    fs::write(path, data).map_err(|e| format!("write {}: {}", path.display(), e))
}

fn validate_name(s: &str) -> Result<(), String> {
    if s.is_empty()
        || !s
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '_' || c == '-')
        || s == "."
        || s == ".."
    {
        return Err(format!("invalid package name '{}'", s));
    }
    Ok(())
}

fn validate_entry(s: &str) -> Result<(), String> {
    if s.is_empty() || s.contains('/') || s.contains('\\') || s == "." || s == ".." {
        return Err(format!("invalid entry filename '{}'", s));
    }
    Ok(())
}

fn parse_version(s: &str) -> Result<Vec<u64>, String> {
    let parts: Vec<&str> = s.split('.').collect();
    if parts.len() < 2 || parts.len() > 4 {
        return Err(format!("invalid version '{}' (expected dot-separated numbers)", s));
    }
    let mut out = Vec::new();
    for p in parts {
        if p.is_empty() || !p.chars().all(|c| c.is_ascii_digit()) {
            return Err(format!("invalid version '{}'", s));
        }
        out.push(p.parse::<u64>().map_err(|_| format!("invalid version '{}'", s))?);
    }
    while out.len() < 4 {
        out.push(0);
    }
    Ok(out)
}

fn cmp_version(a: &str, b: &str) -> Result<std::cmp::Ordering, String> {
    Ok(parse_version(a)?.cmp(&parse_version(b)?))
}

// ---- PE import policy -------------------------------------------------------

fn read_u16(data: &[u8], off: usize) -> Option<u16> {
    let end = off.checked_add(2)?;
    if end > data.len() {
        return None;
    }
    Some(u16::from_le_bytes([data[off], data[off + 1]]))
}

fn read_u32(data: &[u8], off: usize) -> Option<u32> {
    let end = off.checked_add(4)?;
    if end > data.len() {
        return None;
    }
    Some(u32::from_le_bytes([
        data[off],
        data[off + 1],
        data[off + 2],
        data[off + 3],
    ]))
}

fn pe_imports(data: &[u8]) -> Result<Vec<String>, String> {
    if data.len() < 0x40 || &data[0..2] != b"MZ" {
        return Err("not a PE image (missing MZ header)".into());
    }
    let pe = read_u32(data, 0x3C).ok_or("truncated DOS header")? as usize;
    if pe.checked_add(24).map_or(true, |e| e > data.len()) || &data[pe..pe + 4] != b"PE\0\0" {
        return Err("not a PE image (missing PE signature)".into());
    }
    let fh = pe + 4;
    let num_sections = read_u16(data, fh + 2).ok_or("truncated COFF header")? as usize;
    let opt_size = read_u16(data, fh + 16).ok_or("truncated COFF header")? as usize;
    let opt = fh + 20;
    if opt.checked_add(opt_size).map_or(true, |e| e > data.len()) {
        return Err("truncated PE optional header".into());
    }
    if read_u16(data, opt).ok_or("truncated optional header")? != 0x20B {
        return Err("not a PE32+ image".into());
    }
    let num_dirs = read_u32(data, opt + 108).ok_or("truncated data directories")?;
    if num_dirs < 2 {
        return Ok(Vec::new());
    }
    let imp_rva = read_u32(data, opt + 112 + 8).ok_or("truncated import directory")? as usize;
    let imp_size = read_u32(data, opt + 112 + 12).ok_or("truncated import directory")? as usize;
    if imp_rva == 0 || imp_size == 0 {
        return Ok(Vec::new());
    }
    let sec_off = opt + opt_size;
    let mut sections = Vec::new();
    for i in 0..num_sections {
        let s = sec_off + i * 40;
        if s + 40 > data.len() {
            return Err("truncated section table".into());
        }
        let vsize = read_u32(data, s + 8).unwrap_or(0) as usize;
        let va = read_u32(data, s + 12).unwrap_or(0) as usize;
        let raw_size = read_u32(data, s + 16).unwrap_or(0) as usize;
        let raw_ptr = read_u32(data, s + 20).unwrap_or(0) as usize;
        sections.push((va, vsize.max(raw_size), raw_ptr));
    }
    let rva_to_off = |rva: usize| -> Option<usize> {
        for &(va, sz, rp) in &sections {
            if rva >= va && rva < va + sz {
                return Some(rp + (rva - va));
            }
        }
        None
    };
    let imp_off = rva_to_off(imp_rva).ok_or("import directory RVA not mapped")?;
    let mut imports = Vec::new();
    for i in 0..64usize {
        let d = imp_off + i * 20;
        if d + 20 > data.len() {
            break;
        }
        let oft = read_u32(data, d).unwrap_or(0);
        let ts = read_u32(data, d + 4).unwrap_or(0);
        let fc = read_u32(data, d + 8).unwrap_or(0);
        let name_rva = read_u32(data, d + 12).unwrap_or(0) as usize;
        let ft = read_u32(data, d + 16).unwrap_or(0);
        if oft == 0 && ts == 0 && fc == 0 && name_rva == 0 && ft == 0 {
            break;
        }
        let noff = rva_to_off(name_rva).ok_or("import DLL name RVA not mapped")?;
        let mut end = noff;
        while end < data.len() && data[end] != 0 && end - noff < 128 {
            end += 1;
        }
        if end >= data.len() {
            return Err("unterminated import DLL name".into());
        }
        let name = String::from_utf8_lossy(&data[noff..end]).to_string();
        if !imports.iter().any(|x: &String| x.eq_ignore_ascii_case(&name)) {
            imports.push(name);
        }
    }
    imports.sort();
    Ok(imports)
}

fn check_import_policy(imports: &[String]) -> Result<(), String> {
    for dll in imports {
        let ok = ALLOWED_DLLS
            .iter()
            .any(|allowed| dll.eq_ignore_ascii_case(allowed));
        if !ok {
            return Err(format!(
                "disallowed import DLL '{}' (allowed clean-room DLLs: {})",
                dll,
                ALLOWED_DLLS.join(", ")
            ));
        }
    }
    Ok(())
}

// ---- key handling -----------------------------------------------------------

fn load_signing_key(path: &Path) -> Result<SigningKey, String> {
    let text = fs::read_to_string(path).map_err(|e| format!("read key {}: {}", path.display(), e))?;
    let raw = hex::decode(text.trim()).map_err(|e| format!("decode signing key: {}", e))?;
    if raw.len() != 32 {
        return Err("signing key must be 32 bytes hex".into());
    }
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&raw);
    Ok(SigningKey::from_bytes(&arr))
}

fn load_verifying_key(path: &Path) -> Result<(VerifyingKey, String), String> {
    let text = fs::read_to_string(path).map_err(|e| format!("read pubkey {}: {}", path.display(), e))?;
    let norm = text.trim().to_ascii_lowercase();
    let raw = hex::decode(&norm).map_err(|e| format!("decode pubkey: {}", e))?;
    if raw.len() != 32 {
        return Err("public key must be 32 bytes hex".into());
    }
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&raw);
    let vk = VerifyingKey::from_bytes(&arr).map_err(|e| format!("invalid pubkey: {}", e))?;
    Ok((vk, norm))
}

fn cmd_keygen(args: &[String]) -> Result<(), String> {
    let out_dir = PathBuf::from(opt(args, "--out-dir")?);
    fs::create_dir_all(&out_dir).map_err(|e| format!("mkdir {}: {}", out_dir.display(), e))?;
    let sk_path = out_dir.join("signing.key");
    let vk_path = out_dir.join("verify.key");
    if (sk_path.exists() || vk_path.exists()) && !has_flag(args, "--force") {
        return Err(format!(
            "key files already exist in {} (use --force to overwrite)",
            out_dir.display()
        ));
    }
    let mut seed = [0u8; 32];
    fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut seed))
        .map_err(|e| format!("read /dev/urandom: {}", e))?;
    let sk = SigningKey::from_bytes(&seed);
    let vk = sk.verifying_key();
    let sk_hex = hex::encode(sk.to_bytes());
    let vk_hex = hex::encode(vk.to_bytes());
    write_file(&sk_path, format!("{}\n", sk_hex).as_bytes())?;
    write_file(&vk_path, format!("{}\n", vk_hex).as_bytes())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&sk_path, fs::Permissions::from_mode(0o600));
    }
    println!("KEYGEN_OK public_key={} private_key={}", vk_hex, sk_path.display());
    Ok(())
}

// ---- package verification ---------------------------------------------------

#[derive(Debug, Clone)]
struct PackageInfo {
    name: String,
    version: String,
    entry: String,
    payload_sha256: String,
    manifest_sha256: String,
    public_key: String,
    imports: Vec<String>,
    manifest_bytes: Vec<u8>,
    signature_hex: String,
    entry_bytes: Vec<u8>,
}

fn verify_package(pkg_dir: &Path, pubkey_path: &Path) -> Result<PackageInfo, String> {
    let (vk, vk_hex) = load_verifying_key(pubkey_path)?;
    let manifest_bytes = read_file(&pkg_dir.join("manifest.json"))?;
    let sig_text = fs::read_to_string(pkg_dir.join("signature.ed25519"))
        .map_err(|e| format!("read signature: {}", e))?;
    let sig_raw = hex::decode(sig_text.trim()).map_err(|e| format!("decode signature: {}", e))?;
    if sig_raw.len() != 64 {
        return Err("signature must be 64 bytes hex".into());
    }
    let mut sig_arr = [0u8; 64];
    sig_arr.copy_from_slice(&sig_raw);
    let sig = Signature::from_bytes(&sig_arr);
    vk.verify(&manifest_bytes, &sig)
        .map_err(|e| format!("signature verification failed: {}", e))?;

    let manifest: Value =
        serde_json::from_slice(&manifest_bytes).map_err(|e| format!("parse manifest: {}", e))?;
    if manifest["schema"].as_str() != Some(SCHEMA) {
        return Err(format!("unsupported manifest schema: {:?}", manifest["schema"]));
    }
    let name = manifest["name"]
        .as_str()
        .ok_or("manifest missing name")?
        .to_string();
    let version = manifest["version"]
        .as_str()
        .ok_or("manifest missing version")?
        .to_string();
    let entry = manifest["entry"]
        .as_str()
        .ok_or("manifest missing entry")?
        .to_string();
    let payload_sha = manifest["payload_sha256"]
        .as_str()
        .ok_or("manifest missing payload_sha256")?
        .to_string();
    let manifest_sha = sha256_hex(&manifest_bytes);
    let manifest_pub = manifest["public_key"]
        .as_str()
        .ok_or("manifest missing public_key")?
        .to_ascii_lowercase();
    validate_name(&name)?;
    validate_entry(&entry)?;
    parse_version(&version)?;
    if manifest_pub != vk_hex {
        return Err(format!(
            "manifest public_key {} does not match supplied pubkey {}",
            manifest_pub, vk_hex
        ));
    }
    let entry_bytes = read_file(&pkg_dir.join(&entry))?;
    let actual_sha = sha256_hex(&entry_bytes);
    if actual_sha != payload_sha {
        return Err(format!(
            "payload sha256 mismatch: manifest={} actual={}",
            payload_sha, actual_sha
        ));
    }
    let expected_size = manifest["size"].as_u64().ok_or("manifest missing size")? as usize;
    if entry_bytes.len() != expected_size {
        return Err(format!(
            "payload size mismatch: manifest={} actual={}",
            expected_size,
            entry_bytes.len()
        ));
    }
    let imports = pe_imports(&entry_bytes)?;
    check_import_policy(&imports)?;
    let manifest_imports: Vec<String> = manifest["imports"]
        .as_array()
        .ok_or("manifest missing imports")?
        .iter()
        .filter_map(|v| v.as_str().map(|s| s.to_string()))
        .collect();
    let mut sorted_manifest_imports = manifest_imports.clone();
    sorted_manifest_imports.sort();
    if sorted_manifest_imports != imports {
        return Err(format!(
            "import list mismatch: manifest={:?} actual={:?}",
            sorted_manifest_imports, imports
        ));
    }
    Ok(PackageInfo {
        name,
        version,
        entry,
        payload_sha256: payload_sha,
        manifest_sha256: manifest_sha,
        public_key: vk_hex,
        imports,
        manifest_bytes,
        signature_hex: hex::encode(sig_raw),
        entry_bytes,
    })
}

fn cmd_pack(args: &[String]) -> Result<(), String> {
    let exe = positional(args).ok_or("pack requires EXE path")?;
    let name = opt(args, "--name")?;
    let version = opt(args, "--version")?;
    let entry = opt(args, "--entry")?;
    let out = PathBuf::from(opt(args, "--out")?);
    let key_path = PathBuf::from(opt(args, "--key")?);
    validate_name(&name)?;
    validate_entry(&entry)?;
    parse_version(&version)?;
    let exe_bytes = read_file(Path::new(&exe))?;
    let imports = pe_imports(&exe_bytes)?;
    check_import_policy(&imports)?;
    let sk = load_signing_key(&key_path)?;
    let vk_hex = hex::encode(sk.verifying_key().to_bytes());
    let payload_sha = sha256_hex(&exe_bytes);
    let manifest_value = json!({
        "schema": SCHEMA,
        "name": name,
        "version": version,
        "entry": entry,
        "payload_sha256": payload_sha,
        "size": exe_bytes.len(),
        "imports": imports,
        "public_key": vk_hex,
        "built_by": "cosm-app",
    });
    let mut manifest_bytes =
        serde_json::to_vec_pretty(&manifest_value).map_err(|e| format!("serialize manifest: {}", e))?;
    manifest_bytes.push(b'\n');
    let manifest_sha = sha256_hex(&manifest_bytes);
    let sig = sk.sign(&manifest_bytes);
    fs::create_dir_all(&out).map_err(|e| format!("mkdir {}: {}", out.display(), e))?;
    write_file(&out.join(&entry), &exe_bytes)?;
    write_file(&out.join("manifest.json"), &manifest_bytes)?;
    write_file(
        &out.join("signature.ed25519"),
        format!("{}\n", hex::encode(sig.to_bytes())).as_bytes(),
    )?;
    println!(
        "PACKED name={} version={} entry={} sha256={} manifest_sha256={} signature={}",
        name,
        version,
        entry,
        payload_sha,
        manifest_sha,
        hex::encode(sig.to_bytes())
    );
    Ok(())
}

fn cmd_verify(args: &[String]) -> Result<(), String> {
    let pkg = PathBuf::from(positional(args).ok_or("verify requires PKG directory")?);
    let pubkey = PathBuf::from(opt(args, "--pubkey")?);
    match verify_package(&pkg, &pubkey) {
        Ok(info) => {
            println!(
                "VERIFY_OK name={} version={} entry={} sha256={} manifest_sha256={} imports={}",
                info.name,
                info.version,
                info.entry,
                info.payload_sha256,
                info.manifest_sha256,
                info.imports.join(",")
            );
            Ok(())
        }
        Err(e) => {
            println!("VERIFY_FAIL {}", e);
            Err(e)
        }
    }
}

// ---- install / update / rollback -------------------------------------------

fn apps_dir(root: &Path) -> PathBuf {
    root.join("apps")
}

fn current_path(root: &Path, name: &str) -> PathBuf {
    apps_dir(root).join(name).join("current")
}

fn read_current(root: &Path, name: &str) -> Result<String, String> {
    let p = current_path(root, name);
    let s = fs::read_to_string(&p).map_err(|e| format!("read {}: {}", p.display(), e))?;
    let v = s.trim().to_string();
    if v.is_empty() {
        return Err(format!("empty current version for {}", name));
    }
    Ok(v)
}

fn install_verified(info: &PackageInfo, pkg_dir: &Path, root: &Path, force: bool) -> Result<PathBuf, String> {
    let target = apps_dir(root).join(&info.name).join(&info.version);
    if target.exists() && !force {
        return Err(format!(
            "{} {} is already installed at {} (use update or --force)",
            info.name,
            info.version,
            target.display()
        ));
    }
    fs::create_dir_all(&target).map_err(|e| format!("mkdir {}: {}", target.display(), e))?;
    write_file(&target.join(&info.entry), &info.entry_bytes)?;
    write_file(&target.join("manifest.json"), &info.manifest_bytes)?;
    write_file(
        &target.join("signature.ed25519"),
        format!("{}\n", info.signature_hex).as_bytes(),
    )?;
    // Keep the source package directory in sync only when it is distinct.
    let _ = pkg_dir;
    write_file(
        &current_path(root, &info.name),
        format!("{}\n", info.version).as_bytes(),
    )?;
    Ok(target)
}

fn cmd_install(args: &[String]) -> Result<(), String> {
    let pkg = PathBuf::from(positional(args).ok_or("install requires PKG directory")?);
    let pubkey = PathBuf::from(opt(args, "--pubkey")?);
    let root = PathBuf::from(opt(args, "--root")?);
    let info = verify_package(&pkg, &pubkey)?;
    let force = has_flag(args, "--force");
    let target = install_verified(&info, &pkg, &root, force)?;
    println!(
        "INSTALLED name={} version={} path={} sha256={}",
        info.name,
        info.version,
        target.display(),
        info.payload_sha256
    );
    Ok(())
}

fn cmd_update(args: &[String]) -> Result<(), String> {
    let pkg = PathBuf::from(positional(args).ok_or("update requires PKG directory")?);
    let pubkey = PathBuf::from(opt(args, "--pubkey")?);
    let root = PathBuf::from(opt(args, "--root")?);
    let info = verify_package(&pkg, &pubkey)?;
    let current = read_current(&root, &info.name)?;
    let ord = cmp_version(&info.version, &current)?;
    if ord != std::cmp::Ordering::Greater {
        return Err(format!(
            "update rejected: {} {} is not newer than installed {}",
            info.name, info.version, current
        ));
    }
    let target = install_verified(&info, &pkg, &root, false)?;
    println!(
        "UPDATED name={} from={} to={} path={} sha256={}",
        info.name,
        current,
        info.version,
        target.display(),
        info.payload_sha256
    );
    Ok(())
}

fn cmd_rollback(args: &[String]) -> Result<(), String> {
    let name = positional(args).ok_or("rollback requires NAME")?;
    validate_name(&name)?;
    let root = PathBuf::from(opt(args, "--root")?);
    let current = read_current(&root, &name)?;
    let app_dir = apps_dir(&root).join(&name);
    let mut candidates = Vec::new();
    for entry in fs::read_dir(&app_dir).map_err(|e| format!("read {}: {}", app_dir.display(), e))? {
        let entry = entry.map_err(|e| format!("read dir entry: {}", e))?;
        if !entry.file_type().map(|t| t.is_dir()).unwrap_or(false) {
            continue;
        }
        let v = entry.file_name().to_string_lossy().to_string();
        if parse_version(&v).is_ok() && v != current {
            candidates.push(v);
        }
    }
    candidates.sort_by(|a, b| cmp_version(a, b).unwrap_or(std::cmp::Ordering::Equal));
    let mut chosen: Option<String> = None;
    for v in candidates {
        if cmp_version(&v, &current)? == std::cmp::Ordering::Less {
            chosen = Some(v);
        }
    }
    let target = chosen.ok_or_else(|| format!("no earlier version available for {} (current {})", name, current))?;
    write_file(&current_path(&root, &name), format!("{}\n", target).as_bytes())?;
    println!("ROLLED_BACK name={} from={} to={}", name, current, target);
    Ok(())
}

// ---- distribution repo ------------------------------------------------------

fn load_index(repo: &Path) -> Result<Value, String> {
    let p = repo.join("index.json");
    if !p.exists() {
        return Ok(json!({"schema": INDEX_SCHEMA, "packages": []}));
    }
    let bytes = read_file(&p)?;
    let v: Value = serde_json::from_slice(&bytes).map_err(|e| format!("parse index: {}", e))?;
    if v["schema"].as_str() != Some(INDEX_SCHEMA) {
        return Err("unsupported repo index schema".into());
    }
    Ok(v)
}

fn cmd_publish(args: &[String]) -> Result<(), String> {
    let pkg = PathBuf::from(positional(args).ok_or("publish requires PKG directory")?);
    let pubkey = PathBuf::from(opt(args, "--pubkey")?);
    let repo = PathBuf::from(opt(args, "--repo")?);
    let info = verify_package(&pkg, &pubkey)?;
    let dest = repo
        .join("packages")
        .join(&info.name)
        .join(&info.version);
    fs::create_dir_all(&dest).map_err(|e| format!("mkdir {}: {}", dest.display(), e))?;
    write_file(&dest.join(&info.entry), &info.entry_bytes)?;
    write_file(&dest.join("manifest.json"), &info.manifest_bytes)?;
    write_file(
        &dest.join("signature.ed25519"),
        format!("{}\n", info.signature_hex).as_bytes(),
    )?;
    let mut index = load_index(&repo)?;
    let mut packages: Vec<Value> = index["packages"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    packages.retain(|p| {
        !(p["name"].as_str() == Some(&info.name) && p["version"].as_str() == Some(&info.version))
    });
    packages.push(json!({
        "name": info.name,
        "version": info.version,
        "entry": info.entry,
        "payload_sha256": info.payload_sha256,
        "manifest_sha256": info.manifest_sha256,
        "public_key": info.public_key,
        "signature": info.signature_hex,
        "imports": info.imports,
    }));
    index["packages"] = Value::Array(packages);
    let mut idx_bytes = serde_json::to_vec_pretty(&index).map_err(|e| format!("serialize index: {}", e))?;
    idx_bytes.push(b'\n');
    write_file(&repo.join("index.json"), &idx_bytes)?;
    println!(
        "PUBLISHED name={} version={} repo={} path={}",
        info.name,
        info.version,
        repo.display(),
        dest.display()
    );
    Ok(())
}

fn cmd_fetch(args: &[String]) -> Result<(), String> {
    let name = positional(args).ok_or("fetch requires NAME")?;
    validate_name(&name)?;
    let version = opt(args, "--version")?;
    parse_version(&version)?;
    let repo = PathBuf::from(opt(args, "--repo")?);
    let out = PathBuf::from(opt(args, "--out")?);
    let index = load_index(&repo)?;
    let packages = index["packages"].as_array().ok_or("index missing packages")?;
    let entry = packages
        .iter()
        .find(|p| p["name"].as_str() == Some(&name) && p["version"].as_str() == Some(&version))
        .ok_or_else(|| format!("{} {} not found in repo", name, version))?;
    let entry_name = entry["entry"].as_str().ok_or("index entry missing entry")?;
    let src = repo.join("packages").join(&name).join(&version);
    fs::create_dir_all(&out).map_err(|e| format!("mkdir {}: {}", out.display(), e))?;
    for f in [entry_name, "manifest.json", "signature.ed25519"] {
        let bytes = read_file(&src.join(f))?;
        write_file(&out.join(f), &bytes)?;
    }
    println!(
        "FETCHED name={} version={} out={} sha256={}",
        name,
        version,
        out.display(),
        entry["payload_sha256"].as_str().unwrap_or("?")
    );
    Ok(())
}

fn cmd_list(args: &[String]) -> Result<(), String> {
    let repo = PathBuf::from(opt(args, "--repo")?);
    let index = load_index(&repo)?;
    let packages = index["packages"].as_array().ok_or("index missing packages")?;
    for p in packages {
        println!(
            "{} {} sha256={} entry={}",
            p["name"].as_str().unwrap_or("?"),
            p["version"].as_str().unwrap_or("?"),
            p["payload_sha256"].as_str().unwrap_or("?"),
            p["entry"].as_str().unwrap_or("?")
        );
    }
    Ok(())
}
