//! ArgonDEX Studio — High-Performance Native Rust CLI (Parallel Decompiler, Auditor & Local IDE Server).
//! Replaces `argondex_cli.py` + Node.js subprocess with zero-overhead native execution & rayon parallelism.

use argondex_core::dex::decompiler::decompile_class_to_java;
use argondex_core::dex::sanitize_class_path;
use argondex_core::parity::compute_apk_diff;
use argondex_core::ArgonSession;
use clap::{Parser, Subcommand};
use rayon::prelude::*;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::time::Instant;

#[derive(Parser)]
#[command(
    name = "argondex",
    version,
    about = "ArgonDEX Studio — High-Performance Rust Android APK Decompiler & Security CLI"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Decompile an APK in parallel to Java AST, Smali, AndroidManifest.xml, Native Pseudo-C, SARIF, SBOM & Audit JSON
    Decompile {
        /// Path to the target .apk file
        apk: PathBuf,
        /// Output directory for decompiled sources and reports
        #[arg(short, long, default_value = "./decompiled_out_rs")]
        out: PathBuf,
    },
    /// Run security audit, SSA taint analysis, and print summary JSON
    Audit {
        /// Path to the target .apk file
        apk: PathBuf,
        /// Optional path to write SARIF v2.1.0 report
        #[arg(long)]
        sarif: Option<PathBuf>,
    },
    /// Compare two APK versions (permissions, DEX classes, Unified Java AST diff & native symbols)
    Diff {
        /// Baseline .apk path
        base_apk: PathBuf,
        /// Target .apk path
        target_apk: PathBuf,
    },
    /// Benchmark full APK parse + parallel decompilation + security audit throughput
    Bench {
        /// Path to the target .apk file
        apk: PathBuf,
        /// Number of benchmark iterations
        #[arg(short, long, default_value_t = 20)]
        iterations: usize,
    },
    /// Start local ArgonDEX Studio Web IDE static server (with optional COOP/COEP headers for WASM threads)
    Serve {
        /// Port to listen on
        #[arg(short, long, default_value_t = 8765)]
        port: u16,
        /// Root directory to serve (defaults to current directory)
        #[arg(long, default_value = ".")]
        root: PathBuf,
        /// Emit Cross-Origin-Opener-Policy & Cross-Origin-Embedder-Policy headers
        #[arg(long)]
        coop_coep: bool,
    },
}

/// Safe file write with path traversal / Zip-Slip protection.
fn safe_write_file(base_dir: &Path, rel_path: &Path, content: &str) -> std::io::Result<PathBuf> {
    for comp in rel_path.components() {
        if matches!(comp, Component::ParentDir | Component::RootDir | Component::Prefix(_)) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!("Blocked path traversal attempt: {:?}", rel_path),
            ));
        }
    }
    let target = base_dir.join(rel_path);
    if let Some(parent) = target.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(&target, content)?;
    Ok(target)
}

fn cmd_decompile(apk_path: &Path, out_dir: &Path) -> Result<(), Box<dyn std::error::Error>> {
    let t0 = Instant::now();
    let raw_bytes = fs::read(apk_path)?;
    let file_name = apk_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("application.apk");

    let session = ArgonSession::from_apk_bytes(raw_bytes, file_name)?;
    let parse_ms = t0.elapsed().as_secs_f64() * 1000.0;

    fs::create_dir_all(out_dir)?;

    if let Some(ref mf) = session.manifest_axml {
        safe_write_file(out_dir, Path::new("AndroidManifest.xml"), &mf.xml)?;
    }
    if let Some(ref arsc) = session.resources {
        let json = serde_json::to_string_pretty(arsc)?;
        safe_write_file(out_dir, Path::new("resources_table.json"), &json)?;
    }

    // Collect all classes across all DEX files and decompile in parallel with Rayon
    let t_dec = Instant::now();
    let all_classes: Vec<&argondex_core::dex::DexClass> = session
        .dex_files
        .iter()
        .flat_map(|d| d.classes.iter())
        .collect();

    const PARALLEL_CLASS_THRESHOLD: usize = 32;
    let res_ref = session.resources.as_ref();
    let decompiled: Vec<(String, String, String)> = if all_classes.len() >= PARALLEL_CLASS_THRESHOLD {
        all_classes
            .par_iter()
            .map(|cls| {
                let dec = decompile_class_to_java(cls, res_ref);
                let rel = sanitize_class_path(&cls.full_name);
                (rel, dec.java, dec.smali)
            })
            .collect()
    } else {
        all_classes
            .iter()
            .map(|cls| {
                let dec = decompile_class_to_java(cls, res_ref);
                let rel = sanitize_class_path(&cls.full_name);
                (rel, dec.java, dec.smali)
            })
            .collect()
    };

    // Write Java & Smali files (parallel for large APKs, sequential for tiny APKs)
    if decompiled.len() >= PARALLEL_CLASS_THRESHOLD {
        decompiled
            .par_iter()
            .try_for_each(|(rel, java, smali)| -> std::io::Result<()> {
                let java_rel = PathBuf::from("src/main/java").join(format!("{}.java", rel));
                let smali_rel = PathBuf::from("smali").join(format!("{}.smali", rel));
                safe_write_file(out_dir, &java_rel, java)?;
                safe_write_file(out_dir, &smali_rel, smali)?;
                Ok(())
            })?;
    } else {
        for (rel, java, smali) in &decompiled {
            let java_rel = PathBuf::from("src/main/java").join(format!("{}.java", rel));
            let smali_rel = PathBuf::from("smali").join(format!("{}.smali", rel));
            safe_write_file(out_dir, &java_rel, java)?;
            safe_write_file(out_dir, &smali_rel, smali)?;
        }
    }
    let dec_ms = t_dec.elapsed().as_secs_f64() * 1000.0;

    // Native ELF Pseudo-C
    for (idx, elf) in session.elf_files.iter().enumerate() {
        let pseudo_c = session.decompile_elf_pseudo_c(idx)?;
        let safe_so = elf.so_name.replace(['/', '\\', ':'], "_");
        safe_write_file(
            out_dir,
            &PathBuf::from("native_pseudo_c").join(format!("{}.c", safe_so)),
            &pseudo_c,
        )?;
    }

    // Security Audit, SARIF, SBOM, Frida script
    safe_write_file(
        out_dir,
        Path::new("security_audit_report.json"),
        &serde_json::to_string_pretty(&session.audit)?,
    )?;
    safe_write_file(
        out_dir,
        Path::new("sarif_report.sarif.json"),
        &serde_json::to_string_pretty(&session.sarif_report())?,
    )?;
    safe_write_file(
        out_dir,
        Path::new("sbom_cyclonedx.json"),
        &serde_json::to_string_pretty(&session.cyclonedx_sbom())?,
    )?;
    safe_write_file(
        out_dir,
        Path::new("frida_argon_hooks.js"),
        &session.frida_script(),
    )?;

    let total_ms = t0.elapsed().as_secs_f64() * 1000.0;
    println!("ArgonDEX Rust CLI — Decompilation Complete");
    println!("  APK:      {} ({} bytes)", file_name, session.apk.meta.file_size);
    println!("  Classes:  {} across {} DEX file(s)", decompiled.len(), session.dex_files.len());
    println!("  Native:   {} ELF binary(ies)", session.elf_files.len());
    println!("  Security: Grade {} (Score {}/100, {} findings, {} taint flows)",
        session.audit.grade, session.audit.score, session.audit.findings.len(), session.taint_flows.len());
    println!("  Timing:   parse+audit={:.2}ms, parallel_decompile+write={:.2}ms, total={:.2}ms",
        parse_ms, dec_ms, total_ms);
    println!("  Output:   {}", out_dir.display());
    Ok(())
}

fn cmd_audit(apk_path: &Path, sarif_out: Option<&Path>) -> Result<(), Box<dyn std::error::Error>> {
    let raw_bytes = fs::read(apk_path)?;
    let file_name = apk_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("application.apk");
    let session = ArgonSession::from_apk_bytes(raw_bytes, file_name)?;

    if let Some(path) = sarif_out {
        fs::write(path, serde_json::to_string_pretty(&session.sarif_report())?)?;
    }

    let summary = serde_json::json!({
        "apk": session.apk.meta.file_name,
        "sha256": session.apk.meta.sha256,
        "packageName": session.manifest_info.as_ref().map(|m| &m.package_name),
        "grade": session.audit.grade,
        "score": session.audit.score,
        "findingsCount": session.audit.findings.len(),
        "taintFlowsCount": session.taint_flows.len(),
        "decryptedStringsCount": session.decrypted_strings.len(),
        "cryptoHitsCount": session.crypto_hits.len(),
    });
    println!("{}", serde_json::to_string_pretty(&summary)?);
    Ok(())
}

fn cmd_bench(apk_path: &Path, iterations: usize) -> Result<(), Box<dyn std::error::Error>> {
    let raw_bytes = fs::read(apk_path)?;
    let file_name = apk_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("application.apk");
    let iterations = iterations.max(1);

    let t0 = Instant::now();
    let mut total_classes = 0usize;
    for _ in 0..iterations {
        let session = ArgonSession::from_apk_bytes(raw_bytes.clone(), file_name)?;
        let res_ref = session.resources.as_ref();
        let all_classes: Vec<&argondex_core::dex::DexClass> = session
            .dex_files
            .iter()
            .flat_map(|d| d.classes.iter())
            .collect();
        total_classes = all_classes.len();
        if all_classes.len() >= 32 {
            let _: Vec<_> = all_classes
                .par_iter()
                .map(|cls| decompile_class_to_java(cls, res_ref))
                .collect();
        } else {
            let _: Vec<_> = all_classes
                .iter()
                .map(|cls| decompile_class_to_java(cls, res_ref))
                .collect();
        }
    }
    let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
    println!("ArgonDEX Rust Benchmark ({} iterations)", iterations);
    println!("  APK:          {} ({} bytes, {} classes)", file_name, raw_bytes.len(), total_classes);
    println!("  Total time:   {:.2} ms", elapsed_ms);
    println!("  Avg per run:  {:.3} ms", elapsed_ms / (iterations as f64));
    Ok(())
}

fn guess_content_type(path: &Path) -> &'static str {
    match path.extension().and_then(|e| e.to_str()).unwrap_or("") {
        "html" => "text/html; charset=utf-8",
        "js" | "mjs" => "application/javascript; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "json" => "application/json; charset=utf-8",
        "wasm" => "application/wasm",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        _ => "application/octet-stream",
    }
}

fn cmd_serve(port: u16, root: &Path, coop_coep: bool) -> Result<(), Box<dyn std::error::Error>> {
    let addr = format!("127.0.0.1:{}", port);
    let server = tiny_http::Server::http(&addr)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e.to_string()))?;
    let root_canon = fs::canonicalize(root)?;
    println!("ArgonDEX Studio Rust Server listening on http://{}", addr);
    println!("  Root:      {}", root_canon.display());
    println!("  COOP/COEP: {}", if coop_coep { "enabled" } else { "disabled" });

    for req in server.incoming_requests() {
        let url_path = req.url().split('?').next().unwrap_or("/");
        let rel = if url_path == "/" { "index.html" } else { url_path.trim_start_matches('/') };
        let candidate = root_canon.join(rel);

        let Ok(canon) = fs::canonicalize(&candidate) else {
            let _ = req.respond(tiny_http::Response::from_string("404 Not Found").with_status_code(404));
            continue;
        };
        if !canon.starts_with(&root_canon) || !canon.is_file() {
            let _ = req.respond(tiny_http::Response::from_string("403 Forbidden").with_status_code(403));
            continue;
        }
        match fs::read(&canon) {
            Ok(data) => {
                let mut resp = tiny_http::Response::from_data(data);
                if let Ok(h) = tiny_http::Header::from_bytes("Content-Type", guess_content_type(&canon)) {
                    resp.add_header(h);
                }
                if coop_coep {
                    if let Ok(h) = tiny_http::Header::from_bytes("Cross-Origin-Opener-Policy", "same-origin") {
                        resp.add_header(h);
                    }
                    if let Ok(h) = tiny_http::Header::from_bytes("Cross-Origin-Embedder-Policy", "require-corp") {
                        resp.add_header(h);
                    }
                }
                let _ = req.respond(resp);
            }
            Err(_) => {
                let _ = req.respond(tiny_http::Response::from_string("500 Error").with_status_code(500));
            }
        }
    }
    Ok(())
}

fn main() {
    let cli = Cli::parse();
    let res = match cli.command {
        Commands::Decompile { apk, out } => cmd_decompile(&apk, &out),
        Commands::Audit { apk, sarif } => cmd_audit(&apk, sarif.as_deref()),
        Commands::Diff { base_apk, target_apk } => {
            let b_bytes = fs::read(&base_apk);
            let t_bytes = fs::read(&target_apk);
            match (b_bytes, t_bytes) {
                (Ok(bb), Ok(tb)) => {
                    let b_name = base_apk.file_name().and_then(|s| s.to_str()).unwrap_or("base.apk");
                    let t_name = target_apk.file_name().and_then(|s| s.to_str()).unwrap_or("target.apk");
                    match (ArgonSession::from_apk_bytes(bb, b_name), ArgonSession::from_apk_bytes(tb, t_name)) {
                        (Ok(bs), Ok(ts)) => {
                            let report = compute_apk_diff(&bs, &ts);
                            match serde_json::to_string_pretty(&report) {
                                Ok(json) => { println!("{}", json); Ok(()) }
                                Err(e) => Err(Box::new(e) as Box<dyn std::error::Error>),
                            }
                        }
                        (Err(e), _) | (_, Err(e)) => Err(Box::new(e) as Box<dyn std::error::Error>),
                    }
                }
                (Err(e), _) | (_, Err(e)) => Err(Box::new(e) as Box<dyn std::error::Error>),
            }
        }
        Commands::Bench { apk, iterations } => cmd_bench(&apk, iterations),
        Commands::Serve { port, root, coop_coep } => cmd_serve(port, &root, coop_coep),
    };
    if let Err(err) = res {
        eprintln!("Error: {}", err);
        std::process::exit(1);
    }
}
