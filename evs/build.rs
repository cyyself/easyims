//! Compiles 3GPP's EVS reference code (TS 26.442, the fixed-point "BASOP" C code), with easyims's
//! glue in shim/. The 3GPP code isn't part of easyims: evs/fetch.sh downloads it into evs/3gpp,
//! or EVS_SRC points at the c-code folder of a copy of your own.

use std::path::{Path, PathBuf};

const DIRS: [&str; 5] = ["basic_math", "basic_op", "lib_com", "lib_enc", "lib_dec"];
/// The two test programs, each with a main().
const PROGRAMS: [&str; 2] = ["encoder.c", "decoder.c"];

fn main() {
    println!("cargo:rerun-if-env-changed=EVS_SRC");
    println!("cargo::rustc-check-cfg=cfg(evs_code)");
    println!("cargo:rerun-if-changed=shim");
    // EVS_SRC, or where evs/fetch.sh puts it
    let fetched = Path::new(env!("CARGO_MANIFEST_DIR")).join("3gpp/c-code");
    let src = match std::env::var_os("EVS_SRC") {
        Some(s) => PathBuf::from(s),
        None if fetched.is_dir() => {
            println!("cargo:rerun-if-changed={}", fetched.display());
            fetched
        }
        None => {
            // look again when evs/3gpp appears: this folder changes then (3gpp's own times,
            // from the zip, may be older than this run)
            println!("cargo:rerun-if-changed={}", env!("CARGO_MANIFEST_DIR"));
            // an empty crate, which fails to build unless it's built for its own sake (lib.rs)
            println!(
                "cargo:warning=EVS needs 3GPP's reference code, which easyims doesn't include. Run evs/fetch.sh \
                 to download it into evs/3gpp, or set EVS_SRC to the c-code folder of TS 26.442 from \
                 https://www.3gpp.org/ftp/Specs/archive/26_series/26.442/"
            );
            return;
        }
    };
    for d in DIRS {
        if !src.join(d).is_dir() {
            panic!("\n\nEVS_SRC ({}) has no {d} folder: point it at the c-code folder of TS 26.442\n\n", src.display());
        }
    }
    let mut b = cc::Build::new();
    for d in DIRS {
        let dir = src.join(d);
        b.include(&dir);
        for f in c_files(&dir) {
            if !PROGRAMS.contains(&f.file_name().unwrap().to_str().unwrap()) {
                b.file(f);
            }
        }
    }
    b.file("shim/enc.c").file("shim/dec.c");
    // as the reference Makefile builds a release; the code is old ANSI C, so its warnings are noise
    b.define("RELEASE", None).warnings(false).flag_if_supported("-w").opt_level(2);
    b.compile("evs");
    println!("cargo:rustc-cfg=evs_code");
}

fn c_files(dir: &Path) -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = std::fs::read_dir(dir)
        .unwrap_or_else(|e| panic!("{}: {e}", dir.display()))
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|x| x == "c"))
        .collect();
    v.sort();
    v
}
