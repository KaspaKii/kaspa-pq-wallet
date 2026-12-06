use std::collections::HashMap;

use risc0_build::{DockerOptionsBuilder, GuestOptionsBuilder};

fn main() {
    // The two vault guests build in RISC Zero's pinned Docker image, so their
    // image IDs are reproducible from source on any machine (docs/VERSIONS.md).
    // A local build follows whichever rzup Rust is the default and drifts with
    // it. The bench guests are not on the custody path and build locally.
    // The tag is pinned rather than left to risc0-build 3.0.5's default
    // (r0.1.88.0): the locked dependency set needs rustc >= 1.90, and 1.91.1
    // is the RISC Zero Rust the August guest was built with.
    let mut docker = DockerOptionsBuilder::default();
    docker.docker_container_tag("r0.1.91.1");
    // PQ_REPRO_NONCE forces a cold compile in the container (BuildKit would
    // otherwise reuse the cached layer), so a reproducibility check really
    // compiles from source. Nothing in the build reads it.
    println!("cargo:rerun-if-env-changed=PQ_REPRO_NONCE");
    if let Ok(nonce) = std::env::var("PQ_REPRO_NONCE") {
        docker.env(vec![("PQ_REPRO_NONCE".to_string(), nonce)]);
    }
    // F3: rerun on the guest sources. This directory is the Docker build
    // context and holds every guest crate, so a change to any guest, or to
    // the guest list in Cargo.toml, still rebuilds the guests.
    println!("cargo:rerun-if-changed=.");
    let docker = GuestOptionsBuilder::default()
        .use_docker(docker.build().unwrap())
        .build()
        .unwrap();
    risc0_build::embed_methods_with_options(HashMap::from([
        ("pq-wallet-guest", docker.clone()),
        ("pq-wallet-guest-v2", docker),
    ]));
    // risc0-build's own rerun path is the methods.rs it has just rewritten,
    // so cargo saw a change on every later build and re-ran every guest
    // build, which needs the container runtime even when nothing changed.
    // methods.rs follows from the sources watched above and the env vars
    // risc0-build already watches, so date it to the epoch: cargo then no
    // longer reads the rewrite as a change. When this script does re-run,
    // cargo still recompiles the methods crate, as it does after any re-run.
    // The bench guests' local rzup toolchain is not watched: touch a guest
    // source to force a rebuild after a toolchain change.
    let methods_rs = std::path::Path::new(&std::env::var("OUT_DIR").unwrap()).join("methods.rs");
    std::fs::File::options()
        .write(true)
        .open(&methods_rs)
        .and_then(|f| f.set_modified(std::time::SystemTime::UNIX_EPOCH))
        .expect("could not set the methods.rs mtime");
}
