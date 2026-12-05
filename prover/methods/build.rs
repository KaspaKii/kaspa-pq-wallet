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
    let docker = GuestOptionsBuilder::default()
        .use_docker(docker.build().unwrap())
        .build()
        .unwrap();
    risc0_build::embed_methods_with_options(HashMap::from([
        ("pq-wallet-guest", docker.clone()),
        ("pq-wallet-guest-v2", docker),
    ]));
}
