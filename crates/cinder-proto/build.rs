fn main() {
    println!("cargo:rerun-if-changed=protos/rendezvous.proto");
    println!("cargo:rerun-if-changed=protos/message.proto");
    let mut config = prost_build::Config::new();
    config.bytes(["."]);
    if let Err(err) = config.compile_protos(
        &["protos/rendezvous.proto", "protos/message.proto"],
        &["protos"],
    ) {
        panic!("failed to compile protos: {err}");
    }
}
