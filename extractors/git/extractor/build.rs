fn main() -> Result<(), Box<dyn std::error::Error>> {
    let schemas_root = std::path::PathBuf::from("../../../schemas");
    let proto_dir = schemas_root.join("biased_nonces/v1");
    let protos = [
        proto_dir.join("ingest.proto"),
        proto_dir.join("types.proto"),
    ];

    tonic_build::configure()
        .build_server(false)
        .build_client(true)
        .compile_protos(&protos, &[schemas_root])?;

    println!("cargo:rerun-if-changed=../../../schemas/biased_nonces/v1/ingest.proto");
    println!("cargo:rerun-if-changed=../../../schemas/biased_nonces/v1/types.proto");
    Ok(())
}
