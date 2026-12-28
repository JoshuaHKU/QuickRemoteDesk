//! Same generator and options as client/libs/hbb_common/build.rs, on the client's own file. The
//! server's copy of message.proto is behind and must not be used here.

fn main() {
    let dir = "../../../client/libs/hbb_common/protos";
    println!("cargo:rerun-if-changed={dir}/message.proto");
    let out = format!("{}/protos", std::env::var("OUT_DIR").unwrap());
    std::fs::create_dir_all(&out).unwrap();
    protobuf_codegen::Codegen::new()
        .pure()
        .out_dir(out)
        .inputs([format!("{dir}/message.proto")])
        .include(dir)
        .customize(protobuf_codegen::Customize::default().tokio_bytes(true))
        .run()
        .expect("message.proto");
}
