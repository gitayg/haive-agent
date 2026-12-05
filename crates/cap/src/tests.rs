use super::op_for;

#[test]
fn shell_free_file_reads_are_the_download_op() {
    for p in ["/download", "/list", "/file-status", "/stat", "/hash"] {
        assert_eq!(op_for(p, None), Some(("download", String::new())), "{p}");
    }
    assert_eq!(op_for("/statx", None), None);
    assert_eq!(op_for("/hashes", None), None);
}

#[test]
fn chunked_transfer_ops_match_the_agent_routes() {
    for p in ["/xfer-start", "/xfer-part", "xfer-part"] {
        assert_eq!(op_for(p, None), Some(("upload", String::new())), "{p}");
    }
    assert_eq!(op_for("/xfer-status", None), Some(("download", String::new())));
    assert_eq!(op_for("/xfer-part?xfer=xf_0&i=0", None), None, "the agent must pass the path without its query");
}
