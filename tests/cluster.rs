//! A connected node can read its own cluster, including record drill-down, only.

use std::collections::BTreeMap;

use audit::audit_read::Unread;
use audit::program_audit::ProgramAudit;
use file::temporary::Folder;
use xcore::{ExecutionPhase, Severity};
use xmip_core_audit_file::FileSink;

#[test]
fn a_cluster_query_never_returns_another_clusters_records_or_host_records() {
    let at = Folder::new("audit-cluster-query");
    let cluster = configure::fixture::test_cluster();
    let first = ProgramAudit::new("first-node", Some(FileSink::new(&*at)));
    first.locate(&cluster.node_scope(0));
    let second = ProgramAudit::new("other-node", Some(FileSink::new(&*at)));
    let elsewhere = format!("xmip:///{}/node/{}", cluster.other(), cluster.node(0).name);
    second.locate(&elsewhere);
    let host = ProgramAudit::new("outside-clusters", Some(FileSink::new(&*at)));
    for program in [&first, &second, &host] {
        program
            .record(
                "start",
                ExecutionPhase::Begin,
                Severity::Information,
                None,
                BTreeMap::new(),
            )
            .expect("recorded");
    }
    let read = first.read_cluster(&[]).expect("first cluster");
    assert_eq!(read.matched, 1);
    assert_eq!(read.records[0].program, "first-node");
    let foreign = second.read_cluster(&[]).expect("second cluster");
    let record = [("record".to_string(), foreign.records[0].audit_id.clone())];
    assert!(matches!(
        first.read_cluster(&record),
        Err(Unread::Refused(_))
    ));
    for location in [elsewhere, "xmip:///".to_string()] {
        let query = [("location".to_string(), location)];
        assert!(matches!(
            first.read_cluster(&query),
            Err(Unread::Refused(_))
        ));
    }
    assert!(matches!(host.read_cluster(&[]), Err(Unread::Refused(_))));
    assert_eq!(read.to_json()["records"][0]["program"], "first-node");
}
