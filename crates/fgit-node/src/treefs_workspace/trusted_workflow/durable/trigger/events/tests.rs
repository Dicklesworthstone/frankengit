//! Real nodes and real runs. A killed watch is reproduced from the files of a
//! finished one: the records that a kill at that point leaves unwritten are
//! taken away again.
use super::super::reporting::Sources;
use super::*;
use crate::treefs_workspace::trusted_workflow::durable::tests::{
    Temp, workflow_node_with_extra_source,
};
use crate::treefs_workspace::trusted_workflow::durable::trigger::TrustedRefWorkflowPoll;
use fgit_types::GitHashAlgorithm;
use std::cell::Cell;
use std::collections::BTreeMap;

const FORMATS: [GitHashAlgorithm; 2] = [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256];
const QUICK: &str = "name: quick\non: push\njobs:\n  only:\n    runs-on: fgit-trusted-local\n    steps:\n      - run: printf done\n";
/// An execution owner file holds this header from its creation on. The result
/// is appended when the run has ended.
const OWNER_HEADER_BYTES: u64 = 168;

/// One node with one event of two workflows.
pub(in super::super) struct Watch {
    temp: Temp,
    pub(in super::super) config: crate::NodeConfig,
    pub(in super::super) node: OneNode,
    pub(in super::super) reference: RefName,
    pub(in super::super) parent: PathBuf,
    event: PathBuf,
    pub(in super::super) key: String,
}

impl Watch {
    /// Two workflows, `ci/second.yml` and then `ci/workflow.yml`, both run.
    pub(in super::super) fn finished(format: GitHashAlgorithm) -> Self {
        let temp = Temp::new();
        let (node, config, _) =
            workflow_node_with_extra_source(&temp, format, QUICK, Some((b"second.yml", QUICK)));
        let parent = temp.0.join("runs");
        fs::create_dir(&parent).unwrap();
        fs::set_permissions(&parent, std::os::unix::fs::PermissionsExt::from_mode(0o700)).unwrap();
        let mut watch = Self {
            temp,
            config,
            node,
            reference: RefName::try_new(b"refs/heads/main").unwrap(),
            parent,
            event: PathBuf::new(),
            key: String::new(),
        };
        let poll = watch.poll();
        assert_eq!(poll.state(), "dispatched", "{}", poll.to_json());
        assert!(poll.execution_settled(), "{}", poll.to_json());
        assert_eq!(poll.dispatch().unwrap().runs().len(), 2);
        watch.event = poll
            .dispatch()
            .unwrap()
            .run_directory
            .parent()
            .unwrap()
            .to_owned();
        watch.key = fs::read_to_string(watch.event.join("settled")).unwrap();
        watch
    }

    pub(in super::super) fn poll(&self) -> TrustedRefWorkflowPoll {
        self.node
            .runtime()
            .block_on(self.node.poll_trusted_ref_workflows_in(
                &self.node.command_request_context(None),
                &self.reference,
                b"ci",
                &self.parent,
                &[b"ci".to_vec()],
                Default::default(),
                None,
            ))
            .unwrap()
    }

    fn dispatch(&self) -> PathBuf {
        self.event.join(format!("dispatch-{}", &self.key[..32]))
    }

    /// The runs in execution order.
    fn children(&self) -> Vec<PathBuf> {
        let sources = Sources::read(&self.event, &self.scope(), &self.key).unwrap();
        sources
            .runs
            .iter()
            .map(|run| self.dispatch().join(format!("workflow-{}", hex(&run.run))))
            .collect()
    }

    fn scope(&self) -> [u8; 32] {
        reporting::scope(&self.node, &self.reference, b"ci")
    }

    /// What a kill during the second workflow leaves behind.
    pub(in super::super) fn cut_in_second(&self) {
        let second = self.children().remove(1);
        fs::File::options()
            .write(true)
            .open(second.join("execution.owner"))
            .unwrap()
            .set_len(OWNER_HEADER_BYTES)
            .unwrap();
        self.without_handoff();
    }

    fn without_handoff(&self) {
        fs::remove_file(self.event.join("check-sources")).unwrap();
        fs::remove_file(self.event.join("settled")).unwrap();
    }

    fn list(&self) -> WorkflowWatchEvents {
        self.node
            .workflow_watch_events(&self.parent, &|| true)
            .unwrap()
    }

    pub(in super::super) fn settle(
        &self,
    ) -> Result<WorkflowWatchSettlement, TrustedWorkflowFailure> {
        self.node
            .settle_workflow_watch_event(&self.parent, &self.key, &|| true)
    }

    fn only_state(&self) -> WorkflowWatchEventState {
        let events = self.list();
        assert_eq!(events.unfinished().len(), 1, "{}", events.to_json());
        assert_eq!(events.unfinished()[0].id(), self.key);
        events.unfinished()[0].state()
    }

    fn complete(&self) -> bool {
        reporting::verify_complete(
            &self.node,
            &self.reference,
            b"ci",
            &self.event,
            &self.scope(),
            &self.key,
            &|| true,
        )
        .unwrap()
    }

    pub(in super::super) fn finish(self) {
        self.node.shutdown().unwrap();
        drop(self.temp);
    }
}

fn files(root: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    let mut found = BTreeMap::new();
    let mut open = vec![root.to_path_buf()];
    while let Some(directory) = open.pop() {
        for entry in fs::read_dir(directory).unwrap() {
            let entry = entry.unwrap();
            if entry.file_type().unwrap().is_dir() {
                open.push(entry.path());
            } else {
                found.insert(entry.path(), fs::read(entry.path()).unwrap());
            }
        }
    }
    found
}

fn refused(result: Result<WorkflowWatchSettlement, TrustedWorkflowFailure>, text: &str) {
    match result {
        Err(error) => assert!(error.to_string().contains(text), "{error}"),
        Ok(settlement) => panic!("not refused: {}", settlement.to_json()),
    }
}

#[test]
fn a_run_cut_short_is_listed_and_settled_without_running_anything_again() {
    for format in FORMATS {
        let watch = Watch::finished(format);
        assert_eq!(watch.list().settled(), 1);
        assert!(watch.list().unfinished().is_empty());
        assert!(watch.complete());
        refused(watch.settle(), "already settled");

        watch.cut_in_second();
        assert_eq!(watch.poll().state(), "blocked_unresolved");
        assert_eq!(watch.only_state(), WorkflowWatchEventState::Blocked);
        let before = files(&watch.event);
        let settlement = watch.settle().unwrap();
        assert_eq!(
            settlement.result(),
            WorkflowWatchSettlementResult::NotSuccessful
        );
        assert_eq!(settlement.recorded_workflows(), 1);
        let json = settlement.to_json();
        for part in [
            "\"selected_workflows\":2",
            "\"scripts_started\":false",
            "\"ref\":\"refs/heads/main\"",
            "\"unfinished\":\"ci/workflow.yml: ",
        ] {
            assert!(json.contains(part), "{part}: {json}");
        }

        // Nothing that was there has changed, and three records were added.
        let mut after = files(&watch.event);
        for name in ["operator-settlement", "check-sources", "settled"] {
            assert!(after.remove(&watch.event.join(name)).is_some(), "{name}");
        }
        assert_eq!(before, after);

        let sources = Sources::read(&watch.event, &watch.scope(), &watch.key).unwrap();
        assert_eq!(sources.runs.len(), 1);
        let terminal = sources.terminal.unwrap();
        assert_eq!((terminal.selected, terminal.reason), (2, 3));
        // It lets later events start, and never passes for a complete result.
        assert!(!watch.complete());
        assert_eq!(watch.list().settled(), 1);
        assert_eq!(watch.poll().state(), "previously_settled");
        refused(watch.settle(), "already settled");
        watch.finish();
    }
}

#[test]
fn a_settlement_cut_short_after_any_write_is_finished_by_the_next_start_or_call() {
    for format in FORMATS {
        let watch = Watch::finished(format);
        watch.cut_in_second();
        watch.settle().unwrap();
        let sources = fs::read(watch.event.join("check-sources")).unwrap();
        let whole = files(&watch.event);
        let recover = || {
            reporting::recover_settlement(
                &watch.node,
                &watch.reference,
                b"ci",
                &watch.event,
                &watch.scope(),
                &watch.key,
                &|| true,
            )
            .unwrap()
        };
        // Stopped before the last mark, then before the handoff as well.
        fs::remove_file(watch.event.join("settled")).unwrap();
        assert_eq!(watch.only_state(), WorkflowWatchEventState::Recorded);
        assert!(recover());
        assert_eq!(files(&watch.event), whole);
        watch.without_handoff();
        assert_eq!(watch.only_state(), WorkflowWatchEventState::Recorded);
        assert!(recover());
        assert_eq!(files(&watch.event), whole);
        watch.without_handoff();
        let again = watch.settle().unwrap();
        assert_eq!(again.recorded_workflows(), 1);
        assert_eq!(files(&watch.event), whole);

        // A power cut can leave a file with only a part of its bytes. The part
        // stays beside the whole file.
        fs::write(watch.event.join("check-sources"), &sources[..40]).unwrap();
        fs::write(watch.event.join("settled"), b"").unwrap();
        assert!(recover());
        let mut repaired = files(&watch.event);
        assert_eq!(
            repaired.remove(&watch.event.join("check-sources.set-aside")),
            Some(sources[..40].to_vec())
        );
        assert_eq!(
            repaired.remove(&watch.event.join("settled.set-aside")),
            Some(Vec::new())
        );
        assert_eq!(repaired, whole);
        watch.finish();
    }
}

#[test]
fn every_earlier_point_of_a_kill_settles_without_a_result() {
    for format in FORMATS {
        // The plan was stored, and no workflow had started.
        let watch = Watch::finished(format);
        let children = watch.children();
        watch.without_handoff();
        for child in &children {
            fs::remove_dir_all(child).unwrap();
        }
        let settlement = watch.settle().unwrap();
        assert_eq!(settlement.recorded_workflows(), 0);
        assert!(settlement.to_json().contains("\"selected_workflows\":2"));
        assert!(settlement.to_json().contains("was not started"));
        assert!(!watch.complete());
        assert_eq!(watch.poll().state(), "previously_settled");
        watch.finish();

        // Not even the plan was stored.
        let watch = Watch::finished(format);
        watch.without_handoff();
        fs::remove_dir_all(watch.dispatch()).unwrap();
        assert_eq!(watch.only_state(), WorkflowWatchEventState::Blocked);
        let settlement = watch.settle().unwrap();
        assert_eq!(settlement.recorded_workflows(), 0);
        assert!(settlement.to_json().contains("\"selected_workflows\":0"));
        assert!(!watch.complete());
        assert_eq!(watch.poll().state(), "previously_settled");
        watch.finish();

        // Only the folder was made. The event is still new.
        for record in [None, Some(b"{\"profile\":".as_slice())] {
            let watch = Watch::finished(format);
            fs::remove_dir_all(&watch.event).unwrap();
            fs::create_dir(&watch.event).unwrap();
            fs::set_permissions(
                &watch.event,
                std::os::unix::fs::PermissionsExt::from_mode(0o700),
            )
            .unwrap();
            if let Some(record) = record {
                fs::write(watch.event.join("event.json"), record).unwrap();
            }
            assert_eq!(watch.poll().state(), "blocked_unresolved");
            assert_eq!(watch.only_state(), WorkflowWatchEventState::Blocked);
            let settlement = watch.settle().unwrap();
            assert_eq!(
                settlement.result(),
                WorkflowWatchSettlementResult::NeverStarted
            );
            let aside = watch.parent.join(format!("unstarted-{}", watch.key));
            assert_eq!(files(&aside).len(), usize::from(record.is_some()));
            let poll = watch.poll();
            assert_eq!(poll.state(), "dispatched");
            assert!(poll.execution_settled());
            assert!(watch.complete());
            watch.finish();
        }
    }
}

#[test]
fn a_complete_stored_result_is_taken_over_unchanged() {
    for format in FORMATS {
        let watch = Watch::finished(format);
        let whole = files(&watch.event);
        fs::remove_file(watch.event.join("settled")).unwrap();
        assert_eq!(watch.only_state(), WorkflowWatchEventState::Recorded);
        let settlement = watch.settle().unwrap();
        assert_eq!(
            settlement.result(),
            WorkflowWatchSettlementResult::AlreadyRecorded
        );
        assert_eq!(files(&watch.event), whole);
        assert!(watch.complete());
        watch.finish();
    }
}

#[test]
fn altered_evidence_never_becomes_a_result() {
    for format in FORMATS {
        // One byte of the first workflow's stored result differs.
        let watch = Watch::finished(format);
        let first = watch.children().remove(0).join("execution.owner");
        watch.without_handoff();
        let mut bytes = fs::read(&first).unwrap();
        let last = bytes.len() - 1;
        bytes[last] ^= 1;
        fs::write(&first, &bytes).unwrap();
        let settlement = watch.settle().unwrap();
        assert_eq!(settlement.recorded_workflows(), 0);
        assert!(
            settlement
                .to_json()
                .contains("\"unfinished\":\"ci/second.yml: ")
        );
        watch.finish();

        // An operator's record that was changed afterwards is refused.
        let watch = Watch::finished(format);
        watch.cut_in_second();
        watch.settle().unwrap();
        watch.without_handoff();
        let record = watch.event.join("operator-settlement");
        let text = fs::read_to_string(&record).unwrap();
        let other = "0".repeat(64);
        for (from, to, answer) in [
            (
                "\"recorded_workflows\":1",
                "\"recorded_workflows\":2",
                "operator settlement",
            ),
            (
                "\"selected_workflows\":2",
                "\"selected_workflows\":1",
                "operator settlement",
            ),
            (
                "\"succeeded\":false",
                "\"succeeded\":true",
                "operator settlement",
            ),
            (watch.key.as_str(), other.as_str(), "binding differs"),
        ] {
            let changed = text.replace(from, to);
            assert_ne!(text, changed, "{from}");
            fs::write(&record, changed).unwrap();
            refused(watch.settle(), answer);
            assert!(!watch.event.join("settled").exists(), "{from}");
        }
        fs::write(&record, text).unwrap();
        watch.settle().unwrap();
        watch.finish();
    }
}

#[test]
fn a_folder_in_use_or_of_another_repository_is_left_alone() {
    let watch = Watch::finished(GitHashAlgorithm::Sha1);
    watch.cut_in_second();
    let before = files(&watch.parent);
    let root = watch.event.parent().unwrap().to_owned();
    let owner = Owner::open(&root).unwrap();
    assert_eq!(watch.only_state(), WorkflowWatchEventState::InUse);
    let asked = Cell::new(0);
    let stopped = watch
        .node
        .settle_workflow_watch_event(&watch.parent, &watch.key, &|| {
            asked.set(asked.get() + 1);
            asked.get() < 5
        });
    assert!(matches!(
        stopped,
        Err(TrustedWorkflowFailure::WatchRecoveryStopped)
    ));
    assert_eq!(files(&watch.parent), before);
    drop(owner);
    assert_eq!(watch.only_state(), WorkflowWatchEventState::Blocked);

    // A server tries again every few seconds and holds the folder for a moment
    // each time. That must not hide that the event waits for the operator.
    let owner = Owner::open(&root).unwrap();
    std::thread::scope(|scope| {
        scope.spawn(move || {
            std::thread::sleep(Duration::from_millis(200));
            drop(owner);
        });
        assert_eq!(watch.only_state(), WorkflowWatchEventState::Blocked);
    });

    for name in ["", "event", &"g".repeat(64), &"A".repeat(64)] {
        refused(
            watch
                .node
                .settle_workflow_watch_event(&watch.parent, name, &|| true),
            "64 lowercase hexadecimal",
        );
    }
    refused(
        watch
            .node
            .settle_workflow_watch_event(&watch.parent, &"0".repeat(64), &|| true),
        "no workflow event",
    );

    let record = watch.event.join("event.json");
    let text = fs::read_to_string(&record).unwrap();
    let tenant = format!("\"tenant_id\":\"{}\"", watch.node.tenant_id());
    let changed = text.replace(&tenant, &format!("\"tenant_id\":\"{}\"", "7".repeat(32)));
    assert_ne!(text, changed);
    fs::write(&record, changed).unwrap();
    let events = watch.list();
    assert!(events.unfinished().is_empty(), "{}", events.to_json());
    assert!(events.to_json().contains("\"other_repositories\":1"));
    refused(watch.settle(), "belongs to another repository");
    fs::write(&record, text).unwrap();
    watch.settle().unwrap();
    watch.finish();
}
