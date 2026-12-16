import json
import multiprocessing
import uuid
from concurrent.futures import ProcessPoolExecutor, ThreadPoolExecutor
from threading import Barrier

import pytest

from acquisition_journal import (
    AcquisitionJournal,
    _calculate_event_hash,
    _derive_operation_state,
    _validate_event,
    _validate_event_metadata,
)
from exceptions import AcquisitionJournalError


def event(
    name,
    decision="RESUME",
    review_reference="REVIEW-001",
    stage="COPY_SOURCE",
    integrity_result="MATCH",
):
    metadata_by_type = {
        "STARTED": {
            "source_filename": "security.log",
            "manifest_hash": "a" * 64,
        },
        "STAGE_STARTED": {
            "stage": stage,
        },
        "STAGE_COMPLETED": {
            "stage": stage,
            "result": "SUCCESS",
        },
        "FAILURE_RECORDED": {
            "stage": stage,
            "error_type": "OSError",
            "error_code": "IO_ERROR",
        },
        "INTERRUPTED": {
            "stage": stage,
            "reason_code": "PROCESS_INTERRUPTED",
        },
        "RESUMED": {
            "review_reference": review_reference,
        },
        "COMPLETED": {
            "evidence_id": "EVD-TEST",
        },
        "QUARANTINED": {
            "evidence_id": "EVD-TEST",
            "quarantine_id": "QRT-TEST",
        },
        "RECONCILIATION_REQUIRED": {
            "stage": stage,
            "reason_code": "MANUAL_REVIEW",
        },
        "RECOVERY_REVIEWED": {
            "review_reference": review_reference,
            "decision": decision,
        },
        "INTEGRITY_VERIFIED": {
            "original_sha256": "a" * 64,
            "stored_sha256": (
                "a" * 64
                if integrity_result == "MATCH"
                else "b" * 64
            ),
            "result": integrity_result,
        },
    }

    return {
        "event_type": name,
        "metadata": metadata_by_type.get(name, {}),
    }




def make_journal_event(
    sequence,
    operation_id,
    event_type,
    metadata,
    previous_hash,
    event_id=None,
):
    event_data = {
        "schema_version": 1,
        "sequence": sequence,
        "event_id": event_id or str(uuid.uuid4()),
        "operation_id": operation_id,
        "event_type": event_type,
        "timestamp": "2026-12-07T00:00:00+00:00",
        "actor": "tester",
        "metadata": metadata,
        "previous_hash": previous_hash,
        "event_hash": "",
    }

    event_data["event_hash"] = _calculate_event_hash(event_data)

    return event_data


def write_journal_fixture(journal, events, checkpoint=True):
    journal.journal_path.write_text(
        "".join(
            json.dumps(item) + "\n"
            for item in events
        ),
        encoding="utf-8",
    )

    if checkpoint and events:
        final_event = events[-1]

        journal.checkpoint_path.write_text(
            json.dumps({
                "schema_version": 1,
                "sequence": final_event["sequence"],
                "event_hash": final_event["event_hash"],
            }),
            encoding="utf-8",
        )


def make_started_event():
    return make_journal_event(
        sequence=1,
        operation_id="22222222-2222-4222-8222-222222222222",
        event_type="STARTED",
        metadata={
            "source_filename": "sample.log",
            "manifest_hash": "a" * 64,
        },
        previous_hash="0" * 64,
        event_id="11111111-1111-4111-8111-111111111111",
    )


def create_journal(tmp_path):
    acquisition_path = tmp_path / "acquisition"
    acquisition_path.mkdir(parents=True, exist_ok=True)
    return AcquisitionJournal(tmp_path)


def _append_started_event_in_process(
    vault_path,
    operation_id,
    start_barrier,
):
    """Append one STARTED event after process synchronization."""

    journal = AcquisitionJournal(vault_path)

    start_barrier.wait(timeout=30)

    event_data = journal.append_event(
        operation_id=operation_id,
        event_type="STARTED",
        actor="process-worker",
        metadata={
            "source_filename": f"process-{operation_id[:8]}.log",
            "manifest_hash": "a" * 64,
        },
    )

    return event_data["operation_id"]


def _assert_concurrent_journal_integrity(
    journal,
    expected_operation_ids,
):
    """Verify all concurrent writes and persisted journal integrity."""

    with journal._locked():
        events = journal._load_verified_events()

    assert len(events) == len(expected_operation_ids)

    operation_ids = {
        event["operation_id"]
        for event in events
    }

    event_ids = {
        event["event_id"]
        for event in events
    }

    assert operation_ids == set(expected_operation_ids)
    assert len(event_ids) == len(events)

    assert [
        event["sequence"]
        for event in events
    ] == list(range(1, len(events) + 1))

    for index, event_data in enumerate(events):
        expected_previous_hash = (
            "0" * 64
            if index == 0
            else events[index - 1]["event_hash"]
        )

        assert (
            event_data["previous_hash"]
            == expected_previous_hash
        )

    checkpoint = json.loads(
        journal.checkpoint_path.read_text(encoding="utf-8")
    )

    assert checkpoint == {
        "schema_version": 1,
        "sequence": events[-1]["sequence"],
        "event_hash": events[-1]["event_hash"],
    }


def test_concurrent_journal_writes_from_threads(tmp_path):
    # Prepare the shared vault before starting worker threads.
    create_journal(tmp_path)
    writer_count = 8
    operation_ids = [
        str(uuid.uuid4())
        for _ in range(writer_count)
    ]

    start_barrier = Barrier(writer_count)

    def append_event_from_thread(operation_id):
        journal = AcquisitionJournal(tmp_path)

        start_barrier.wait(timeout=10)

        event_data = journal.append_event(
            operation_id=operation_id,
            event_type="STARTED",
            actor="thread-worker",
            metadata={
                "source_filename": f"thread-{operation_id[:8]}.log",
                "manifest_hash": "a" * 64,
            },
        )

        return event_data["operation_id"]

    with ThreadPoolExecutor(
        max_workers=writer_count
    ) as executor:
        results = list(
            executor.map(
                append_event_from_thread,
                operation_ids,
                timeout=30,
            )
        )

    assert set(results) == set(operation_ids)

    journal = AcquisitionJournal(tmp_path)

    _assert_concurrent_journal_integrity(
        journal,
        operation_ids,
    )


def test_concurrent_journal_writes_from_processes(tmp_path):
    # Prepare the shared vault before spawning worker processes.
    create_journal(tmp_path)

    writer_count = 4
    operation_ids = [
        str(uuid.uuid4())
        for _ in range(writer_count)
    ]

    context = multiprocessing.get_context("spawn")

    with context.Manager() as manager:
        start_barrier = manager.Barrier(writer_count)

        with ProcessPoolExecutor(
            max_workers=writer_count,
            mp_context=context,
        ) as executor:
            results = list(
                executor.map(
                    _append_started_event_in_process,
                    [str(tmp_path)] * writer_count,
                    operation_ids,
                    [start_barrier] * writer_count,
                    timeout=60,
                )
            )

    assert set(results) == set(operation_ids)

    journal = AcquisitionJournal(tmp_path)

    _assert_concurrent_journal_integrity(
        journal,
        operation_ids,
    )




# ---------------------------------------------------------------------
# Operation state derivation
# ---------------------------------------------------------------------

@pytest.mark.parametrize(
    ("events", "expected"),
    [
        (
            [
                event("STARTED"),
                event("STAGE_STARTED"),
                event("STAGE_COMPLETED"),
            ],
            "IN_PROGRESS",
        ),
        (
            [
                event("STARTED"),
                event("INTERRUPTED"),
                event("RECOVERY_REVIEWED", "RESUME"),
                event("RESUMED"),
            ],
            "IN_PROGRESS",
        ),
        (
            [
                event("STARTED"),
                event("INTERRUPTED"),
                event("RECONCILIATION_REQUIRED"),
            ],
            "RECONCILIATION_REQUIRED",
        ),
        (
            [
                event("STARTED"),
                event("COMPLETED"),
            ],
            "COMPLETED",
        ),
        (
            [
                event("STARTED"),
                event("QUARANTINED"),
            ],
            "QUARANTINED",
        ),
        (
            [
                event("STARTED"),
                event("INTERRUPTED"),
                event("RECOVERY_REVIEWED", "KEEP_BLOCKED"),
            ],
            "INTERRUPTED",
        ),
    ],
)
def test_derive_operation_state_accepts_valid_sequences(
    events,
    expected,
):
    assert _derive_operation_state(events) == expected


@pytest.mark.parametrize(
    "events",
    [
        [event("STAGE_STARTED")],
        [event("STARTED"), event("UNKNOWN_EVENT")],
        [
            event("STARTED"),
            event("INTERRUPTED"),
            event("STAGE_STARTED"),
        ],
        [event("STARTED"), event("RESUMED")],
        [
            event("STARTED"),
            event("COMPLETED"),
            event("RESUMED"),
        ],
        [
            event("STARTED"),
            event("QUARANTINED"),
            event("RECOVERY_REVIEWED"),
        ],
        [
            event("STARTED"),
            event("INTERRUPTED"),
            event("INTERRUPTED"),
        ],
        [
            event("STARTED"),
            event("INTERRUPTED"),
            event("RESUMED"),
        ],
        [
            event("STARTED"),
            event("INTERRUPTED"),
            event("RECOVERY_REVIEWED", "KEEP_BLOCKED"),
            event("RESUMED"),
        ],
        [
            event("STARTED"),
            event("INTERRUPTED"),
            event("RECOVERY_REVIEWED", "RESUME"),
            event("STAGE_STARTED"),
        ],
    ],
)
def test_derive_operation_state_rejects_invalid_sequences(events):
    with pytest.raises(AcquisitionJournalError):
        _derive_operation_state(events)


def test_derive_operation_state_rejects_non_dictionary_event():
    with pytest.raises(
        AcquisitionJournalError,
        match="dictionaries",
    ):
        _derive_operation_state([
            event("STARTED"),
            None,
        ])


def test_stage_cannot_complete_before_start():
    events = [
        event("STARTED"),
        event("STAGE_COMPLETED"),
    ]

    with pytest.raises(
        AcquisitionJournalError,
        match="before it starts",
    ):
        _derive_operation_state(events)


def test_stage_cannot_start_while_another_is_active():
    events = [
        event("STARTED"),
        event("STAGE_STARTED"),
        event("STAGE_STARTED"),
    ]

    with pytest.raises(
        AcquisitionJournalError,
        match="another stage is active",
    ):
        _derive_operation_state(events)


def test_stage_completion_must_match_active_stage():
    events = [
        event("STARTED"),
        event("STAGE_STARTED"),
        {
            "event_type": "STAGE_COMPLETED",
            "metadata": {
                "stage": "VERIFY_SOURCE",
                "result": "SUCCESS",
            },
        },
    ]

    with pytest.raises(
        AcquisitionJournalError,
        match="does not match the active stage",
    ):
        _derive_operation_state(events)


@pytest.mark.parametrize(
    "terminal_event",
    ["COMPLETED", "QUARANTINED"],
)
def test_terminal_event_rejected_while_stage_active(terminal_event):
    events = [
        event("STARTED"),
        event("STAGE_STARTED"),
        event(terminal_event),
    ]

    with pytest.raises(
        AcquisitionJournalError,
        match="while a stage is active",
    ):
        _derive_operation_state(events)


# ---------------------------------------------------------------------
# Integrity verification state transitions
# ---------------------------------------------------------------------

def test_integrity_match_allows_successful_completion():
    events = [
        event("STARTED"),
        event("STAGE_STARTED", stage="INTEGRITY_CHECK"),
        event("INTEGRITY_VERIFIED", integrity_result="MATCH"),
        event("STAGE_COMPLETED", stage="INTEGRITY_CHECK"),
        event("COMPLETED"),
    ]

    assert _derive_operation_state(events) == "COMPLETED"

def test_integrity_verification_can_repeat_after_resume():
    events = [
        event("STARTED"),
        event("STAGE_STARTED", stage="INTEGRITY_CHECK"),
        event("INTEGRITY_VERIFIED", integrity_result="MATCH"),
        event("INTERRUPTED", stage="INTEGRITY_CHECK"),
        event(
            "RECOVERY_REVIEWED",
            decision="RESUME",
            review_reference="REVIEW-001",
        ),
        event(
            "RESUMED",
            review_reference="REVIEW-001",
        ),
        event("INTEGRITY_VERIFIED", integrity_result="MATCH"),
        event("STAGE_COMPLETED", stage="INTEGRITY_CHECK"),
        event("COMPLETED"),
    ]

    assert _derive_operation_state(events) == "COMPLETED"


def test_integrity_mismatch_can_be_rechecked_after_resume():
    events = [
        event("STARTED"),
        event("STAGE_STARTED", stage="INTEGRITY_CHECK"),
        event("INTEGRITY_VERIFIED", integrity_result="MISMATCH"),
        event("INTERRUPTED", stage="INTEGRITY_CHECK"),
        event(
            "RECOVERY_REVIEWED",
            decision="RESUME",
            review_reference="REVIEW-001",
        ),
        event(
            "RESUMED",
            review_reference="REVIEW-001",
        ),
        event("INTEGRITY_VERIFIED", integrity_result="MATCH"),
        event("STAGE_COMPLETED", stage="INTEGRITY_CHECK"),
        event("COMPLETED"),
    ]

    assert _derive_operation_state(events) == "COMPLETED"

def test_integrity_stage_cannot_complete_without_verification():
    events = [
        event("STARTED"),
        event("STAGE_STARTED", stage="INTEGRITY_CHECK"),
        event("STAGE_COMPLETED", stage="INTEGRITY_CHECK"),
    ]

    with pytest.raises(
        AcquisitionJournalError,
        match="INTEGRITY_VERIFIED",
    ):
        _derive_operation_state(events)


def test_integrity_verification_requires_integrity_stage():
    events = [
        event("STARTED"),
        event("INTEGRITY_VERIFIED"),
    ]

    with pytest.raises(
        AcquisitionJournalError,
        match="INTEGRITY_CHECK",
    ):
        _derive_operation_state(events)


def test_integrity_verification_rejects_wrong_active_stage():
    events = [
        event("STARTED"),
        event("STAGE_STARTED", stage="COPY_SOURCE"),
        event("INTEGRITY_VERIFIED"),
    ]

    with pytest.raises(
        AcquisitionJournalError,
        match="INTEGRITY_CHECK",
    ):
        _derive_operation_state(events)


def test_integrity_verification_cannot_be_recorded_twice():
    events = [
        event("STARTED"),
        event("STAGE_STARTED", stage="INTEGRITY_CHECK"),
        event("INTEGRITY_VERIFIED"),
        event("INTEGRITY_VERIFIED"),
    ]

    with pytest.raises(
        AcquisitionJournalError,
        match="more than once",
    ):
        _derive_operation_state(events)


def test_integrity_mismatch_cannot_complete_successfully():
    events = [
        event("STARTED"),
        event("STAGE_STARTED", stage="INTEGRITY_CHECK"),
        event("INTEGRITY_VERIFIED", integrity_result="MISMATCH"),
        event("STAGE_COMPLETED", stage="INTEGRITY_CHECK"),
        event("COMPLETED"),
    ]

    with pytest.raises(
        AcquisitionJournalError,
        match="integrity mismatch",
    ):
        _derive_operation_state(events)


def test_integrity_mismatch_allows_quarantine():
    events = [
        event("STARTED"),
        event("STAGE_STARTED", stage="INTEGRITY_CHECK"),
        event("INTEGRITY_VERIFIED", integrity_result="MISMATCH"),
        event("STAGE_COMPLETED", stage="INTEGRITY_CHECK"),
        event("QUARANTINED"),
    ]

    assert _derive_operation_state(events) == "QUARANTINED"


def test_active_stage_survives_interruption_and_resume():
    events = [
        event("STARTED"),
        event("STAGE_STARTED"),
        event("INTERRUPTED"),
        event("RECOVERY_REVIEWED", "RESUME"),
        event("RESUMED"),
        event("STAGE_COMPLETED"),
    ]

    assert _derive_operation_state(events) == "IN_PROGRESS"


def test_active_stage_survives_reconciliation_and_resume():
    events = [
        event("STARTED"),
        event("STAGE_STARTED"),
        event("RECONCILIATION_REQUIRED"),
        event("RECOVERY_REVIEWED", "RESUME"),
        event("RESUMED"),
        event("STAGE_COMPLETED"),
    ]

    assert _derive_operation_state(events) == "IN_PROGRESS"


@pytest.mark.parametrize(
    ("initial_event", "resume_reference"),
    [
        (event("INTERRUPTED"), "REVIEW-999"),
        (event("RECONCILIATION_REQUIRED"), "REVIEW-999"),
    ],
)
def test_resume_requires_matching_recovery_review_reference(
    initial_event,
    resume_reference,
):
    events = [
        event("STARTED"),
        initial_event,
        event("RECOVERY_REVIEWED", "RESUME", "REVIEW-001"),
        event("RESUMED", review_reference=resume_reference),
    ]

    with pytest.raises(
        AcquisitionJournalError,
        match="does not reference",
    ):
        _derive_operation_state(events)


def test_resume_accepts_matching_recovery_review_reference():
    events = [
        event("STARTED"),
        event("INTERRUPTED"),
        event("RECOVERY_REVIEWED", "RESUME", "REVIEW-002"),
        event("RESUMED", review_reference="REVIEW-002"),
    ]

    assert _derive_operation_state(events) == "IN_PROGRESS"


def test_resume_uses_latest_authorising_recovery_review():
    events = [
        event("STARTED"),
        event("INTERRUPTED"),
        event("RECOVERY_REVIEWED", "KEEP_BLOCKED", "REVIEW-001"),
        event("RECOVERY_REVIEWED", "RESUME", "REVIEW-002"),
        event("RESUMED", review_reference="REVIEW-002"),
    ]

    assert _derive_operation_state(events) == "IN_PROGRESS"


@pytest.mark.parametrize(
    ("initial_state", "decision", "expected_state"),
    [
        ("INTERRUPTED", "RESUME", "IN_PROGRESS"),
        ("INTERRUPTED", "KEEP_BLOCKED", "INTERRUPTED"),
        ("INTERRUPTED", "RECONCILE", "RECONCILIATION_REQUIRED"),
        ("RECONCILIATION_REQUIRED", "RESUME", "IN_PROGRESS"),
        (
            "RECONCILIATION_REQUIRED",
            "KEEP_BLOCKED",
            "RECONCILIATION_REQUIRED",
        ),
        (
            "RECONCILIATION_REQUIRED",
            "RECONCILE",
            "RECONCILIATION_REQUIRED",
        ),
    ],
)
def test_recovery_decisions_control_operation_state(
    initial_state,
    decision,
    expected_state,
):
    events = [event("STARTED")]

    if initial_state == "INTERRUPTED":
        events.append(event("INTERRUPTED"))
    else:
        events.append(event("RECONCILIATION_REQUIRED"))

    events.append(event("RECOVERY_REVIEWED", decision))

    if decision == "RESUME":
        events.append(event("RESUMED"))

    assert _derive_operation_state(events) == expected_state


@pytest.mark.parametrize(
    "decision",
    ["KEEP_BLOCKED", "RECONCILE"],
)
def test_recovery_decision_without_resume_rejects_resumed_event(decision):
    events = [
        event("STARTED"),
        event("INTERRUPTED"),
        event("RECOVERY_REVIEWED", decision),
        event("RESUMED"),
    ]

    with pytest.raises(AcquisitionJournalError):
        _derive_operation_state(events)


def test_repeated_recovery_reviews_preserve_blocked_state():
    events = [
        event("STARTED"),
        event("INTERRUPTED"),
        event("RECOVERY_REVIEWED", "KEEP_BLOCKED"),
        event("RECOVERY_REVIEWED", "RECONCILE"),
        event("RECOVERY_REVIEWED", "KEEP_BLOCKED"),
    ]

    assert _derive_operation_state(events) == "RECONCILIATION_REQUIRED"


def test_reconciliation_can_be_reviewed_repeatedly_before_resume():
    events = [
        event("STARTED"),
        event("RECONCILIATION_REQUIRED"),
        event("RECOVERY_REVIEWED", "KEEP_BLOCKED"),
        event("RECOVERY_REVIEWED", "RECONCILE"),
        event("RECOVERY_REVIEWED", "RESUME"),
        event("RESUMED"),
    ]

    assert _derive_operation_state(events) == "IN_PROGRESS"


@pytest.mark.parametrize(
    "blocked_event",
    [
        event("STAGE_STARTED"),
        event("COMPLETED"),
        event("QUARANTINED"),
    ],
)
def test_keep_blocked_prevents_operation_progress(blocked_event):
    events = [
        event("STARTED"),
        event("INTERRUPTED"),
        event("RECOVERY_REVIEWED", "KEEP_BLOCKED"),
        blocked_event,
    ]

    with pytest.raises(AcquisitionJournalError):
        _derive_operation_state(events)


@pytest.mark.parametrize(
    "decision",
    ["KEEP_BLOCKED", "RECONCILE"],
)
def test_reconciliation_required_remains_blocked_without_resume(decision):
    events = [
        event("STARTED"),
        event("RECONCILIATION_REQUIRED"),
        event("RECOVERY_REVIEWED", decision),
    ]

    assert (
        _derive_operation_state(events)
        == "RECONCILIATION_REQUIRED"
    )


def test_recovery_review_without_decision_is_rejected():
    with pytest.raises(AcquisitionJournalError):
        _derive_operation_state([
            event("STARTED"),
            event("INTERRUPTED"),
            {
                "event_type": "RECOVERY_REVIEWED",
                "metadata": {
                    "review_reference": "REVIEW-001",
                },
            },
        ])




# ---------------------------------------------------------------------
# Event metadata validation
# ---------------------------------------------------------------------

@pytest.mark.parametrize(
    ("event_type", "metadata"),
    [
        (
            "STARTED",
            {
                "source_filename": "security.log",
                "manifest_hash": "a" * 64,
            },
        ),
        ("STAGE_STARTED", {"stage": "COPY_SOURCE"}),
        (
            "STAGE_COMPLETED",
            {"stage": "COPY_SOURCE", "result": "SUCCESS"},
        ),
        (
            "FAILURE_RECORDED",
            {
                "stage": "COPY_SOURCE",
                "error_type": "OSError",
                "error_code": "COPY_FAILED",
            },
        ),
        (
            "INTERRUPTED",
            {
                "stage": "COPY_SOURCE",
                "reason_code": "PROCESS_STOPPED",
            },
        ),
        ("RESUMED", {"review_reference": "REVIEW-001"}),
        ("COMPLETED", {"evidence_id": "EVIDENCE-001"}),
        (
            "QUARANTINED",
            {
                "evidence_id": "EVIDENCE-001",
                "quarantine_id": "QUARANTINE-001",
            },
        ),
        (
            "RECONCILIATION_REQUIRED",
            {
                "stage": "REGISTRATION",
                "reason_code": "STATE_UNCERTAIN",
            },
        ),
        (
            "RECOVERY_REVIEWED",
            {
                "review_reference": "REVIEW-001",
                "decision": "RESUME",
            },
        ),
        (
            "RECOVERY_REVIEWED",
            {
                "review_reference": "REVIEW-001",
                "decision": "RECONCILE",
            },
        ),
        (
            "RECOVERY_REVIEWED",
            {
                "review_reference": "REVIEW-001",
                "decision": "KEEP_BLOCKED",
            },
        ),
        (
            "INTEGRITY_VERIFIED",
            {
                "original_sha256": "a" * 64,
                "stored_sha256": "a" * 64,
                "result": "MATCH",
            },
        ),
    ],
)
def test_validate_event_metadata_accepts_valid_metadata(
    event_type,
    metadata,
):
    _validate_event_metadata(event_type, metadata)


@pytest.mark.parametrize(
    ("event_type", "metadata"),
    [
        ("STARTED", {}),
        (
            "STARTED",
            {
                "source_filename": "security.log",
                "unexpected": "value",
            },
        ),
        (
            "RECOVERY_REVIEWED",
            {
                "review_reference": "REVIEW-001",
                "decision": "APPROVE_EVERYTHING",
            },
        ),
        (
            "STARTED",
            {"source_filename": "C:\\Users\\HP\\security.log"},
        ),
        (
            "STARTED",
            {"source_filename": "../security.log"},
        ),
        (
            "STARTED",
            {"source_filename": ""},
        ),
        (
            "STAGE_STARTED",
            {"stage": "COPY SOURCE"},
        ),
        (
            "STAGE_STARTED",
            {"stage": "COPY_SOURCE", "extra": "value"},
        ),
        (
            "COMPLETED",
            {"evidence_id": ["EVIDENCE-001"]},
        ),
        (
            "RECOVERY_REVIEWED",
            {
                "review_reference": "REVIEW-001",
                "decision": "",
            },
        ),
        (
            "STAGE_STARTED",
            {"stage": "A" * 65},
        ),
        (
            "INTEGRITY_VERIFIED",
            {
                "original_sha256": "invalid",
                "stored_sha256": "a" * 64,
                "result": "MATCH",
            },
        ),
        (
            "INTEGRITY_VERIFIED",
            {
                "original_sha256": "a" * 64,
                "stored_sha256": "a" * 64,
                "result": "MISMATCH",
            },
        ),
        (
            "INTEGRITY_VERIFIED",
            {
                "original_sha256": "a" * 64,
                "stored_sha256": "b" * 64,
                "result": "MATCH",
            },
        ),
        (
            "INTEGRITY_VERIFIED",
            {
                "original_sha256": "a" * 64,
                "stored_sha256": "b" * 64,
                "result": "UNKNOWN",
            },
        ),
    ],
)
def test_validate_event_metadata_rejects_invalid_metadata(
    event_type,
    metadata,
):
    with pytest.raises(AcquisitionJournalError):
        _validate_event_metadata(event_type, metadata)


def test_validate_event_metadata_rejects_unknown_event_type():
    with pytest.raises(AcquisitionJournalError):
        _validate_event_metadata(
            "UNKNOWN_EVENT",
            {},
        )


def test_validate_event_metadata_rejects_non_dictionary():
    with pytest.raises(
        AcquisitionJournalError,
        match="dictionary",
    ):
        _validate_event_metadata(
            "STARTED",
            [],
        )


@pytest.mark.parametrize(
    "filename",
    [
        "bad<name.log",
        'bad"name.log',
        "bad|name.log",
        "bad?name.log",
        "bad*name.log",
    ],
)
def test_metadata_rejects_windows_invalid_filename_characters(
    filename,
):
    with pytest.raises(AcquisitionJournalError):
        _validate_event_metadata(
            "STARTED",
            {"source_filename": filename},
        )

# ---------------------------------------------------------------------
# Complete event validation
# ---------------------------------------------------------------------

def valid_journal_event():
    event_data = {
        "schema_version": 1,
        "sequence": 1,
        "event_id": "11111111-1111-4111-8111-111111111111",
        "operation_id": "22222222-2222-4222-8222-222222222222",
        "event_type": "STARTED",
        "timestamp": "2026-12-06T12:00:00+00:00",
        "actor": "investigator",
        "metadata": {
            "source_filename": "security.log",
            "manifest_hash": "a" * 64,
        },
        "previous_hash": "0" * 64,
    }

    event_data["event_hash"] = _calculate_event_hash(event_data)

    return event_data


def test_validate_event_accepts_valid_event():
    _validate_event(valid_journal_event())


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("schema_version", True),
        ("schema_version", 2),
        ("sequence", True),
        ("sequence", 0),
        ("event_id", "not-a-uuid"),
        ("operation_id", "not-a-uuid"),
        ("event_type", "UNKNOWN_EVENT"),
        ("timestamp", "not-a-timestamp"),
        ("actor", ""),
        ("metadata", []),
        ("previous_hash", "invalid"),
    ],
)
def test_validate_event_rejects_invalid_fields(field, value):
    event_data = valid_journal_event()
    event_data[field] = value

    event_data["event_hash"] = _calculate_event_hash(event_data)

    with pytest.raises(AcquisitionJournalError):
        _validate_event(event_data)


def test_validate_event_rejects_unexpected_field():
    event_data = valid_journal_event()
    event_data["extra"] = "unexpected"
    event_data["event_hash"] = _calculate_event_hash(event_data)

    with pytest.raises(AcquisitionJournalError):
        _validate_event(event_data)


def test_validate_event_rejects_modified_event_hash():
    event_data = valid_journal_event()
    event_data["actor"] = "different-investigator"

    with pytest.raises(
        AcquisitionJournalError,
        match="hash verification",
    ):
        _validate_event(event_data)


def test_validate_event_rejects_non_dictionary():
    with pytest.raises(AcquisitionJournalError):
        _validate_event([])


# ---------------------------------------------------------------------
# Journal initialization and locking
# ---------------------------------------------------------------------

def test_journal_initializes_paths_from_existing_vault(tmp_path):
    acquisition_path = tmp_path / "acquisition"
    acquisition_path.mkdir()

    journal = AcquisitionJournal(tmp_path)

    assert journal.vault_path == tmp_path.resolve()
    assert journal.acquisition_path == acquisition_path
    assert journal.journal_path == (
        acquisition_path / "acquisition_journal.jsonl"
    )
    assert journal.checkpoint_path == (
        acquisition_path / "acquisition_checkpoint.json"
    )
    assert journal.snapshot_path == (
        acquisition_path / "acquisition_snapshot.json"
    )
    assert journal.lock_path == (
        acquisition_path / "acquisition_journal.lock"
    )


def test_journal_rejects_missing_vault(tmp_path):
    missing_vault = tmp_path / "missing"

    with pytest.raises(
        AcquisitionJournalError,
        match="vault does not exist",
    ):
        AcquisitionJournal(missing_vault)


def test_journal_rejects_missing_acquisition_directory(tmp_path):
    with pytest.raises(
        AcquisitionJournalError,
        match="acquisition directory does not exist",
    ):
        AcquisitionJournal(tmp_path)


def test_journal_lock_creates_lock_file(tmp_path):
    acquisition_path = tmp_path / "acquisition"
    acquisition_path.mkdir()

    journal = AcquisitionJournal(tmp_path)

    with journal._locked():
        assert journal.lock_path.exists()


def test_journal_lock_can_be_acquired_repeatedly(tmp_path):
    acquisition_path = tmp_path / "acquisition"
    acquisition_path.mkdir()

    journal = AcquisitionJournal(tmp_path)

    with journal._locked():
        pass

    with journal._locked():
        pass


def test_journal_lock_does_not_swallow_protected_operation_error(
    tmp_path,
):
    journal = create_journal(tmp_path)

    with pytest.raises(
        RuntimeError,
        match="simulated operation failure",
    ):
        with journal._locked():
            raise RuntimeError("simulated operation failure")

    with journal._locked():
        assert journal.lock_path.exists()


def test_journal_lock_wraps_acquisition_failure(
    tmp_path,
    monkeypatch,
):
    import acquisition_journal as journal_module

    journal = create_journal(tmp_path)

    class FailingLock:
        def __init__(self, *args, **kwargs):
            pass

        def acquire(self):
            raise journal_module.portalocker.exceptions.LockException(
                "simulated lock failure"
            )

    monkeypatch.setattr(
        journal_module.portalocker,
        "Lock",
        FailingLock,
    )

    with pytest.raises(
        AcquisitionJournalError,
        match="Could not acquire acquisition journal lock",
    ):
        with journal._locked():
            pass


# ---------------------------------------------------------------------
# Journal loading and verification
# ---------------------------------------------------------------------

def test_load_verified_events_accepts_new_journal(tmp_path):
    acquisition_path = tmp_path / "acquisition"
    acquisition_path.mkdir()

    journal = AcquisitionJournal(tmp_path)

    with journal._locked():
        events = journal._load_verified_events()

    assert events == []


def test_load_verified_events_rejects_checkpoint_without_events(
    tmp_path,
):
    acquisition_path = tmp_path / "acquisition"
    acquisition_path.mkdir()

    journal = AcquisitionJournal(tmp_path)

    journal.checkpoint_path.write_text(
        json.dumps({
            "schema_version": 1,
            "sequence": 1,
            "event_hash": "a" * 64,
        }),
        encoding="utf-8",
    )

    with journal._locked():
        with pytest.raises(
            AcquisitionJournalError,
            match="without journal events",
        ):
            journal._load_verified_events()


def test_load_verified_events_rejects_missing_checkpoint(tmp_path):
    acquisition_path = tmp_path / "acquisition"
    acquisition_path.mkdir()

    journal = AcquisitionJournal(tmp_path)

    event_data = {
        "schema_version": 1,
        "sequence": 1,
        "event_id": "11111111-1111-4111-8111-111111111111",
        "operation_id": "22222222-2222-4222-8222-222222222222",
        "event_type": "STARTED",
        "timestamp": "2026-12-07T00:00:00+00:00",
        "actor": "tester",
        "metadata": {
            "source_filename": "sample.log",
            "manifest_hash": "a" * 64,
        },
        "previous_hash": "0" * 64,
        "event_hash": "",
    }

    event_data["event_hash"] = _calculate_event_hash(event_data)

    journal.journal_path.write_text(
        json.dumps(event_data) + "\n",
        encoding="utf-8",
    )

    with journal._locked():
        with pytest.raises(
            AcquisitionJournalError,
            match="checkpoint is missing",
        ):
            journal._load_verified_events()


def test_load_verified_events_accepts_matching_checkpoint(tmp_path):
    acquisition_path = tmp_path / "acquisition"
    acquisition_path.mkdir()

    journal = AcquisitionJournal(tmp_path)
    started = make_started_event()

    write_journal_fixture(journal, [started])

    with journal._locked():
        events = journal._load_verified_events()

    assert len(events) == 1
    assert events[0] == started


def test_load_verified_events_rejects_mismatched_checkpoint(tmp_path):
    acquisition_path = tmp_path / "acquisition"
    acquisition_path.mkdir()

    journal = AcquisitionJournal(tmp_path)
    started = make_started_event()

    write_journal_fixture(journal, [started])

    journal.checkpoint_path.write_text(
        json.dumps({
            "schema_version": 1,
            "sequence": 1,
            "event_hash": "a" * 64,
        }),
        encoding="utf-8",
    )

    with journal._locked():
        with pytest.raises(
            AcquisitionJournalError,
            match="does not match",
        ):
            journal._load_verified_events()


def test_load_verified_events_rejects_sequence_gap(tmp_path):
    acquisition_path = tmp_path / "acquisition"
    acquisition_path.mkdir()

    journal = AcquisitionJournal(tmp_path)

    event_data = make_started_event()
    event_data["sequence"] = 2
    event_data["event_hash"] = _calculate_event_hash(event_data)

    write_journal_fixture(journal, [event_data])

    with journal._locked():
        with pytest.raises(
            AcquisitionJournalError,
            match="sequence is not continuous",
        ):
            journal._load_verified_events()


def test_load_verified_events_rejects_broken_hash_chain(tmp_path):
    acquisition_path = tmp_path / "acquisition"
    acquisition_path.mkdir()

    journal = AcquisitionJournal(tmp_path)

    first = make_started_event()

    second = make_journal_event(
        sequence=2,
        operation_id=first["operation_id"],
        event_type="STAGE_STARTED",
        metadata={"stage": "COPY"},
        previous_hash="a" * 64,
    )

    write_journal_fixture(journal, [first, second])

    with journal._locked():
        with pytest.raises(
            AcquisitionJournalError,
            match="hash chain verification failed",
        ):
            journal._load_verified_events()


def test_load_verified_events_rejects_duplicate_event_id(tmp_path):
    acquisition_path = tmp_path / "acquisition"
    acquisition_path.mkdir()

    journal = AcquisitionJournal(tmp_path)

    first = make_started_event()

    second = make_journal_event(
        sequence=2,
        operation_id=first["operation_id"],
        event_type="STAGE_STARTED",
        metadata={"stage": "COPY"},
        previous_hash=first["event_hash"],
        event_id=first["event_id"],
    )

    write_journal_fixture(journal, [first, second])

    with journal._locked():
        with pytest.raises(
            AcquisitionJournalError,
            match="Duplicate journal event ID",
        ):
            journal._load_verified_events()


def test_load_verified_events_rejects_invalid_operation_transition(
    tmp_path,
):
    acquisition_path = tmp_path / "acquisition"
    acquisition_path.mkdir()

    journal = AcquisitionJournal(tmp_path)

    first = make_started_event()

    second = make_journal_event(
        sequence=2,
        operation_id=first["operation_id"],
        event_type="RESUMED",
        metadata={"review_reference": "REVIEW-001"},
        previous_hash=first["event_hash"],
    )

    write_journal_fixture(journal, [first, second])

    with journal._locked():
        with pytest.raises(
            AcquisitionJournalError,
            match="Invalid event",
        ):
            journal._load_verified_events()


def test_load_verified_events_rejects_malformed_checkpoint(tmp_path):
    acquisition_path = tmp_path / "acquisition"
    acquisition_path.mkdir()

    journal = AcquisitionJournal(tmp_path)
    started = make_started_event()

    write_journal_fixture(journal, [started])

    journal.checkpoint_path.write_text(
        '{"schema_version": 1, "sequence": ',
        encoding="utf-8",
    )

    with journal._locked():
        with pytest.raises(
            AcquisitionJournalError,
            match="checkpoint is invalid",
        ):
            journal._load_verified_events()


def test_load_verified_events_rejects_duplicate_event_json_keys(
    tmp_path,
):
    vault_path = tmp_path / "vault"
    (vault_path / "acquisition").mkdir(parents=True)

    journal = AcquisitionJournal(vault_path)

    event_data = make_started_event()
    serialized = json.dumps(event_data)

    serialized = serialized.replace(
        '"sequence": 1',
        '"sequence": 1, "sequence": 1',
        1,
    )

    journal.journal_path.write_text(
        serialized + "\n",
        encoding="utf-8",
    )

    with pytest.raises(
        AcquisitionJournalError,
        match="Duplicate JSON object key",
    ):
        journal._load_verified_events()


def test_load_verified_events_rejects_duplicate_checkpoint_json_keys(
    tmp_path,
):
    vault_path = tmp_path / "vault"
    (vault_path / "acquisition").mkdir(parents=True)

    journal = AcquisitionJournal(vault_path)

    event_data = make_started_event()
    write_journal_fixture(journal, [event_data])

    journal.checkpoint_path.write_text(
        json.dumps({
            "schema_version": 1,
            "sequence": 1,
            "event_hash": event_data["event_hash"],
        }).replace(
            '"sequence": 1',
            '"sequence": 1, "sequence": 1',
            1,
        ),
        encoding="utf-8",
    )

    with pytest.raises(
        AcquisitionJournalError,
        match="Duplicate JSON object key",
    ):
        journal._load_verified_events()


def test_serialize_canonical_rejects_nan():
    from acquisition_journal import _serialize_canonical

    with pytest.raises(
        AcquisitionJournalError,
        match="Unable to serialize",
    ):
        _serialize_canonical({"value": float("nan")})


@pytest.mark.parametrize(
    "constant",
    ["NaN", "Infinity", "-Infinity"],
)
def test_load_verified_events_rejects_nonstandard_json_constants(
    tmp_path,
    constant,
):
    vault_path = tmp_path / "vault"
    (vault_path / "acquisition").mkdir(parents=True)

    journal = AcquisitionJournal(vault_path)
    started = make_started_event()

    serialized = json.dumps(started).replace(
        '"source_filename": "sample.log"',
        f'"source_filename": {constant}',
    )

    journal.journal_path.write_text(
        serialized + "\n",
        encoding="utf-8",
    )

    with pytest.raises(
        AcquisitionJournalError,
        match="Invalid JSON numeric constant",
    ):
        journal._load_verified_events()


@pytest.mark.parametrize(
    "constant",
    ["NaN", "Infinity", "-Infinity"],
)
def test_load_verified_events_rejects_nonstandard_checkpoint_constants(
    tmp_path,
    constant,
):
    journal = create_journal(tmp_path)
    started = make_started_event()

    write_journal_fixture(journal, [started])

    checkpoint = json.dumps({
        "schema_version": 1,
        "sequence": 1,
        "event_hash": started["event_hash"],
    }).replace(
        '"sequence": 1',
        f'"sequence": {constant}',
    )

    journal.checkpoint_path.write_text(
        checkpoint,
        encoding="utf-8",
    )

    with pytest.raises(
        AcquisitionJournalError,
        match="Invalid JSON numeric constant",
    ):
        journal._load_verified_events()


def test_load_verified_events_wraps_journal_read_oserror(
    tmp_path,
    monkeypatch,
):
    from pathlib import Path

    journal = create_journal(tmp_path)
    started = make_started_event()
    write_journal_fixture(journal, [started])

    original_open = Path.open

    def failing_open(path, *args, **kwargs):
        if path == journal.journal_path:
            raise OSError("simulated journal read failure")
        return original_open(path, *args, **kwargs)

    monkeypatch.setattr(Path, "open", failing_open)

    with journal._locked():
        with pytest.raises(
            AcquisitionJournalError,
            match="Could not read the acquisition journal",
        ):
            journal._load_verified_events()


def test_load_verified_events_wraps_checkpoint_read_oserror(
    tmp_path,
    monkeypatch,
):
    from pathlib import Path

    journal = create_journal(tmp_path)
    started = make_started_event()
    write_journal_fixture(journal, [started])

    original_open = Path.open

    def failing_open(path, *args, **kwargs):
        if path == journal.checkpoint_path:
            raise OSError("simulated checkpoint read failure")
        return original_open(path, *args, **kwargs)

    monkeypatch.setattr(Path, "open", failing_open)

    with journal._locked():
        with pytest.raises(
            AcquisitionJournalError,
            match="Could not read the acquisition journal",
        ):
            journal._load_verified_events()


def test_load_verified_events_rejects_invalid_utf8_journal(tmp_path):
    journal = create_journal(tmp_path)

    journal.journal_path.write_bytes(b"\xff\xfe\xfa\n")

    with journal._locked():
        with pytest.raises(
            AcquisitionJournalError,
            match="Could not read the acquisition journal",
        ):
            journal._load_verified_events()


def test_load_verified_events_rejects_invalid_utf8_checkpoint(
    tmp_path,
):
    journal = create_journal(tmp_path)
    started = make_started_event()
    write_journal_fixture(journal, [started])

    journal.checkpoint_path.write_bytes(b"\xff\xfe\xfa")

    with journal._locked():
        with pytest.raises(
            AcquisitionJournalError,
            match="checkpoint is invalid",
        ):
            journal._load_verified_events()


# ---------------------------------------------------------------------
# Checkpoint persistence
# ---------------------------------------------------------------------

def test_write_checkpoint_persists_valid_checkpoint(tmp_path):
    journal = create_journal(tmp_path)

    event_hash = "a" * 64

    journal._write_checkpoint(1, event_hash)

    checkpoint = json.loads(
        journal.checkpoint_path.read_text(encoding="utf-8")
    )

    assert checkpoint == {
        "schema_version": 1,
        "sequence": 1,
        "event_hash": event_hash,
    }


def test_write_checkpoint_replaces_existing_checkpoint(tmp_path):
    journal = create_journal(tmp_path)

    journal._write_checkpoint(1, "a" * 64)
    journal._write_checkpoint(2, "b" * 64)

    checkpoint = json.loads(
        journal.checkpoint_path.read_text(encoding="utf-8")
    )

    assert checkpoint["sequence"] == 2
    assert checkpoint["event_hash"] == "b" * 64


def test_write_checkpoint_cleans_temporary_file_after_replace_failure(
    tmp_path,
    monkeypatch,
):
    import acquisition_journal as journal_module

    journal = create_journal(tmp_path)

    def fail_replace(source, destination):
        raise OSError("simulated replacement failure")

    monkeypatch.setattr(
        journal_module.os,
        "replace",
        fail_replace,
    )

    with pytest.raises(
        AcquisitionJournalError,
        match="Unable to persist acquisition journal checkpoint",
    ):
        journal._write_checkpoint(1, "a" * 64)

    temporary_files = list(
        journal.acquisition_path.glob(
            ".acquisition_checkpoint_*.tmp"
        )
    )

    assert temporary_files == []


# ---------------------------------------------------------------------
# Event append operations
# ---------------------------------------------------------------------

def test_append_event_record_writes_valid_jsonl_record(tmp_path):
    journal = create_journal(tmp_path)
    event_data = make_started_event()

    journal._append_event_record(event_data)

    lines = journal.journal_path.read_text(
        encoding="utf-8"
    ).splitlines()

    assert len(lines) == 1
    assert json.loads(lines[0]) == event_data


def test_append_event_record_appends_without_overwriting(tmp_path):
    journal = create_journal(tmp_path)

    first_event = make_started_event()
    journal._append_event_record(first_event)

    second_event = dict(first_event)
    second_event["sequence"] = 2
    second_event["previous_hash"] = first_event["event_hash"]
    second_event["event_id"] = str(uuid.uuid4())
    second_event.pop("event_hash")
    second_event["event_hash"] = _calculate_event_hash(
        second_event
    )

    journal._append_event_record(second_event)

    lines = journal.journal_path.read_text(
        encoding="utf-8"
    ).splitlines()

    assert len(lines) == 2
    assert json.loads(lines[0]) == first_event
    assert json.loads(lines[1]) == second_event


def test_append_event_record_reports_write_failure(
    tmp_path,
    monkeypatch,
):
    journal = create_journal(tmp_path)
    event_data = make_started_event()

    original_open = type(journal.journal_path).open

    def fail_journal_open(path, *args, **kwargs):
        if path == journal.journal_path:
            raise OSError("simulated journal write failure")

        return original_open(path, *args, **kwargs)

    monkeypatch.setattr(
        type(journal.journal_path),
        "open",
        fail_journal_open,
    )

    with pytest.raises(
        AcquisitionJournalError,
        match="reconciliation is required",
    ):
        journal._append_event_record(event_data)

    assert not journal.journal_path.exists()


# ---------------------------------------------------------------------
# Public append_event behaviour
# ---------------------------------------------------------------------

def test_append_event_records_started_operation(tmp_path):
    journal = create_journal(tmp_path)
    operation_id = "22222222-2222-4222-8222-222222222222"

    event_data = journal.append_event(
        operation_id=operation_id,
        event_type="STARTED",
        actor="investigator",
        metadata={
            "source_filename": "sample.log",
            "manifest_hash": "a" * 64,
        },
    )

    assert event_data["event_type"] == "STARTED"
    assert event_data["sequence"] == 1
    assert event_data["operation_id"] == operation_id
    assert event_data["previous_hash"] == "0" * 64

    assert journal._load_verified_events() == [event_data]


def test_append_event_continues_existing_operation(tmp_path):
    journal = create_journal(tmp_path)
    operation_id = "22222222-2222-4222-8222-222222222222"

    started = journal.append_event(
        operation_id=operation_id,
        event_type="STARTED",
        actor="investigator",
        metadata={
            "source_filename": "sample.log",
            "manifest_hash": "a" * 64,
        },
    )

    stage_started = journal.append_event(
        operation_id=operation_id,
        event_type="STAGE_STARTED",
        actor="investigator",
        metadata={"stage": "COPY"},
    )

    assert stage_started["sequence"] == 2
    assert stage_started["previous_hash"] == started["event_hash"]

    events = journal._load_verified_events()

    assert len(events) == 2
    assert events[1] == stage_started


def test_append_event_rejects_operation_without_started_event(
    tmp_path,
):
    journal = create_journal(tmp_path)

    with pytest.raises(
        AcquisitionJournalError,
        match="must begin with STARTED",
    ):
        journal.append_event(
            operation_id="22222222-2222-4222-8222-222222222222",
            event_type="STAGE_STARTED",
            actor="investigator",
            metadata={"stage": "COPY"},
        )

    assert not journal.journal_path.exists()


def test_append_event_rejects_events_after_terminal_state(tmp_path):
    journal = create_journal(tmp_path)
    operation_id = "22222222-2222-4222-8222-222222222222"

    journal.append_event(
        operation_id=operation_id,
        event_type="STARTED",
        actor="investigator",
        metadata={
            "source_filename": "sample.log",
            "manifest_hash": "a" * 64,
        },
    )

    journal.append_event(
        operation_id=operation_id,
        event_type="COMPLETED",
        actor="investigator",
        metadata={"evidence_id": "evidence-001"},
    )

    with pytest.raises(
        AcquisitionJournalError,
        match="terminal state",
    ):
        journal.append_event(
            operation_id=operation_id,
            event_type="STAGE_STARTED",
            actor="investigator",
            metadata={"stage": "COPY"},
        )

    assert len(journal._load_verified_events()) == 2


def test_append_event_reports_checkpoint_failure_after_event_append(
    tmp_path,
    monkeypatch,
):
    journal = create_journal(tmp_path)

    def fail_checkpoint(sequence, event_hash):
        raise AcquisitionJournalError(
            "Simulated checkpoint failure."
        )

    monkeypatch.setattr(
        journal,
        "_write_checkpoint",
        fail_checkpoint,
    )

    with pytest.raises(
        AcquisitionJournalError,
        match="event was appended",
    ):
        journal.append_event(
            operation_id="22222222-2222-4222-8222-222222222222",
            event_type="STARTED",
            actor="investigator",
            metadata={
                "source_filename": "sample.log",
                "manifest_hash": "a" * 64,
            },
        )

    assert journal.journal_path.exists()
    assert not journal.checkpoint_path.exists()

    with pytest.raises(
        AcquisitionJournalError,
        match="checkpoint is missing",
    ):
        journal._load_verified_events()


def append_inspection_event(
    journal,
    operation_id,
    event_type,
    metadata,
):
    if event_type == "STARTED":
        metadata = {
            **metadata,
            "manifest_hash": "a" * 64,
        }

    return journal.append_event(
        operation_id=operation_id,
        event_type=event_type,
        actor="inspection-tester",
        metadata=metadata,
    )


def test_list_operations_returns_empty_list_for_empty_journal(tmp_path):
    journal = create_journal(tmp_path)

    assert journal.list_operations() == []


def test_get_operation_returns_none_for_unknown_operation(tmp_path):
    journal = create_journal(tmp_path)
    unknown_id = str(uuid.uuid4())

    assert journal.get_operation(unknown_id) is None


def test_get_operation_returns_verified_operation_summary(tmp_path):
    journal = create_journal(tmp_path)
    operation_id = str(uuid.uuid4())

    append_inspection_event(
        journal,
        operation_id,
        "STARTED",
        {"source_filename": "sample.log"},
    )

    summary = journal.get_operation(operation_id)

    assert summary == {
        "operation_id": operation_id,
        "state": "IN_PROGRESS",
        "active_stage": None,
        "recovery_decision": None,
        "recovery_review_reference": None,
        "event_count": 1,
    }


def test_list_operations_preserves_first_event_order(tmp_path):
    journal = create_journal(tmp_path)
    first_id = str(uuid.uuid4())
    second_id = str(uuid.uuid4())

    for operation_id in (first_id, second_id):
        append_inspection_event(
            journal,
            operation_id,
            "STARTED",
            {"source_filename": "sample.log"},
        )

    summaries = journal.list_operations()

    assert [
        summary["operation_id"]
        for summary in summaries
    ] == [first_id, second_id]


def test_get_operation_reports_active_stage(tmp_path):
    journal = create_journal(tmp_path)
    operation_id = str(uuid.uuid4())

    append_inspection_event(
        journal,
        operation_id,
        "STARTED",
        {"source_filename": "sample.log"},
    )

    append_inspection_event(
        journal,
        operation_id,
        "STAGE_STARTED",
        {"stage": "COPY_SOURCE"},
    )

    summary = journal.get_operation(operation_id)

    assert summary["state"] == "IN_PROGRESS"
    assert summary["active_stage"] == "COPY_SOURCE"
    assert summary["event_count"] == 2


def test_get_operation_reports_pending_recovery_decision(tmp_path):
    journal = create_journal(tmp_path)
    operation_id = str(uuid.uuid4())

    append_inspection_event(
        journal,
        operation_id,
        "STARTED",
        {"source_filename": "sample.log"},
    )

    append_inspection_event(
        journal,
        operation_id,
        "STAGE_STARTED",
        {"stage": "COPY_SOURCE"},
    )

    append_inspection_event(
        journal,
        operation_id,
        "INTERRUPTED",
        {
            "stage": "COPY_SOURCE",
            "reason_code": "PROCESS_INTERRUPTED",
        },
    )

    append_inspection_event(
        journal,
        operation_id,
        "RECOVERY_REVIEWED",
        {
            "review_reference": "REVIEW-001",
            "decision": "RESUME",
        },
    )

    summary = journal.get_operation(operation_id)

    assert summary["state"] == "INTERRUPTED"
    assert summary["active_stage"] == "COPY_SOURCE"
    assert summary["recovery_decision"] == "RESUME"
    assert summary["recovery_review_reference"] == "REVIEW-001"


def test_list_operations_rejects_corrupted_journal(tmp_path):
    journal = create_journal(tmp_path)
    operation_id = str(uuid.uuid4())

    append_inspection_event(
        journal,
        operation_id,
        "STARTED",
        {"source_filename": "sample.log"},
    )

    original = journal.journal_path.read_bytes()
    journal.journal_path.write_bytes(original + b"\n")

    with pytest.raises(
        AcquisitionJournalError,
        match="Blank journal line",
    ):
        journal.list_operations()


def test_inspection_does_not_modify_journal_or_checkpoint(tmp_path):
    journal = create_journal(tmp_path)
    operation_id = str(uuid.uuid4())

    append_inspection_event(
        journal,
        operation_id,
        "STARTED",
        {"source_filename": "sample.log"},
    )

    journal_before = journal.journal_path.read_bytes()
    checkpoint_before = journal.checkpoint_path.read_bytes()

    journal.get_operation(operation_id)
    journal.list_operations()

    assert journal.journal_path.read_bytes() == journal_before
    assert journal.checkpoint_path.read_bytes() == checkpoint_before


@pytest.mark.parametrize(
    ("terminal_event", "metadata", "expected_state"),
    [
        (
            "COMPLETED",
            {"evidence_id": "EVD-TEST"},
            "COMPLETED",
        ),
        (
            "QUARANTINED",
            {
                "evidence_id": "EVD-TEST",
                "quarantine_id": "QRT-TEST",
            },
            "QUARANTINED",
        ),
    ],
)
def test_get_operation_reports_terminal_state(
    tmp_path,
    terminal_event,
    metadata,
    expected_state,
):
    journal = create_journal(tmp_path)
    operation_id = str(uuid.uuid4())

    append_inspection_event(
        journal,
        operation_id,
        "STARTED",
        {"source_filename": "sample.log"},
    )

    append_inspection_event(
        journal,
        operation_id,
        "STAGE_STARTED",
        {"stage": "COPY_SOURCE"},
    )

    append_inspection_event(
        journal,
        operation_id,
        "STAGE_COMPLETED",
        {
            "stage": "COPY_SOURCE",
            "result": "SUCCESS",
        },
    )

    append_inspection_event(
        journal,
        operation_id,
        terminal_event,
        metadata,
    )

    summary = journal.get_operation(operation_id)

    assert summary["state"] == expected_state
    assert summary["active_stage"] is None
    assert summary["recovery_decision"] is None
    assert summary["recovery_review_reference"] is None
    assert summary["event_count"] == 4


def test_get_operation_rejects_invalid_uuid(tmp_path):
    journal = create_journal(tmp_path)

    with pytest.raises(
        AcquisitionJournalError,
        match="Invalid operation_id",
    ):
        journal.get_operation("not-a-valid-uuid")


def test_get_operation_rejects_corrupted_journal(tmp_path):
    journal = create_journal(tmp_path)
    operation_id = str(uuid.uuid4())

    append_inspection_event(
        journal,
        operation_id,
        "STARTED",
        {"source_filename": "sample.log"},
    )

    journal.journal_path.write_text(
        "{invalid-json}\n",
        encoding="utf-8",
    )

    with pytest.raises(
        AcquisitionJournalError,
        match="Invalid JSON",
    ):
        journal.get_operation(operation_id)
