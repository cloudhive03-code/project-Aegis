
import json
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4

import pytest

from acquisition_manifest import AcquisitionManifestStore
from evidence_vault import initialize_evidence_vault
from exceptions import AcquisitionManifestError



def make_manifest(**overrides):
    operation_id = str(uuid4())
    evidence_id = f"EVD-{uuid4()}"
    now = datetime.now(timezone.utc).isoformat()

    manifest = {
        "operation_id": operation_id,
        "evidence_id": evidence_id,
        "source_path": str(Path("source.log").resolve()),
        "filename": "source.log",
        "source": "Test source",
        "collected_by": "tester",
        "description": "Test evidence",
        "created_at": now,
        "expected_object_path": (
            f"objects/{evidence_id}/source.log"
        ),
        "custody_event_id": str(uuid4()),
    }

    manifest.update(overrides)
    return manifest


@pytest.fixture
def manifest_store(tmp_path):
    vault_path = tmp_path / "vault"
    initialize_evidence_vault(vault_path)

    return AcquisitionManifestStore(vault_path)


def test_create_and_retrieve_manifest(manifest_store):
    manifest = make_manifest()

    created = manifest_store.create(manifest)

    retrieved = manifest_store.get_by_operation_id(
        manifest["operation_id"]
    )

    assert created["operation_id"] == manifest["operation_id"]
    assert created["manifest_hash"]
    assert retrieved == created


def test_create_rejects_duplicate_operation(manifest_store):
    manifest = make_manifest()

    manifest_store.create(manifest)

    with pytest.raises(AcquisitionManifestError):
        manifest_store.create(manifest)


def test_retrieve_unknown_operation_returns_none(manifest_store):
    assert manifest_store.get_by_operation_id(
        str(uuid4())
    ) is None


def test_create_rejects_missing_fields(manifest_store):
    manifest = make_manifest()
    manifest.pop("description")

    with pytest.raises(AcquisitionManifestError):
        manifest_store.create(manifest)


def test_create_rejects_unexpected_fields(manifest_store):
    manifest = make_manifest()
    manifest["unexpected"] = "value"

    with pytest.raises(AcquisitionManifestError):
        manifest_store.create(manifest)


def test_create_rejects_invalid_operation_id(manifest_store):
    manifest = make_manifest(operation_id="not-a-uuid")

    with pytest.raises(AcquisitionManifestError):
        manifest_store.create(manifest)


def test_create_rejects_unsafe_filename(manifest_store):
    manifest = make_manifest(filename="../source.log")

    with pytest.raises(AcquisitionManifestError):
        manifest_store.create(manifest)


def test_create_rejects_non_utc_timestamp(manifest_store):
    manifest = make_manifest(
        created_at="2026-12-09T10:00:00+01:00"
    )

    with pytest.raises(AcquisitionManifestError):
        manifest_store.create(manifest)



def test_create_rejects_invalid_custody_event_id(manifest_store):
    manifest = make_manifest(custody_event_id="not-a-uuid")

    with pytest.raises(AcquisitionManifestError):
        manifest_store.create(manifest)


def test_create_rejects_inconsistent_expected_object_path(
    manifest_store,
):
    manifest = make_manifest(
        expected_object_path="objects/other-evidence/source.log"
    )

    with pytest.raises(AcquisitionManifestError):
        manifest_store.create(manifest)


def test_manifest_is_immutable_after_creation(manifest_store):
    manifest = manifest_store.create(make_manifest())

    original_hash = manifest["manifest_hash"]
    manifest["description"] = "Modified in memory"

    retrieved = manifest_store.get_by_operation_id(
        manifest["operation_id"]
    )

    assert retrieved["description"] == "Test evidence"
    assert retrieved["manifest_hash"] == original_hash
    assert not hasattr(manifest_store, "update")



def test_list_all_returns_verified_manifests(manifest_store):
    first = manifest_store.create(make_manifest())
    second = manifest_store.create(make_manifest())

    results = manifest_store.list_all()

    assert len(results) == 2
    assert {item["operation_id"] for item in results} == {
        first["operation_id"],
        second["operation_id"],
    }


def test_retrieval_detects_manifest_tampering(manifest_store):
    manifest = manifest_store.create(make_manifest())

    path = (
        manifest_store.manifest_directory
        / f"acquisition-{manifest['operation_id']}.json"
    )

    data = json.loads(path.read_text(encoding="utf-8"))
    data["description"] = "Tampered description"

    path.write_text(
        json.dumps(data),
        encoding="utf-8",
    )

    with pytest.raises(AcquisitionManifestError):
        manifest_store.get_by_operation_id(
            manifest["operation_id"]
        )


def test_create_rejects_duplicate_json_keys_on_read(manifest_store):
    manifest = manifest_store.create(make_manifest())

    path = (
        manifest_store.manifest_directory
        / f"acquisition-{manifest['operation_id']}.json"
    )

    path.write_text(
        '{"schema_version": 1, "schema_version": 1}',
        encoding="utf-8",
    )

    with pytest.raises(AcquisitionManifestError):
        manifest_store.get_by_operation_id(
            manifest["operation_id"]
        )


def test_concurrent_creation_allows_only_one_writer(
    manifest_store,
):
    manifest = make_manifest()

    def create_manifest():
        try:
            manifest_store.create(manifest)
            return "CREATED"
        except AcquisitionManifestError:
            return "REJECTED"

    with ThreadPoolExecutor(max_workers=5) as executor:
        results = list(
            executor.map(
                lambda _: create_manifest(),
                range(5),
            )
        )

    assert results.count("CREATED") == 1
    assert results.count("REJECTED") == 4
