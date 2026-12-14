from hashlib import sha256

import pytest

from sentinel_dataset_v2.recovery_inventory import REQUIRED, SPLIT_COUNTS, measure_recovery, verify_restored_artifacts


def runs():
    return [dict(run_id=f'{split}-{i}', split=split, backup_key_id=f'{split}-backup', source_key_id=f'{split}-source',
                 files=[dict(path=kind, category=kind, sha256='1'*64, bytes=100) for kind in sorted(REQUIRED)])
            for split, count in SPLIT_COUNTS.items() for i in range(count)]


def measure(sets, same=True, *, first_train_only=False):
    return measure_recovery(sets, backup_encryption_overhead_bytes=200, backup_filesystem_reserve_bytes=300,
                            restore_workspace_overhead_bytes=400, same_independent_device_for_restore=same,
                            first_train_only=first_train_only)


def test_measured_bytes_and_largest_serial_restore_are_separate():
    each = len(REQUIRED)*100
    assert measure(runs())['minimum_destination_bytes'] == each*6+900
    assert measure(runs(), same=False)['minimum_destination_bytes'] == each*5+500
    assert measure(runs())['independent_restoration_verified'] is False


def test_first_training_estimate_keeps_full_campaign_and_restoration_gates_separate():
    sets = runs()
    each = len(REQUIRED)*100
    assert measure(sets[:1], first_train_only=True) == {
        'payload_bytes_by_split': {'TRAIN_NORMAL': each}, 'backup_destination_bytes': each+500,
        'separate_restore_workspace_bytes': each+400, 'minimum_destination_bytes': each*2+900,
        'independent_restoration_verified': False,
    }
    with pytest.raises(ValueError, match='RECOVERY_RUN_COUNT'):
        measure(sets[:1])
    with pytest.raises(ValueError, match='RECOVERY_SPLIT_CUSTODY'):
        measure(sets[-1:], first_train_only=True)


def test_missing_originals_or_cross_split_key_reuse_are_rejected():
    sets = runs()
    sets[0]['files'].pop()
    with pytest.raises(ValueError, match='RECOVERY_REQUIRED_ARTIFACTS'):
        measure(sets)
    sets = runs()
    sets[-1]['backup_key_id'] = sets[0]['source_key_id']
    with pytest.raises(ValueError, match='RECOVERY_SPLIT_CUSTODY'):
        measure(sets)


def test_exact_restored_bytes_and_equal_length_tamper(tmp_path):
    root = tmp_path.resolve()
    original = b"public synthetic restore fixture"
    (root / "seal.json").write_bytes(original)
    inventory = [{"path": "seal.json", "sha256": sha256(original).hexdigest(), "bytes": len(original)}]
    assert verify_restored_artifacts(root, inventory) == {
        "verified_files": 1, "verified_payload_bytes": len(original), "independent_restoration_verified": False,
    }
    (root / "seal.json").write_bytes(b"x" * len(original))
    with pytest.raises(ValueError, match='RECOVERY_RESTORE_FILE_HASH'):
        verify_restored_artifacts(root, inventory)
