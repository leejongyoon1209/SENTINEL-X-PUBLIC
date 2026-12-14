"""Size exact, separated artifact sets without treating a transfer cap as a backup size."""

from collections import defaultdict
from hashlib import file_digest
import os
from pathlib import Path
import re
import stat

from .sealed import require, safe_file


REQUIRED = frozenset({'producer_journal', 'collector_journal', 'broker_originals_offsets', 'source_opportunities',
                      'native_seals', 'canonical_export', 'manifest_checksums', 'cutoff_evidence',
                      'signed_scope', 'reproducibility_pins', 'custody_record'})
SPLIT_COUNTS = {'TRAIN_NORMAL': 3, 'VALIDATION_NORMAL': 1, 'TEST_BENIGN': 1}
SHA256 = re.compile(r'[0-9a-f]{64}')


def verify_restored_artifacts(root: Path, files: list[dict]) -> dict:
    """Verify one explicit restore inventory, with bounded memory and no writes."""
    require(len(files) <= 16384 and root.is_absolute() and root.resolve(strict=True) == root,
            'RECOVERY_RESTORE_ROOT')
    expected = {item['path']: (item['sha256'], item['bytes']) for item in files}
    require(len(expected) == len(files) and bool(expected), 'RECOVERY_RESTORE_INVENTORY')
    total = 0
    for relative, (pin, size) in expected.items():
        path = safe_file(root, relative)
        with path.open('rb') as stream:
            before = os.fstat(stream.fileno())
            require(stat.S_ISREG(before.st_mode) and before.st_size == size,
                    'RECOVERY_RESTORE_FILE_SIZE')
            actual = file_digest(stream, 'sha256').hexdigest()
            after = os.fstat(stream.fileno())
        require(actual == pin and os.path.samestat(before, path.stat())
                and (after.st_size, after.st_mtime_ns) == (size, before.st_mtime_ns),
                'RECOVERY_RESTORE_FILE_HASH')
        total += size
    return {'verified_files': len(files), 'verified_payload_bytes': total,
            'independent_restoration_verified': False}


def measure_recovery(
    runs: list[dict],
    *,
    backup_encryption_overhead_bytes: int,
    backup_filesystem_reserve_bytes: int,
    restore_workspace_overhead_bytes: int,
    same_independent_device_for_restore: bool,
    first_train_only: bool = False,
) -> dict:
    """Size sealed ciphertext and the largest serial restore.

    Inputs must come from measured manifests, including actual archive format
    overhead and allocated working space. The first-block estimate accepts
    exactly one TRAIN_NORMAL inventory. Neither estimate attests a restore.
    """
    require(type(first_train_only) is bool, 'RECOVERY_MEASUREMENT_SCOPE')
    expected_splits = {'TRAIN_NORMAL': 1} if first_train_only else SPLIT_COUNTS
    require(type(runs) is list and len(runs) == sum(expected_splits.values()), 'RECOVERY_RUN_COUNT')
    overhead = (backup_encryption_overhead_bytes, backup_filesystem_reserve_bytes, restore_workspace_overhead_bytes)
    require(all(type(value) is int and value > 0 for value in overhead)
            and type(same_independent_device_for_restore) is bool, 'RECOVERY_MEASURED_OVERHEADS')
    splits: dict[str, int] = defaultdict(int)
    totals: dict[str, int] = defaultdict(int)
    seen_runs = set()
    development_keys, test_keys = set(), set()
    original_keys, backup_keys = set(), set()
    largest_restore = 0
    for run in runs:
        require(type(run) is dict and set(run) == {'run_id', 'split', 'backup_key_id', 'source_key_id', 'files'},
                'RECOVERY_RUN_SHAPE')
        run_id, split = run['run_id'], run['split']
        require(type(run_id) is str and 0 < len(run_id) <= 128 and run_id not in seen_runs and split in SPLIT_COUNTS,
                'RECOVERY_RUN_IDENTITY')
        seen_runs.add(run_id)
        splits[split] += 1
        key, source_key = run['backup_key_id'], run['source_key_id']
        require(all(type(k) is str and 0 < len(k) <= 128 for k in (key, source_key))
                and key != source_key, 'RECOVERY_BACKUP_KEY_CUSTODY')
        (test_keys if split == 'TEST_BENIGN' else development_keys).update((key, source_key))
        original_keys.add(source_key)
        backup_keys.add(key)
        records = run['files']
        require(type(records) is list and 0 < len(records) <= 16384, 'RECOVERY_FILES')
        names = set()
        coverage = set()
        total = 0
        for file in records:
            require(type(file) is dict and set(file) == {'path', 'category', 'sha256', 'bytes'}, 'RECOVERY_FILE_SHAPE')
            name, category, digest, n = (file[k] for k in ('path', 'category', 'sha256', 'bytes'))
            require(type(name) is str and all(s not in {'', '.', '..'} for s in name.split('/'))
                    and ':' not in name and '\\' not in name and name.casefold() not in names
                    and category in REQUIRED and type(digest) is str and SHA256.fullmatch(digest) is not None
                    and type(n) is int and n >= 0, 'RECOVERY_FILE_BINDING')
            names.add(name.casefold())
            coverage.add(category)
            total += n
        require(coverage == REQUIRED and total > 0, 'RECOVERY_REQUIRED_ARTIFACTS')
        totals[split] += total
        largest_restore = max(largest_restore, total)
    require(splits == expected_splits and not development_keys & test_keys
            and not original_keys & backup_keys, 'RECOVERY_SPLIT_CUSTODY')
    stored = sum(totals.values()) + backup_encryption_overhead_bytes + backup_filesystem_reserve_bytes
    restore = largest_restore + restore_workspace_overhead_bytes
    return {'payload_bytes_by_split': dict(totals), 'backup_destination_bytes': stored,
            'separate_restore_workspace_bytes': restore,
            'minimum_destination_bytes': stored + (restore if same_independent_device_for_restore else 0),
            'independent_restoration_verified': False}
