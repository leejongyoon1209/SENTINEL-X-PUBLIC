"""Existing signed cut/P1/P2 to actual adapter: synthetic fixture only."""
from dataclasses import asdict
from pathlib import Path

from adapter import TrainingBatch, build_context
from sentinel_dataset_v2.canonical import canonical_sha256
from sentinel_dataset_v2.cut_custody import attach_cut_verifier
from test_cut_custody import prepared


def test_existing_signed_p1_p2_custody_result_enters_adapter(tmp_path: Path,monkeypatch):
    from test_journal_coverage import PREFLIGHT
    monkeypatch.syspath_prepend(str(PREFLIGHT))
    provider,s,policy,segments,_,_,signed=prepared(tmp_path,native_journals=True)
    attach_cut_verifier(provider,policy,canonical_sha256(asdict(policy)),(signed(),),segments)
    batch=TrainingBatch(s.events,s.tenant,provider.bindings.collection_run_id,s.account_epoch,s.scope,'TRAIN_NORMAL')
    # The sole fixture cut is for one slot. Missing cuts for other 59 slots and
    # Sources remain UNKNOWN, never copied or relabelled into complete coverage.
    def exact_only(requested):
        return provider(requested)if requested.binding()==s.binding()else None
    frame,audit=build_context(batch,provider.times.decision_time,coverage=exact_only)
    index=int((s.start-(provider.times.decision_time-__import__('datetime').timedelta(hours=1))).total_seconds()//60)
    assert 0<=index<60 and frame.values[index][4]==1 and frame.mask[index][4]
    assert sum(row[4]is not None for row in frame.values)==1
    assert audit.included==1
