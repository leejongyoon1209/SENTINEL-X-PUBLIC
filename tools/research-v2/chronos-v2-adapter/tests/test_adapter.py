"""CPU structural qualification; synthetic custody is never live evidence."""
from __future__ import annotations
from copy import deepcopy
from dataclasses import replace
from datetime import timedelta
from pathlib import Path
import ast
import hashlib
import json
import uuid

import pytest

from adapter import (
    AdapterError, FEATURES, TrainingBatch, SOURCES,
    build_context, build_target, chronos_handoff, context_document,
    decode_context, read_context_only, require_numeric_context,
)
from sentinel_dataset_v2.canonical import canonical_bytes
from sentinel_dataset_v2.constants import Availability as A
from sentinel_dataset_v2.reduction import ReconciledCoverage, ReductionSlot
from sentinel_dataset_v2.telemetry import CanonicalTelemetryEvent
from test_assembly import D, RUN, TENANT, documents

ROOT = Path(__file__).resolve().parents[4]


def fixture_batch() -> TrainingBatch:
    result=[]
    for i in range(61):
        for doc in documents()[:5]:
            p=deepcopy(doc['source_payload'])
            t=D-timedelta(minutes=60-i)+timedelta(seconds=1)
            e=CanonicalTelemetryEvent(RUN,doc['telemetry_source'],str(uuid.uuid5(uuid.NAMESPACE_DNS,f'synthetic:{i}:{doc["telemetry_source"]}')),
                t,t+timedelta(seconds=1),'OBSERVED',deepcopy(doc['correlation']),p,hashlib.sha256(canonical_bytes(p)).hexdigest())
            result.append(e)
    return TrainingBatch(tuple(result),TENANT,RUN,('account-v2','run-epoch-001'),'a'*64,'TRAIN_NORMAL')


class SyntheticLedger:
    """Explicitly synthetic independent upstream boundary held outside documents.

    Separate producer/collector fixture inventories and custody pins are matched
    before returning existing ReconciledCoverage. No operational trust inferred.
    The actual signed P1/P2/custody integration is tested separately below.
    """
    def __init__(self,batch):
        self.rows={};self.pins={}
        for target in (False,True):
            start=D if target else D-timedelta(hours=1)
            cutoff=D+timedelta(seconds=180)if target else D
            for i in range(1 if target else 60):
                b=start+timedelta(minutes=i)
                for source in SOURCES[:5]:
                    es=tuple(e for e in batch.events if e.telemetry_source==source and b<=e.event_time<b+timedelta(minutes=1)and e.ingest_time<=cutoff)
                    slot=ReductionSlot(source,es,b,b+timedelta(minutes=1),cutoff,batch.scope_sha256,batch.tenant,
                        __import__('sentinel_dataset_v2.constants',fromlist=['ViewType']).ViewType.TENANT,batch.account_epoch,'OBSERVED')
                    ids=slot.identities()
                    value={'binding':slot.binding(),'producer':ids,'collector':ids,
                        'generated':cutoff.isoformat(),'durable':cutoff.isoformat(),'known':cutoff.isoformat(),
                        'state':'OBSERVED'if es else'OBSERVED_EMPTY'}
                    raw=json.dumps(value,sort_keys=True).encode();self.rows[slot.binding()]=raw
                    self.pins[slot.binding()]=hashlib.sha256(raw).hexdigest()

    def __call__(self,slot):
        from datetime import datetime
        raw=self.rows.get(slot.binding())
        if raw is None:return None
        assert hashlib.sha256(raw).hexdigest()==self.pins[slot.binding()], 'SYNTHETIC_CUSTODY_TAMPER'
        row=json.loads(raw)
        generated,durable,known=(datetime.fromisoformat(row[k])for k in ('generated','durable','known'))
        assert generated<=durable<=known,'SYNTHETIC_CUSTODY_TIME_ORDER'
        if known>slot.cutoff:return None
        ids=tuple(tuple(x)for x in row['producer'])
        assert ids==tuple(tuple(x)for x in row['collector'])==slot.identities(),'SYNTHETIC_INVENTORY_MISMATCH'
        return ReconciledCoverage(slot.binding(),ids,A(row['state']),self.pins[slot.binding()])

    def change(self,key,field,value,*,repin=False):
        row=json.loads(self.rows[key]);row[field]=value
        self.rows[key]=json.dumps(row,sort_keys=True).encode()
        if repin:self.pins[key]=hashlib.sha256(self.rows[key]).hexdigest()


@pytest.fixture(scope='module')
def batch():return fixture_batch()


def test_full_60_context_one_target_actual_reducers(batch):
    ledger=SyntheticLedger(batch)
    context,ca=build_context(batch,D,coverage=ledger)
    target,ta=build_target(batch,D,coverage=ledger)
    assert len(context.values)==60 and len(target.values)==1
    assert all(len(r)==24 for r in context.values)
    assert ca.included==300 and ta.included==5
    assert all(row[4]==1 for row in context.values)
    assert target.values[0][4]==1
    require_numeric_context(context)
    with pytest.raises(AdapterError,match='CHRONOS_API_MASK_BRIDGE_NOT_QUALIFIED'):chronos_handoff(context)


@pytest.mark.parametrize('state',['UNKNOWN','FAILED_COLLECTION','NOT_INSTRUMENTED','NOT_APPLICABLE'])
def test_partial_missing_status_and_mask_are_distinct(batch,state):
    ledger=SyntheticLedger(batch)
    key=next(k for k,v in ledger.rows.items()if json.loads(v)['producer'][0][0]=='HTTP_REQUEST')
    ledger.change(key,'state',state,repin=True)
    frame,_=build_context(batch,D,coverage=ledger)
    assert frame.values[0][4]is None and frame.availability[0][4]==state and frame.mask[0][4]is False
    assert frame.values[1][4]==1 and frame.mask[1][4]is True


def test_all_missing_explicitly_refuses_before_any_model_boundary(batch):
    frame,_=build_context(batch,D)
    assert not any(any(row)for row in frame.mask)
    with pytest.raises(AdapterError,match='ALL_CONTEXT_VALUES_UNAVAILABLE'):chronos_handoff(frame)


def test_independently_observed_empty_distinct_from_unknown(batch):
    empty=replace(batch,events=())
    frame,_=build_context(empty,D,coverage=SyntheticLedger(empty))
    assert frame.values[0][4]==0 and frame.availability[0][4]=='OBSERVED_EMPTY'and frame.mask[0][4]
    unknown,_=build_context(empty,D)
    assert unknown.values[0][4]is None and unknown.availability[0][4]=='UNKNOWN'


@pytest.mark.parametrize('phase,delta,expected',[
    ('context',0,1),('context',1,0),('target',0,1),('target',1,0),
])
def test_ingest_D_and_D180_exact_boundary(batch,phase,delta,expected):
    base=next(e for e in batch.events if e.telemetry_source=='HTTP_REQUEST')
    event_time=D-timedelta(seconds=1)if phase=='context'else D+timedelta(seconds=59)
    cutoff=D if phase=='context'else D+timedelta(seconds=180)
    changed=replace(batch,events=(replace(base,event_time=event_time,ingest_time=cutoff+timedelta(microseconds=delta)),))
    fn=build_context if phase=='context'else build_target
    _,audit=fn(changed,D)
    assert audit.included==expected and audit.late==1-expected


@pytest.mark.parametrize('at,context_count,target_count',[
    (-3600000001,0,0),(-3600000000,1,0),(-1,1,0),(0,0,1),(59999999,0,1),(60000000,0,0),
])
def test_event_time_half_open_boundary(batch,at,context_count,target_count):
    e=next(e for e in batch.events if e.telemetry_source=='HTTP_REQUEST')
    e=replace(e,event_time=D+timedelta(microseconds=at),ingest_time=D)
    b=replace(batch,events=(e,))
    assert build_context(b,D)[1].included==context_count
    assert build_target(b,D)[1].included==target_count


def test_future_context_or_target_does_not_change_context(batch):
    first,_=build_context(batch,D)
    future=replace(batch.events[0],event_id='synthetic-future',event_time=D+timedelta(days=1),ingest_time=D+timedelta(days=1))
    modified,_=build_context(replace(batch,events=batch.events+(future,)),D)
    assert first==modified


def test_reordering_original_events_keeps_time_grid_and_source_meaning(batch):
    ledger=SyntheticLedger(batch)
    forward,_=build_context(batch,D,coverage=ledger)
    reversed_frame,_=build_context(replace(batch,events=tuple(reversed(batch.events))),D,coverage=ledger)
    assert forward==reversed_frame


@pytest.mark.parametrize('case',['tenant','run','source','duplicate','naive-time'])
def test_original_scope_and_identity_boundaries(batch,case):
    e=batch.events[0]
    if case=='tenant':e=replace(e,correlation={**e.correlation,'tenant_id':'synthetic-other'})
    elif case=='run':e=replace(e,collection_run_id='synthetic-other')
    elif case=='source':e=replace(e,telemetry_source='CLIENT_CSP')
    elif case=='naive-time':e=replace(e,event_time=e.event_time.replace(tzinfo=None))
    changed=replace(batch,events=(e,e)if case=='duplicate'else(e,))
    with pytest.raises(AdapterError):build_context(changed,D)


def test_future_custody_excluded_and_tampered_custody_rejected(batch):
    ledger=SyntheticLedger(batch)
    for key,raw in list(ledger.rows.items()):
        row=json.loads(raw)
        if row['known']==D.isoformat():ledger.change(key,'known',(D+timedelta(microseconds=1)).isoformat(),repin=True)
    frame,_=build_context(batch,D,coverage=ledger)
    assert not any(any(row)for row in frame.mask)
    ledger=SyntheticLedger(batch)
    key=next(iter(ledger.rows));ledger.change(key,'state','OBSERVED_EMPTY')
    with pytest.raises(AssertionError,match='CUSTODY_TAMPER'):build_context(batch,D,coverage=ledger)


@pytest.mark.parametrize('field,value,code',[
    ('membership','VALIDATION_NORMAL','TRAIN_ONLY_ACCESS'),
    ('membership','TEST_BENIGN','TRAIN_ONLY_ACCESS'),
    ('canonical_version','1.0.0','CANONICAL_SCHEMA_MISMATCH'),
    ('feature_spec_sha256','0'*64,'FEATURE_SPEC_MISMATCH'),
    ('feature_order',FEATURES[::-1],'FEATURE_ORDER_MISMATCH'),
])
def test_split_schema_feature_and_order_fail_closed(batch,field,value,code):
    with pytest.raises(AdapterError,match=code):build_context(replace(batch,**{field:value}),D)


@pytest.mark.parametrize('field',['tenant_id','account_id','request_id','event_id','split','truth_class','target_values','diagnostic_values'])
def test_extra_identifiers_labels_diagnostics_target_forbidden(batch,field):
    doc=context_document(build_context(batch,D)[0]);doc[field]='synthetic-forbidden'
    with pytest.raises(AdapterError,match='FIELD_ALLOWLIST'):decode_context(doc)


@pytest.mark.parametrize('value',[True,'synthetic-tenant-id',float('nan'),float('inf')])
def test_nonnumeric_or_nonfinite_cannot_be_model_values(batch,value):
    doc=json.loads(json.dumps(context_document(build_context(batch,D)[0])))
    doc['values'][0][4]=value;doc['availability'][0][4]='OBSERVED';doc['mask'][0][4]=True
    with pytest.raises(AdapterError,match='NONNUMERIC_OR_NONFINITE'):decode_context(doc)


def test_unknown_cannot_be_zero_and_mask_cannot_claim_usable(batch):
    doc=json.loads(json.dumps(context_document(build_context(batch,D)[0])))
    doc['values'][0][4]=0
    with pytest.raises(AdapterError,match='UNAVAILABLE_VALUE_MUST_BE_NULL'):decode_context(doc)
    doc['values'][0][4]=None;doc['mask'][0][4]=True
    with pytest.raises(AdapterError,match='MASK_STATUS_MISMATCH'):decode_context(doc)


def test_target_type_and_target_file_unreadable_to_context_runner(batch,tmp_path):
    target,_=build_target(batch,D)
    with pytest.raises(AdapterError,match='CONTEXT_ONLY_REQUIRED'):chronos_handoff(target)
    for relative in ('restricted-targets/candidate.json','evaluation-targets/candidate.json','../truth.json'):
        with pytest.raises(PermissionError):read_context_only(tmp_path,relative,expected_sha256='0'*64)
    (tmp_path/'model-inputs').mkdir()
    p=tmp_path/'model-inputs/candidate.json'
    p.write_text(json.dumps(context_document(build_context(batch,D)[0])))
    assert read_context_only(tmp_path,'model-inputs/candidate.json',expected_sha256=hashlib.sha256(p.read_bytes()).hexdigest())==build_context(batch,D)[0]


def test_context_artifact_requires_external_expected_hash(batch,tmp_path):
    (tmp_path/'model-inputs').mkdir()
    p=tmp_path/'model-inputs/candidate.json'
    doc=json.loads(json.dumps(context_document(build_context(batch,D)[0])))
    p.write_text(json.dumps(doc))
    pin=hashlib.sha256(p.read_bytes()).hexdigest()
    doc['values'][0][4]=999;doc['availability'][0][4]='OBSERVED';doc['mask'][0][4]=True
    p.write_text(json.dumps(doc))
    with pytest.raises(AdapterError,match='MODEL_DOCUMENT_SHA256'):
        read_context_only(tmp_path,'model-inputs/candidate.json',expected_sha256=pin)


def test_no_model_import_call_or_v1_module_dependency():
    source=(ROOT/'tools/research-v2/chronos-v2-adapter/adapter.py').read_text()
    tree=ast.parse(source)
    names=[]
    for n in ast.walk(tree):
        if isinstance(n,ast.Import):names.extend(a.name for a in n.names)
        elif isinstance(n,ast.ImportFrom):names.append(n.module or '')
        elif isinstance(n,ast.Call)and isinstance(n.func,ast.Attribute):
            assert n.func.attr not in {'predict','fit','from_pretrained','generate'}
    assert not any(n.split('.')[0]in {'torch','chronos','experiment','train_chronos'}for n in names)


def test_existing_proposal_24_positions_and_hash_remain_identical():
    raw=(ROOT/'tools/research-v2/dataset-v2/config/feature-spec-v2.0.1.yaml').read_bytes()
    assert hashlib.sha256(raw).hexdigest()=='bfdef7e0ef2ea2480d3ec1432152b6e920b2d65a7f4fa024cb59433148c05d8a'
    assert tuple(f['id']for f in json.loads(raw)['features'])==FEATURES


def test_existing_v1_functions_reject_v2_shape_without_model_import():
    # Compile ONLY the existing CPU shape helpers; no v1 data or experiment runs.
    import numpy as np
    original=ast.parse((ROOT/'tools/research-v2/foundation-training/experiment.py').read_text())
    nodes=[n for n in original.body if isinstance(n,ast.FunctionDef)and n.name in {'contexts','channels'}]
    module=ast.Module(body=nodes,type_ignores=[])
    ns={'np':np,'Array':np.ndarray}
    exec(compile(ast.fix_missing_locations(module),'original-v1-shape-helpers','exec'),ns)
    assert ns['contexts'](np.zeros((1,7,24))).shape==(1,7,23)
    assert ns['channels'](np.zeros((1,24,7))).shape==(1,7,24)
    with pytest.raises(ValueError,match='MODEL_SHAPE'):ns['contexts'](np.zeros((1,24,60)))

