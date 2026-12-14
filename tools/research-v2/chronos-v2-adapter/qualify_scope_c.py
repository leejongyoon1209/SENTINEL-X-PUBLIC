"""Pinned TRAIN-only real-data qualification. No model call or raw re-audit."""
from __future__ import annotations
from collections import Counter
from dataclasses import asdict
from datetime import datetime
from pathlib import Path
import argparse,hashlib,json,os

from adapter import AdapterError, TrainingBatch, build_context, build_target, chronos_handoff, context_document
from sentinel_dataset_v2.canonical import canonical_sha256
from sentinel_dataset_v2.telemetry import CanonicalTelemetryEvent

ROOT=Path(__file__).resolve().parents[3]
ANALYSIS=ROOT/'.tmp-dv2-scope-c-feasibility-20261108-a'
BASE=ROOT/'.v2-scope-b-20261105-a/raw-runtime'
RAW=BASE/'export-only-20261105-a/collector-run'
AUDIT=BASE/'audit-only-read-bound-20261106-a'
sha=lambda b:hashlib.sha256(b).hexdigest()
parse=lambda s:datetime.fromisoformat(s.replace('Z','+00:00'))
PINS={
    ANALYSIS/'feasibility-summary.json':'5f6306215424232c6e26cccedc219251a7af67427327fbc9794009485f1cf4c4',
    ANALYSIS/'train-bucket-diagnostics.json':'89b4b0bd3694f36293ab048bce264802c2c2731978c140c548f257c50597ef25',
    AUDIT/'split-references.json':'1d3f45b500f85b6c0779a92c5d9cddf35b3528bafe9586340e396da8752a1a42',
    AUDIT/'export-receipt.json':'11a1172f945c9a695ac0e122c4da4e2676f4534ec387c6d357ec323c08c5f9d1',
    AUDIT/'raw-audit.json':'9aaf88113b0af548e34f10a07f0fb19f130dab9e21475e9827a9237dd3e2963d',
    RAW/'manifest.json':'b3472578bc7289efe9b73464a1453eb362ba3fb9b2b44ee2c3da1662dfe58dd3',
}


def qualify(output: Path) -> dict:
    assert not output.exists(),'FRESH_OUTPUT_REQUIRED'
    inputs={p:p.read_bytes()for p in PINS}
    assert all(sha(inputs[p])==pin for p,pin in PINS.items()),'INPUT_PIN_CHANGED'
    summary=json.loads(inputs[ANALYSIS/'feasibility-summary.json'])
    diagnostic=json.loads(inputs[ANALYSIS/'train-bucket-diagnostics.json'])['rows']
    refs=json.loads(inputs[AUDIT/'split-references.json'])['references']
    refs=[r for r in refs if r['split']=='TRAIN_NORMAL']
    assert len(refs)==1857
    windows=[w for w in summary['windows']if w['split']=='TRAIN_NORMAL']
    assert len(windows)==3 and {w['block']for w in windows}=={'normal-1','normal-2','normal-3'}
    manifest=json.loads(inputs[RAW/'manifest.json']);pins={r['path']:r for r in manifest['files']}
    output.mkdir()
    for name in ('model-inputs','restricted-targets','restricted-diagnostics','restricted-provenance'):(output/name).mkdir()
    def write(path,obj):
        with path.open('x',encoding='utf-8')as f:json.dump(obj,f,indent=2,allow_nan=False);f.write('\n')
    selected=[];identities=[];tenants=set();snapshot=[];source_lineage=[]
    for i,r in enumerate(refs,1):
        relative=Path(r['path']);assert not relative.is_absolute()and '..'not in relative.parts
        p=RAW/relative
        with p.open('rb')as f:
            a=os.fstat(f.fileno());raw=f.read(a.st_size+1);b=os.fstat(f.fileno())
        identity=lambda st:(st.st_dev,st.st_ino,st.st_size,st.st_mtime_ns)
        assert identity(a)==identity(b)and len(raw)==a.st_size==pins[r['path']]['bytes']
        assert sha(raw)==pins[r['path']]['sha256']
        e=json.loads(raw)
        assert e['event_id']==r['event_id']and e['telemetry_source']==r['source']
        assert e['canonical_schema_version']=='2.0.0'and e['collection_run_id']==manifest['collection_run_id']
        assert all(ctx is None or ctx==manifest['pseudonym_epochs'][kind]for kind,ctx in e['pseudonym_contexts'].items())
        tenants.add(e['correlation']['tenant_id']);assert None not in tenants
        selected.append(CanonicalTelemetryEvent(e['collection_run_id'],e['telemetry_source'],e['event_id'],parse(e['event_time']),parse(e['ingest_time']),e['availability'],e['correlation'],e['source_payload'],e['source_payload_sha256']))
        identities.append((p,identity(a)));snapshot.append({'path':r['path'],'sha256':sha(raw)})
        source_lineage.append((r['block_id'],e['telemetry_source'],e['event_time'],e['ingest_time'],sha(raw)))
        if i%600==0:print(json.dumps({'stage':'TRAIN_ONLY_ORIGINAL_LINKAGE','events':i}),flush=True)
    assert len(tenants)==1
    epoch=manifest['pseudonym_epochs']['account']
    scope=canonical_sha256({'manifest':PINS[RAW/'manifest.json'],'train_file_set':snapshot})
    batch=TrainingBatch(tuple(selected),next(iter(tenants)),manifest['collection_run_id'],
        (epoch['key_version'],epoch['key_epoch']),scope,'TRAIN_NORMAL')
    result=[]
    for i,w in enumerate(windows,1):
        context,ca=build_context(batch,parse(w['decision_time']))
        target,ta=build_target(batch,parse(w['decision_time']))
        assert ca.included==w['context_attributed_events']==602 and ta.included==w['target_attributed_events']==17
        assert ca.late==ta.late==0
        code=None
        try:chronos_handoff(context)
        except AdapterError as error:code=str(error)
        assert code=='ALL_CONTEXT_VALUES_UNAVAILABLE'
        assert all(v is None for row in context.values for v in row)
        assert all(v is None for row in target.values for v in row)
        old=[r for r in diagnostic if r['block']==w['block']]
        assert len(old)==61*24
        old=sorted(old,key=lambda r:(r['bucket_start_utc'],r['position']))
        for index in range(61):
            actual=context if index<60 else target
            j=index if index<60 else 0
            assert tuple(r['actual_reducer_availability']for r in old[index*24:(index+1)*24])==actual.availability[j]
        write(output/'model-inputs'/f'candidate-{i}.json',context_document(context))
        write(output/'restricted-targets'/f'candidate-{i}.json',{'schema':'NONCANONICAL_EVALUATOR_TARGET_ONLY',**asdict(target)})
        write(output/'restricted-diagnostics'/f'candidate-{i}.json',{'status':'OBSERVED_SUBSET_ARITHMETIC_NOT_OFFICIAL_FEATURES','rows':old})
        lineage=sorted(x[1:]for x in source_lineage if x[0]==w['block'])
        lineage_hash=sha(json.dumps(lineage,separators=(',',':')).encode())
        write(output/'restricted-provenance'/f'candidate-{i}.json',{
            'context_start':w['context_start'],'decision_time':w['decision_time'],'target_end':w['target_end'],
            'target_cutoff':w['target_ingest_cutoff'],'source_time_lineage_sha256':lineage_hash,
            'run_epoch_binding_verified':True,'source_events':len(lineage),'scope_sha256':scope})
        context_states=Counter(v for row in context.availability for v in row)
        target_states=Counter(v for row in target.availability for v in row)
        result.append({'candidate':i,'context_shape':[60,24],'target_shape':[1,24],
            'layout':'PROVISIONAL_BUCKET_FEATURE_NOT_RESEARCH_FREEZE','selection_context':asdict(ca),'selection_target':asdict(ta),
            'context_states':dict(context_states),'target_states':dict(target_states),
            'model_handoff':'REFUSED','safe_code':code,'actual_model_calls':0,
            'diagnostic_numeric_cells':sum(r['observed_subset_diagnostic']is not None for r in old),
            'official_numeric_cells':0})
    for path,old in identities:
        st=path.stat();assert (st.st_dev,st.st_ino,st.st_size,st.st_mtime_ns)==old
    assert all(sha(p.read_bytes())==pin for p,pin in PINS.items())
    report={'status':'REAL_TRAIN_3_STRUCTURAL_CHECKED_MODEL_INPUT_REFUSED','runtime':'NOT_RUNTIME_QUALIFIED',
        'original_train_files_read':1857,'validation_test_raw_files_read':0,
        'input_pins':{str(p.relative_to(ROOT)):pin for p,pin in PINS.items()},
        'source_event_order_and_run_epoch_provenance':'VERIFIED_AGAINST_PINNED_ORIGINALS',
        'source_file_set_sha256':sha(json.dumps(snapshot,sort_keys=True).encode()),
        'candidates':result,'coverage_inferred':False,'formal_eligible_sequences':0,
        'independent_training_examples_claim':False,'model_training_prediction_gpu':False}
    write(output/'qualification.json',report)
    write(output/'files.json',{'files':[{'path':p.relative_to(output).as_posix(),'sha256':sha(p.read_bytes())}for p in sorted(output.rglob('*.json'))]})
    print(json.dumps({'status':report['status'],'TRAIN':3,'official_numeric_cells':0,'actual_model_calls':0}))
    return report


if __name__=='__main__':
    parser=argparse.ArgumentParser();parser.add_argument('--output',required=True,type=Path)
    qualify(parser.parse_args().output)
