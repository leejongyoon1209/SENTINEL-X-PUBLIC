import {useState} from 'react';
import {useQuery} from '@tanstack/react-query';
import {ResearchReplay,securityApi} from './api';

/** Stored study results only. No action, mutation, or operational linkage. */
export function ResearchReplayPage(){
  const [selected,setSelected]=useState('');
  const list=useQuery({queryKey:['research-replays'],queryFn:()=>securityApi<ResearchReplay[]>('/research-replays'),retry:false});
  const caseId=selected||list.data?.[0]?.caseId;
  const detail=useQuery({queryKey:['research-replay',caseId],queryFn:()=>securityApi<ResearchReplay>(`/research-replays/${caseId}`),enabled:Boolean(caseId),retry:false});
  if(list.isLoading||detail.isLoading)return <main role="status">Loading saved research replay…</main>;
  if(list.error)return <main><h1>Research replay unavailable</h1><p>The tenant-scoped read-only replay is disabled or unavailable.</p></main>;
  if(!list.data?.length)return <main><h1>No saved research cases</h1></main>;
  if(detail.error||!detail.data)return <main><h1>Saved case unavailable</h1></main>;
  const data=detail.data;
  if(data.mode!=='SAVED_RESEARCH_REPLAY'||data.operationalAuthority!==false)return <main><h1>Invalid research replay</h1></main>;
  return <main className="research-replay">
    <header className="page-heading"><div><p className="eyebrow">SAVED RESEARCH REPLAY</p><h1>Research score inspection</h1><p>Stored, qualified case results. This view does not create detections, campaigns, risk, or responses.</p></div><span className="read-only">Read only · offline result</span></header>
    <label>Case <select value={data.caseId} onChange={e=>setSelected(e.target.value)}>{list.data.map(c=><option key={c.caseId} value={c.caseId}>{c.caseLabel} · {c.caseRole}</option>)}</select></label>
    <p>Case ID: <code>{data.caseId}</code> · {data.caseRole}</p>
    <p>Evidence: <code>{data.sourceScoreReceiptSha256}</code> · qualification <code>{data.qualifiedReceiptSha256}</code></p>
    <p>Operational links: campaign {data.campaignLinkStatus}; risk {data.riskLinkStatus}; response {data.responseLinkStatus}. LLM explanation: {data.llmExplanationStatus}.</p>
    <div className="research-table-wrap"><table><caption>Frozen research scores and source arithmetic</caption><thead><tr><th>Model</th><th>Method</th><th>Score</th><th>Threshold</th><th>State</th><th>Source scores</th></tr></thead><tbody>{data.arms.map(a=><tr key={`${a.modelId}-${a.method}`}><td>{a.modelId}</td><td>{a.method}</td><td>{a.score===null?'Unavailable':a.score.toPrecision(6)}</td><td>{a.threshold===null?'Unavailable':a.threshold.toPrecision(6)}</td><td>{a.alert}{a.unavailableReason?` · ${a.unavailableReason}`:''}</td><td>{Object.entries(a.sourceScores).map(([source,value])=><span key={source}>{source}: {value.toPrecision(5)}; </span>)}</td></tr>)}</tbody></table></div>
  </main>;
}
