import {QueryClient,QueryClientProvider} from '@tanstack/react-query';
import {cleanup,fireEvent,render,screen,waitFor} from '@testing-library/react';
import {BrowserRouter} from 'react-router-dom';
import {afterEach,beforeEach,describe,expect,it,vi} from 'vitest';
import {App} from './App';
import {TokenResponse,session} from './api';
import replay from '../../sentinel-core/src/main/resources/research/replay-n-r2.json';

const tokens=(accessToken='test-access-token',refreshToken='test-refresh-token'):TokenResponse=>({accessToken,refreshToken,accessTokenExpiresAt:'2026-08-13T10:10:00Z',refreshTokenExpiresAt:'2026-08-14T10:00:00Z'});

const campaign={campaignId:'10000000-0000-0000-0000-000000000001',attackFamily:'CREDENTIAL_STUFFING',lifecycleStatus:'ACTIVE',attackStage:'CREDENTIAL_ATTACK',riskScore:55,severity:'HIGH',firstObservedAt:'2026-08-13T10:00:00Z',lastObservedAt:'2026-08-13T10:05:00Z',detectionCount:31,response:{decision:'TEMPORARY_RATE_LIMIT',reasonCodes:['HIGH_RISK_CREDENTIAL_ATTACK'],executionStatus:'APPLIED',enforcementStatus:'ACTIVE'}};
const page={items:[campaign],page:{number:0,size:20,totalElements:1,totalPages:1}};
const detail={campaign:{...campaign,revision:31},riskExplanation:{score:55,severity:'HIGH',factors:['CREDENTIAL_STUFFING_BASE','DISTRIBUTED_PATTERN','SUSTAINED_ACTIVITY']},detectionSummary:{total:31,primaryPatterns:{CONCENTRATED:25,DISTRIBUTED:4,SUCCESS_TRANSITION:2}},recentDetections:[{detectionId:'20000000-0000-0000-0000-000000000001',occurredAt:'2026-08-13T10:04:00Z',primaryPattern:'SUCCESS_TRANSITION',matchedRules:['CREDENTIAL_STUFFING_SUCCESS_TRANSITION_V1','CREDENTIAL_STUFFING_DISTRIBUTED_V1'],reasonCodes:['SUCCESS_AFTER_BROAD_FAILURE'],sourceIp:'203.0.113.42',explanationAvailable:true,evidence:[{rule_id:'CREDENTIAL_STUFFING_SUCCESS_TRANSITION_V1',metric:'success_after_failure',observed:true,operator:'==',threshold:true}]}],timeline:[{type:'CAMPAIGN_FIRST_OBSERVED',occurredAt:'2026-08-13T10:00:00Z',referenceId:campaign.campaignId},{type:'RESPONSE_RESULT',occurredAt:'2026-08-13T10:05:10Z',referenceId:'30000000-0000-0000-0000-000000000001'}],response:{decision:{sourceCampaignEventId:'40000000-0000-0000-0000-000000000001',campaignRevision:31,action:'TEMPORARY_RATE_LIMIT',reasonCodes:['HIGH_RISK_CREDENTIAL_ATTACK'],targetCount:1,decidedAt:'2026-08-13T10:05:00Z'},commands:[{commandId:'30000000-0000-0000-0000-000000000001',campaignRevision:31,action:'TEMPORARY_RATE_LIMIT',targetType:'SOURCE_IP',target:'203.0.113.42',scope:'AUTHENTICATION_LOGIN',limit:5,windowSeconds:60,ttlSeconds:300,issuedAt:'2026-08-13T10:05:00Z',executionResult:'APPLIED',effectiveAction:'TEMPORARY_RATE_LIMIT',executedAt:'2026-08-13T10:05:10Z',expiresAt:'2026-08-13T10:10:10Z',resultReason:'POLICY_APPLIED',enforcementStatus:'NO_LONGER_ACTIVE'}]}};

function response(body:unknown,status=200){return Promise.resolve(new Response(JSON.stringify(body),{status,headers:{'Content-Type':'application/json'}}))}
function renderApp(path='/security'){window.history.pushState({},'',path);const client=new QueryClient({defaultOptions:{queries:{retry:false}}});const rendered=render(<QueryClientProvider client={client}><BrowserRouter><App/></BrowserRouter></QueryClientProvider>);return {...rendered,client}}

describe('Security Console',()=>{
  beforeEach(()=>{session.save(tokens())});
  afterEach(()=>{cleanup();session.clear();vi.restoreAllMocks()});

  it('shows the pinned research case without converting an unavailable score to CLEAR or offering response actions',async()=>{
    const fetchMock=vi.fn((input)=>String(input).endsWith('/research-replays')?response([replay]):response(replay));
    vi.stubGlobal('fetch',fetchMock);
    renderApp('/security/research-replays');
    expect(await screen.findByRole('heading',{name:'Research score inspection'})).toBeInTheDocument();
    expect(screen.getByText(/Stored, qualified case results/)).toBeInTheDocument();
    expect(screen.getByText(replay.caseId)).toBeInTheDocument();
    expect(screen.getByText(/NATIVE_QUANTILE_ORDER_INVALID_NO_SORT_OR_INTERPOLATION/)).toBeInTheDocument();
    expect(screen.getAllByText(/NONE_RESEARCH_ONLY/)).toHaveLength(1);
    expect(screen.queryByRole('button',{name:/block|rate limit/i})).not.toBeInTheDocument();
    expect(fetchMock.mock.calls.some(([input])=>String(input).endsWith(`/research-replays/${replay.caseId}`))).toBe(true);
  });

  it('renders the overview and campaign list from real API contracts',async()=>{
    vi.stubGlobal('fetch',vi.fn((input)=>String(input).endsWith('/overview')?response({activeCampaigns:1,criticalCampaigns:0,activeResponses:1}):response(page)));
    renderApp();
    expect(await screen.findByRole('heading',{name:'Security Overview'})).toBeInTheDocument();
    expect(screen.getByText('Credential Stuffing')).toBeInTheDocument();
    expect(screen.getByText('Risk 55')).toBeInTheDocument();
    expect(screen.getByText('31 detections')).toBeInTheDocument();
  });

  it('distinguishes an empty result from an API failure',async()=>{
    vi.stubGlobal('fetch',vi.fn((input)=>String(input).endsWith('/overview')?response({activeCampaigns:0,criticalCampaigns:0,activeResponses:0}):response({...page,items:[],page:{...page.page,totalElements:0,totalPages:0}})));
    const first=renderApp();
    expect(await screen.findByRole('heading',{name:'No active campaigns'})).toBeInTheDocument();
    first.unmount();
    vi.stubGlobal('fetch',vi.fn(()=>response({message:'database unavailable'},503)));
    renderApp();
    expect(await screen.findByRole('heading',{name:'Campaign data unavailable'})).toBeInTheDocument();
    expect(screen.queryByText('No active campaigns')).not.toBeInTheDocument();
  });

  it('renders one campaign as progression, evidence, explainable risk, and response',async()=>{
    vi.stubGlobal('fetch',vi.fn(()=>response(detail)));
    renderApp(`/security/campaigns/${campaign.campaignId}`);
    expect(await screen.findByRole('heading',{name:'Attack Progression'})).toBeInTheDocument();
    expect(screen.getByRole('heading',{name:'Detection Evidence'})).toBeInTheDocument();
    expect(screen.getByRole('heading',{name:'Explainable Risk'})).toBeInTheDocument();
    expect(screen.getByRole('heading',{name:'Automated Response'})).toBeInTheDocument();
    expect(screen.getByText('Operational risk')).toBeInTheDocument();
    expect(screen.getByText('Distributed Pattern')).toBeInTheDocument();
    expect(screen.getAllByText('Success Transition').length).toBeGreaterThan(0);
  });

  it('keeps historical APPLIED separate from expired current enforcement',async()=>{
    vi.stubGlobal('fetch',vi.fn(()=>response(detail)));
    renderApp(`/security/campaigns/${campaign.campaignId}`);
    expect(await screen.findByRole('heading',{name:'Applied'})).toBeInTheDocument();
    expect(screen.getAllByText('No longer active').length).toBeGreaterThan(0);
    expect(screen.getByText('5 requests / 60 seconds')).toBeInTheDocument();
    expect(screen.queryByText('Expired command')).not.toBeInTheDocument();
  });

  it('renders alert-only safe degradation without calling it execution failure',async()=>{
    const alert={...detail,response:{decision:{...detail.response.decision,action:'ALERT_ONLY',reasonCodes:['NO_SAFE_RESPONSE_TARGET'],targetCount:0},commands:[]}};
    vi.stubGlobal('fetch',vi.fn(()=>response(alert)));
    renderApp(`/security/campaigns/${campaign.campaignId}`);
    expect(await screen.findByRole('heading',{name:'Alert Only'})).toBeInTheDocument();
    expect(screen.getByText('No safe response target')).toBeInTheDocument();
    expect(screen.getByText('Alert-only decisions intentionally create no enforcement command.')).toBeInTheDocument();
    expect(screen.queryByText('Failed')).not.toBeInTheDocument();
  });

  it('renders a tenant-safe not-found state',async()=>{
    vi.stubGlobal('fetch',vi.fn(()=>response({message:'Security campaign was not found'},404)));
    renderApp(`/security/campaigns/${campaign.campaignId}`);
    expect(await screen.findByRole('heading',{name:'Campaign not found'})).toBeInTheDocument();
  });

  it('renders historical explanation as unavailable rather than fake empty evidence',async()=>{
    const legacy={...detail,recentDetections:[{...detail.recentDetections[0],matchedRules:[],reasonCodes:[],explanationAvailable:false,evidence:null}]};
    vi.stubGlobal('fetch',vi.fn(()=>response(legacy)));
    renderApp(`/security/campaigns/${campaign.campaignId}`);
    expect(await screen.findByText('Detailed detection evidence unavailable')).toBeInTheDocument();
    expect(screen.getByText('This detection predates persisted explanation details.')).toBeInTheDocument();
    expect(screen.queryByText('No matched rules recorded')).not.toBeInTheDocument();
  });

  it('rotates the refresh credential once and retries an expired access token',async()=>{
    const refreshed=tokens('rotated-access','rotated-refresh');
    let protectedCalls=0;
    const fetchMock=vi.fn((input)=>{
      const url=String(input);
      if(url.endsWith('/auth/refresh'))return response(refreshed);
      if(url.includes('/api/security')){
        protectedCalls++;
        if(protectedCalls<=2)return response({},401);
        return url.endsWith('/overview')?response({activeCampaigns:1,criticalCampaigns:0,activeResponses:1}):response(page);
      }
      return response({},404);
    });
    vi.stubGlobal('fetch',fetchMock);
    renderApp();
    expect(await screen.findByRole('heading',{name:'Security Overview'})).toBeInTheDocument();
    expect(fetchMock.mock.calls.filter(([input])=>String(input).endsWith('/auth/refresh'))).toHaveLength(1);
    expect(session.token()).toBe('rotated-access');
    expect(session.refreshToken()).toBe('rotated-refresh');
  });

  it('clears protected cache and returns to login when refresh fails',async()=>{
    vi.stubGlobal('fetch',vi.fn((input)=>String(input).endsWith('/auth/refresh')?response({message:'invalid session'},401):response({},401)));
    const {client}=renderApp();
    client.setQueryData(['tenant-a-secret'],{campaignId:'private'});
    expect(await screen.findByRole('heading',{name:'Sign in'})).toBeInTheDocument();
    await waitFor(()=>expect(client.getQueryData(['tenant-a-secret'])).toBeUndefined());
    expect(session.token()).toBeNull();
    expect(session.refreshToken()).toBeNull();
  });

  it('calls server logout and clears the protected cache immediately',async()=>{
    const fetchMock=vi.fn((input)=>String(input).endsWith('/auth/logout')?Promise.resolve(new Response(null,{status:204})):String(input).endsWith('/overview')?response({activeCampaigns:1,criticalCampaigns:0,activeResponses:1}):response(page));
    vi.stubGlobal('fetch',fetchMock);
    const {client}=renderApp();
    expect(await screen.findByRole('heading',{name:'Security Overview'})).toBeInTheDocument();
    client.setQueryData(['tenant-a-secret'],{campaignId:'private'});
    fireEvent.click(screen.getByRole('button',{name:'Sign out'}));
    expect(await screen.findByRole('heading',{name:'Sign in'})).toBeInTheDocument();
    expect(client.getQueryData(['tenant-a-secret'])).toBeUndefined();
    await waitFor(()=>expect(fetchMock.mock.calls.some(([input])=>String(input).endsWith('/auth/logout'))).toBe(true));
  });
});
