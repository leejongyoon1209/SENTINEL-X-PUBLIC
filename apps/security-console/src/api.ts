export type PageMeta = {number:number;size:number;totalElements:number;totalPages:number};
export type ResponseSummary = {decision:string;reasonCodes:string[];executionStatus:string|null;enforcementStatus:string};
export type CampaignSummary = {campaignId:string;attackFamily:string;lifecycleStatus:string;attackStage:string;riskScore:number;severity:string;firstObservedAt:string;lastObservedAt:string;detectionCount:number;response:ResponseSummary|null};
export type Overview = {activeCampaigns:number;criticalCampaigns:number;activeResponses:number};
export type Detection = {detectionId:string;occurredAt:string;primaryPattern:string;matchedRules:string[];reasonCodes:string[];sourceIp:string|null;explanationAvailable:boolean;evidence:Array<{rule_id:string;metric:string;observed:number|boolean;operator:string;threshold:number|boolean}>|null};
export type Decision = {sourceCampaignEventId:string;campaignRevision:number;action:string;reasonCodes:string[];targetCount:number;decidedAt:string};
export type Command = {commandId:string;campaignRevision:number;action:string;targetType:string;target:string;scope:string;limit:number;windowSeconds:number;ttlSeconds:number;issuedAt:string;executionResult:string|null;effectiveAction:string|null;executedAt:string|null;expiresAt:string|null;resultReason:string|null;enforcementStatus:string};
export type CampaignDetail = {campaign:CampaignSummary&{revision:number};riskExplanation:{score:number;severity:string;factors:string[]};detectionSummary:{total:number;primaryPatterns:Record<string,number>};recentDetections:Detection[];timeline:Array<{type:string;occurredAt:string;referenceId:string}>;response:{decision:Decision|null;commands:Command[]}};
export type Page<T> = {items:T[];page:PageMeta};
export type ResearchReplayArm = {modelId:string;method:string;score:number|null;threshold:number|null;alert:'ALERT'|'CLEAR'|'UNAVAILABLE';validTargetFeatures:number|null;unavailableReason:string|null;sourceScores:Record<string,number>};
export type ResearchReplay = {version:string;mode:'SAVED_RESEARCH_REPLAY';caseId:string;caseLabel:string;caseRole:string;sourceBundleSha256:string;sourceScoreReceiptSha256:string;qualifiedReceiptSha256:string;llmExplanationStatus:string;campaignLinkStatus:string;riskLinkStatus:string;responseLinkStatus:string;operationalAuthority:false;arms:ResearchReplayArm[]};
export type LoginInput = {tenant:string;email:string;password:string};
export type TokenResponse = {accessToken:string;accessTokenExpiresAt:string;refreshToken:string;refreshTokenExpiresAt:string};

const ACCESS_TOKEN_KEY='sentinel-x-access-token';
const REFRESH_TOKEN_KEY='sentinel-x-refresh-token';
const authenticationLost=new Set<()=>void>();

export const session = {
  token:()=>sessionStorage.getItem(ACCESS_TOKEN_KEY),
  refreshToken:()=>sessionStorage.getItem(REFRESH_TOKEN_KEY),
  save:(tokens:TokenResponse)=>{
    sessionStorage.setItem(ACCESS_TOKEN_KEY,tokens.accessToken);
    sessionStorage.setItem(REFRESH_TOKEN_KEY,tokens.refreshToken);
  },
  clear:()=>{
    sessionStorage.removeItem(ACCESS_TOKEN_KEY);
    sessionStorage.removeItem(REFRESH_TOKEN_KEY);
  },
  subscribe:(listener:()=>void)=>{authenticationLost.add(listener);return()=>{authenticationLost.delete(listener)}},
};

function clearAuthentication(){
  session.clear();
  authenticationLost.forEach(listener=>listener());
}

async function parse<T>(response:Response):Promise<T>{
  if(!response.ok){
    const body=await response.json().catch(()=>({}));
    const error=new Error(typeof body.message==='string'?body.message:'Security state could not be loaded.');
    Object.assign(error,{status:response.status});
    throw error;
  }
  return response.json() as Promise<T>;
}

export async function login(input:LoginInput):Promise<TokenResponse>{
  return parse<TokenResponse>(await fetch('/api/nexus/api/v1/auth/login',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(input)}));
}

let refreshInFlight:Promise<TokenResponse>|null=null;
async function refresh():Promise<TokenResponse>{
  const credential=session.refreshToken();
  if(!credential)throw Object.assign(new Error('Authentication is required.'),{status:401});
  if(!refreshInFlight){
    refreshInFlight=fetch('/api/nexus/api/v1/auth/refresh',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({refreshToken:credential})})
      .then(parse<TokenResponse>)
      .then(tokens=>{session.save(tokens);return tokens})
      .finally(()=>{refreshInFlight=null});
  }
  return refreshInFlight;
}

async function protectedRequest(path:string,token:string){
  return fetch(`/api/security${path}`,{headers:{Authorization:`Bearer ${token}`}});
}

export async function securityApi<T>(path:string):Promise<T>{
  const token=session.token();
  if(!token)throw Object.assign(new Error('Authentication is required.'),{status:401});
  let response=await protectedRequest(path,token);
  if(response.status===401){
    try{
      const alreadyRotated=session.token();
      const retryToken=alreadyRotated&&alreadyRotated!==token?alreadyRotated:(await refresh()).accessToken;
      response=await protectedRequest(path,retryToken);
    }catch(error){
      clearAuthentication();
      throw error;
    }
  }
  if(response.status===401)clearAuthentication();
  return parse<T>(response);
}

export async function logout():Promise<void>{
  const credential=session.refreshToken();
  clearAuthentication();
  if(!credential)return;
  const response=await fetch('/api/nexus/api/v1/auth/logout',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({refreshToken:credential})});
  if(!response.ok)throw new Error('Server-side logout could not be confirmed.');
}
