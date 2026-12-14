const labels:Record<string,string>={
  CREDENTIAL_STUFFING:'Credential Stuffing',ACTIVE:'Active',ESCALATED:'Escalated',CLOSED:'Closed',
  CREDENTIAL_ATTACK:'Credential Attack',POSSIBLE_ACCOUNT_COMPROMISE:'Possible Account Compromise',
  CONCENTRATED:'Concentrated',DISTRIBUTED:'Distributed',SUCCESS_TRANSITION:'Success Transition',
  CREDENTIAL_STUFFING_CONCENTRATED_V1:'Concentrated',CREDENTIAL_STUFFING_DISTRIBUTED_V1:'Distributed',CREDENTIAL_STUFFING_SUCCESS_TRANSITION_V1:'Success Transition',
  CREDENTIAL_STUFFING_BASE:'Credential Stuffing Base',CONCENTRATED_PATTERN:'Concentrated Pattern',DISTRIBUTED_PATTERN:'Distributed Pattern',SUSTAINED_ACTIVITY:'Sustained Activity',HIGH_ACCOUNT_SPREAD:'High Account Spread',
  ALERT_ONLY:'Alert Only',TEMPORARY_RATE_LIMIT:'Temporary Rate Limit',STRICT_RATE_LIMIT:'Strict Rate Limit',
  SOURCE_IP:'Source IP',AUTHENTICATION_LOGIN:'Authentication Login',APPLIED:'Applied',NOOP:'No action',FAILED:'Failed',
  ACTIVE_ENFORCEMENT:'Active',NO_LONGER_ACTIVE:'No longer active',NOT_EXECUTED:'Not executed',INACTIVE:'Inactive',
  NO_SAFE_RESPONSE_TARGET:'No safe response target',TARGET_FANOUT_LIMIT_EXCEEDED:'Target fan-out limit exceeded',
  CAMPAIGN_FIRST_OBSERVED:'Campaign first observed',CAMPAIGN_LAST_OBSERVED:'Campaign last observed',DETECTION:'Detection evidence',RESPONSE_DECISION:'Response decision',RESPONSE_COMMAND:'Response command',RESPONSE_RESULT:'Response result',
};
export const label=(value:string|null|undefined)=>value?labels[value]??value.toLowerCase().replaceAll('_',' ').replace(/^./,c=>c.toUpperCase()):'Not available';
export const formatTime=(value:string|null|undefined)=>value?new Intl.DateTimeFormat(undefined,{dateStyle:'medium',timeStyle:'medium'}).format(new Date(value)):'Not available';
export const duration=(seconds:number)=>seconds%60===0?`${seconds/60} minutes`:`${seconds} seconds`;
