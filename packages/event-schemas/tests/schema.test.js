import {readFileSync} from 'node:fs';
import Ajv2020 from 'ajv/dist/2020.js';
import addFormats from 'ajv-formats';
import {parse as parseYaml} from 'yaml';
import {describe, it, expect} from 'vitest';

const load = path => JSON.parse(readFileSync(new URL(path, import.meta.url)));
const ajv = new Ajv2020({strict: true, strictRequired: false});
addFormats(ajv);
const commonSchema = load('../schemas/common-event-envelope.schema.json');
ajv.addSchema(commonSchema);
const validateCommon = ajv.getSchema(commonSchema.$id);
const validateAuthentication = ajv.compile(load('../schemas/authentication-application-event.schema.json'));
const validateAuthenticationV2 = ajv.compile(load('../schemas/authentication-application-event-v2.schema.json'));
const validateScenario = ajv.compile(load('../schemas/credential-stuffing-scenario.schema.json'));
const validateAuthenticationFeatures = ajv.compile(
  load('../schemas/authentication-behavior-feature-snapshot.schema.json'));
const validateCredentialStuffingDetection = ajv.compile(
  load('../schemas/credential-stuffing-rule-detection.schema.json'));
const validateCredentialStuffingDetectionV2 = ajv.compile(
  load('../schemas/credential-stuffing-rule-detection-v2.schema.json'));
const validateSecurityCampaign = ajv.compile(
  load('../schemas/security-campaign-event.schema.json'));
const validateSecurityCampaignV2 = ajv.compile(
  load('../schemas/security-campaign-event-v2.schema.json'));
const validateResponseCommand = ajv.compile(load('../schemas/response-command-event.schema.json'));
const validateResponseResult = ajv.compile(load('../schemas/response-result-event.schema.json'));

describe('CommonEventEnvelope', () => {
  it('accepts valid example', () => expect(validateCommon(load('../examples/common-event-envelope.valid.json'))).toBe(true));
  it('rejects invalid example', () => expect(validateCommon(load('../examples/common-event-envelope.invalid.json'))).toBe(false));
  it('rejects missing required field', () => {
    const event = load('../examples/common-event-envelope.valid.json');
    delete event.event_id;
    expect(validateCommon(event)).toBe(false);
  });
  it('rejects malformed date', () => {
    const event = load('../examples/common-event-envelope.valid.json');
    event.occurred_at = 'yesterday';
    expect(validateCommon(event)).toBe(false);
  });
  it('rejects extra top-level fields', () => {
    const event = load('../examples/common-event-envelope.valid.json');
    event.extra = true;
    expect(validateCommon(event)).toBe(false);
  });
});

describe('AuthenticationApplicationEvent v1', () => {
  const events = load('../examples/authentication-events.valid.json');
  it.each(events.map(event => [event.event_type, event]))('validates %s', (_type, event) => {
    expect(validateAuthentication(event), JSON.stringify(validateAuthentication.errors)).toBe(true);
  });
  it('rejects token values in payload', () => {
    const event = structuredClone(events.find(value => value.event_type === 'TOKEN_ISSUED'));
    event.payload.access_token = 'secret';
    expect(validateAuthentication(event)).toBe(false);
  });
  it('rejects an unknown authentication event type', () => {
    const event = structuredClone(events[0]);
    event.event_type = 'PASSWORD_EXFILTRATED';
    expect(validateAuthentication(event)).toBe(false);
  });
});

describe('AuthenticationApplicationEvent v2', () => {
  const events = load('../examples/authentication-events-v2.valid.json');
  const byType = type => structuredClone(events.find(event => event.event_type === type));

  it.each(events.map(event => [event.event_type, event]))('validates %s', (_type, event) => {
    expect(validateAuthenticationV2(event), JSON.stringify(validateAuthenticationV2.errors)).toBe(true);
  });

  it('requires timestamp and request ID', () => {
    const missingTimestamp = byType('AUTHENTICATION_ATTEMPT');
    delete missingTimestamp.occurred_at;
    expect(validateAuthenticationV2(missingTimestamp)).toBe(false);
    const missingRequestId = byType('AUTHENTICATION_ATTEMPT');
    delete missingRequestId.request_id;
    expect(validateAuthenticationV2(missingRequestId)).toBe(false);
  });

  it('requires valid tenant, source IP, correlation key, result, and failure category', () => {
    const invalidTenant = byType('AUTHENTICATION_SUCCESS');
    invalidTenant.tenant_id = 'not-a-uuid';
    expect(validateAuthenticationV2(invalidTenant)).toBe(false);
    const invalidSource = byType('AUTHENTICATION_FAILURE');
    invalidSource.payload.source_ip = 'attacker.example';
    expect(validateAuthenticationV2(invalidSource)).toBe(false);
    const invalidCorrelation = byType('AUTHENTICATION_FAILURE');
    invalidCorrelation.payload.account_correlation_key = 'raw-user@example.test';
    expect(validateAuthenticationV2(invalidCorrelation)).toBe(false);
    const invalidResult = byType('AUTHENTICATION_FAILURE');
    invalidResult.payload.authentication_result = 'UNKNOWN';
    expect(validateAuthenticationV2(invalidResult)).toBe(false);
    const invalidCategory = byType('AUTHENTICATION_FAILURE');
    invalidCategory.payload.failure_category = 'ACCOUNT_DOES_NOT_EXIST';
    expect(validateAuthenticationV2(invalidCategory)).toBe(false);
  });

  it('allows unresolved user and absent session on failure', () => {
    const failure = byType('AUTHENTICATION_FAILURE');
    failure.user_id = null;
    failure.session_id = null;
    expect(validateAuthenticationV2(failure), JSON.stringify(validateAuthenticationV2.errors)).toBe(true);
  });

  it('rejects unknown fields and every prohibited credential field', () => {
    const event = byType('AUTHENTICATION_FAILURE');
    event.unexpected = true;
    expect(validateAuthenticationV2(event)).toBe(false);

    for (const field of ['email', 'username', 'password', 'password_hash', 'access_token', 'refresh_token',
      'refresh_token_hash', 'jwt_secret', 'correlation_secret', 'authorization', 'cookie', 'request_body']) {
      const sensitive = byType('AUTHENTICATION_FAILURE');
      sensitive.payload[field] = 'must-not-serialize';
      expect(validateAuthenticationV2(sensitive), field).toBe(false);
    }
  });
});

describe('Credential stuffing scenario manifests', () => {
  const names = ['normal-login.yaml', 'password-mistake.yaml', 'concentrated-stuffing.yaml',
    'distributed-low-rate.yaml', 'stuffing-success.yaml'];
  const scenarios = names.map(name => parseYaml(readFileSync(
    new URL(`../../../attack-lab/credential-stuffing/scenarios/${name}`, import.meta.url), 'utf8')));

  it.each(scenarios.map(scenario => [scenario.scenario_id, scenario]))('validates %s', (_id, scenario) => {
    expect(validateScenario(scenario), JSON.stringify(validateScenario.errors)).toBe(true);
  });

  it('has unique IDs, fixed seeds, known labels, and internally consistent counts', () => {
    expect(new Set(scenarios.map(value => value.scenario_id)).size).toBe(scenarios.length);
    for (const scenario of scenarios) {
      expect(scenario.seed).toBeGreaterThan(0);
      expect(['BENIGN', 'CREDENTIAL_STUFFING', 'CREDENTIAL_STUFFING_WITH_SUCCESS'])
        .toContain(scenario.ground_truth);
      expect(scenario.sources.addresses).toHaveLength(scenario.sources.count);
      expect(scenario.attempts.failures + scenario.attempts.successes).toBe(scenario.attempts.total);
      expect((scenario.attempts.total - 1) * scenario.attempts.schedule.interval_ms)
        .toBeLessThanOrEqual(scenario.window_seconds * 1000);
      if (scenario.attempts.outcome_sequence) {
        expect(scenario.attempts.outcome_sequence).toHaveLength(scenario.attempts.total);
        expect(scenario.attempts.outcome_sequence.filter(value => value === 'FAILURE'))
          .toHaveLength(scenario.attempts.failures);
      }
      if (scenario.attempts.max_per_source) {
        expect(scenario.attempts.max_per_source * scenario.sources.count)
          .toBeGreaterThanOrEqual(scenario.attempts.total);
      }
    }
  });

  it('uses only synthetic identifiers and documentation-only source networks', () => {
    for (const scenario of scenarios) {
      expect(scenario.accounts.identifier_template).toMatch(/@example\.test$/);
      for (const address of scenario.sources.addresses) {
        expect(address).toMatch(/^(192\.0\.2|198\.51\.100|203\.0\.113)\./);
      }
    }
  });

  it('pins the required ground truth and future expected classifications', () => {
    expect(Object.fromEntries(scenarios.map(value => [value.scenario_id, value.expected.classification])))
      .toEqual({
        'CS-NORMAL-001': 'NEGATIVE',
        'CS-MISTAKE-001': 'NEGATIVE',
        'CS-STUFFING-001': 'POSITIVE',
        'CS-DISTRIBUTED-001': 'POSITIVE',
        'CS-SUCCESS-001': 'POSITIVE',
      });
  });
});

describe('Nginx client address boundary', () => {
  it('overwrites forwarding addresses rather than appending client input', () => {
    const proxy = readFileSync(new URL('../../../infrastructure/nginx/proxy_params', import.meta.url), 'utf8');
    expect(proxy).toContain('proxy_set_header X-Forwarded-For $remote_addr;');
    expect(proxy).toContain('proxy_set_header X-Real-IP $remote_addr;');
    expect(proxy).toContain('proxy_set_header Forwarded "";');
    expect(proxy).not.toContain('$proxy_add_x_forwarded_for');
  });
});

describe('AuthenticationBehaviorFeatureSnapshot v1', () => {
  const valid = () => load('../examples/authentication-behavior-feature-snapshot.valid.json');

  it('validates the complete source, tenant, and account transition snapshot', () => {
    const snapshot = valid();
    expect(validateAuthenticationFeatures(snapshot),
      JSON.stringify(validateAuthenticationFeatures.errors)).toBe(true);
  });

  it.each(['event_id', 'occurred_at', 'computed_at', 'source_event_id', 'tenant_id', 'source_ip',
    'account_correlation_key', 'source_features', 'tenant_features', 'account_transition_features'])(
    'requires %s', field => {
      const snapshot = valid();
      delete snapshot[field];
      expect(validateAuthenticationFeatures(snapshot), field).toBe(false);
    });

  it('rejects negative counts and rates outside zero through one', () => {
    const negative = valid();
    negative.source_features.auth_attempt_count_5m = -1;
    expect(validateAuthenticationFeatures(negative)).toBe(false);
    const sourceRate = valid();
    sourceRate.source_features.failure_rate_5m = 1.01;
    expect(validateAuthenticationFeatures(sourceRate)).toBe(false);
    const tenantRate = valid();
    tenantRate.tenant_features.tenant_failure_rate_5m = -0.01;
    expect(validateAuthenticationFeatures(tenantRate)).toBe(false);
  });

  it('requires valid IP, correlation key, result/category semantics, and positive window', () => {
    const ip = valid();
    ip.source_ip = 'external.example';
    expect(validateAuthenticationFeatures(ip)).toBe(false);
    const correlation = valid();
    correlation.account_correlation_key = 'synthetic-user@example.test';
    expect(validateAuthenticationFeatures(correlation)).toBe(false);
    const result = valid();
    result.authentication_result = 'SUCCESS';
    expect(validateAuthenticationFeatures(result)).toBe(false);
    const window = valid();
    window.window_seconds = 0;
    expect(validateAuthenticationFeatures(window)).toBe(false);
  });

  it('rejects sensitive, unknown, and attack-classification fields at every boundary', () => {
    const prohibited = ['email', 'username', 'password', 'password_hash', 'access_token',
      'refresh_token', 'jwt_secret', 'correlation_secret', 'authorization', 'cookie',
      'request_body', 'is_attack', 'credential_stuffing', 'attack_probability', 'risk_score',
      'severity', 'malicious', 'detection_result'];
    for (const field of prohibited) {
      const snapshot = valid();
      snapshot[field] = 'must-not-serialize';
      expect(validateAuthenticationFeatures(snapshot), field).toBe(false);
    }
    const nested = valid();
    nested.source_features.unexpected = true;
    expect(validateAuthenticationFeatures(nested)).toBe(false);
  });
});

describe('CredentialStuffingRuleDetection v1', () => {
  const valid = () => load('../examples/credential-stuffing-rule-detection.valid.json');

  it('validates a deterministic rule detection with structured evidence', () => {
    const detection = valid();
    expect(validateCredentialStuffingDetection(detection),
      JSON.stringify(validateCredentialStuffingDetection.errors)).toBe(true);
  });

  it.each(['event_id', 'occurred_at', 'detected_at', 'feature_snapshot_id',
    'source_event_id', 'tenant_id', 'matched_rules', 'reason_codes', 'evidence'])(
    'requires %s', field => {
      const detection = valid();
      delete detection[field];
      expect(validateCredentialStuffingDetection(detection), field).toBe(false);
    });

  it('rejects incompatible versions, variants, reason codes, and identifiers', () => {
    const version = valid();
    version.schema_version = 2;
    expect(validateCredentialStuffingDetection(version)).toBe(false);
    const variant = valid();
    variant.detection_variant = 'ACCOUNT_TAKEOVER';
    expect(validateCredentialStuffingDetection(variant)).toBe(false);
    const reason = valid();
    reason.reason_codes = ['UNCONTROLLED_REASON'];
    expect(validateCredentialStuffingDetection(reason)).toBe(false);
    const identifier = valid();
    identifier.event_id = 'not-a-uuid';
    expect(validateCredentialStuffingDetection(identifier)).toBe(false);
  });

  it('rejects duplicate rule/reason identities and malformed evidence', () => {
    const duplicateRule = valid();
    duplicateRule.matched_rules.push(duplicateRule.matched_rules[0]);
    expect(validateCredentialStuffingDetection(duplicateRule)).toBe(false);
    const duplicateReason = valid();
    duplicateReason.reason_codes.push(duplicateReason.reason_codes[0]);
    expect(validateCredentialStuffingDetection(duplicateReason)).toBe(false);
    const evidence = valid();
    evidence.evidence[0].observed = 'twelve';
    expect(validateCredentialStuffingDetection(evidence)).toBe(false);
  });

  it('does not admit raw credentials, tokens, or secrets', () => {
    for (const field of ['password', 'username', 'email', 'access_token', 'refresh_token',
      'authorization', 'jwt_secret', 'correlation_secret']) {
      const detection = valid();
      detection[field] = 'must-not-serialize';
      expect(validateCredentialStuffingDetection(detection), field).toBe(false);
    }
    const nested = valid();
    nested.evidence[0].credential_candidate = 'must-not-serialize';
    expect(validateCredentialStuffingDetection(nested)).toBe(false);
  });
});

describe('SecurityCampaignEvent v1', () => {
  const valid = () => load('../examples/security-campaign-event.valid.json');

  it('validates an explainable campaign snapshot', () => {
    const event = valid();
    expect(validateSecurityCampaign(event), JSON.stringify(validateSecurityCampaign.errors)).toBe(true);
  });

  it.each(['event_id', 'event_action', 'campaign_id', 'revision', 'tenant_id',
    'campaign_status', 'attack_stage', 'detection_count', 'observed_patterns',
    'risk_score', 'severity', 'risk_factors', 'anchor_detection_id', 'latest_detection_id'])(
    'requires %s', field => {
      const event = valid();
      delete event[field];
      expect(validateSecurityCampaign(event), field).toBe(false);
    });

  it('rejects incompatible schema versions and invalid enum values', () => {
    const version = valid();
    version.schema_version = 2;
    expect(validateSecurityCampaign(version)).toBe(false);
    const action = valid();
    action.event_action = 'REOPENED';
    expect(validateSecurityCampaign(action)).toBe(false);
    const stage = valid();
    stage.attack_stage = 'CONFIRMED_ACCOUNT_TAKEOVER';
    expect(validateSecurityCampaign(stage)).toBe(false);
  });

  it('enforces risk and count boundaries', () => {
    const highRisk = valid();
    highRisk.risk_score = 96;
    expect(validateSecurityCampaign(highRisk)).toBe(false);
    const negativeRisk = valid();
    negativeRisk.risk_score = -1;
    expect(validateSecurityCampaign(negativeRisk)).toBe(false);
    const negativeCount = valid();
    negativeCount.detection_count = -1;
    expect(validateSecurityCampaign(negativeCount)).toBe(false);
  });

  it('rejects duplicate or invalid patterns and risk factors', () => {
    const duplicatePattern = valid();
    duplicatePattern.observed_patterns.push('CONCENTRATED');
    expect(validateSecurityCampaign(duplicatePattern)).toBe(false);
    const invalidPattern = valid();
    invalidPattern.observed_patterns = ['SUCCESS_TRANSITION'];
    expect(validateSecurityCampaign(invalidPattern)).toBe(false);
    const duplicateFactor = valid();
    duplicateFactor.risk_factors.push('CREDENTIAL_STUFFING_BASE');
    expect(validateSecurityCampaign(duplicateFactor)).toBe(false);
  });

  it('does not admit credentials, tokens, or unknown fields', () => {
    for (const field of ['password', 'access_token', 'refresh_token', 'jwt_secret',
      'correlation_secret', 'attack_probability']) {
      const event = valid();
      event[field] = 'must-not-serialize';
      expect(validateSecurityCampaign(event), field).toBe(false);
    }
  });
});

describe('Task 6 response contracts', () => {
  it('keeps Detection v1 valid while v2 adds a validated source IP', () => {
    const v1 = load('../examples/credential-stuffing-rule-detection.valid.json');
    expect(validateCredentialStuffingDetection(v1)).toBe(true);
    const v2 = {...structuredClone(v1), schema_version: 2, source_ip: '2001:db8::10'};
    expect(validateCredentialStuffingDetectionV2(v2), JSON.stringify(validateCredentialStuffingDetectionV2.errors)).toBe(true);
    v2.source_ip = 'attacker.example';
    expect(validateCredentialStuffingDetectionV2(v2)).toBe(false);
  });

  it('keeps Campaign v1 valid while v2 carries deterministic response targets', () => {
    const v1 = load('../examples/security-campaign-event.valid.json');
    expect(validateSecurityCampaign(v1)).toBe(true);
    const v2 = {...structuredClone(v1), schema_version: 2,
      response_targets: [{type: 'SOURCE_IP', value: '192.0.2.10'}]};
    expect(validateSecurityCampaignV2(v2), JSON.stringify(validateSecurityCampaignV2.errors)).toBe(true);
  });

  it('validates Response Command and rejects unsafe values', () => {
    const command = load('../examples/response-command.valid.json');
    expect(validateResponseCommand(command), JSON.stringify(validateResponseCommand.errors)).toBe(true);
    for (const [field, value] of [['action', 'BLOCK'], ['target_type', 'TENANT'],
      ['target_value', 'attacker.example'], ['limit', 0], ['window_seconds', 0], ['ttl_seconds', -1],
      ['schema_version', 2]]) {
      expect(validateResponseCommand({...structuredClone(command), [field]: value})).toBe(false);
    }
  });

  it('validates Response Result and rejects unsupported results', () => {
    const result = load('../examples/response-result.valid.json');
    expect(validateResponseResult(result), JSON.stringify(validateResponseResult.errors)).toBe(true);
    expect(validateResponseResult({...result, result: 'SUCCESS'})).toBe(false);
  });
});
