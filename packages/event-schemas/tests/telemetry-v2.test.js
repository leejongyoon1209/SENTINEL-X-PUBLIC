import {readFileSync} from 'node:fs';
import Ajv2020 from 'ajv/dist/2020.js';
import addFormats from 'ajv-formats';
import {describe, expect, it} from 'vitest';

const load = path => JSON.parse(readFileSync(new URL(path, import.meta.url)));
const schemaNames = [
  'telemetry-source-common-v2.0.0',
  'telemetry-auth-source-v2.0.0',
  'telemetry-http-request-source-v2.0.0',
  'telemetry-http-response-source-v2.0.0',
  'telemetry-application-source-v2.0.0',
  'telemetry-database-source-v2.0.0',
  'telemetry-system-resource-source-v2.0.0',
];
const ajv = new Ajv2020({strict: true, strictRequired: false});
addFormats(ajv);
for (const name of schemaNames) ajv.addSchema(load(`../schemas/${name}.schema.json`));
const canonical = load('../schemas/canonical-telemetry-envelope-v2.0.0.schema.json');
ajv.addSchema(canonical);

const fixtures = {
  AUTH: load('../examples/telemetry-v2/auth.valid.json'),
  HTTP_REQUEST: load('../examples/telemetry-v2/http-request.valid.json'),
  HTTP_RESPONSE: load('../examples/telemetry-v2/http-response.valid.json'),
  APPLICATION: load('../examples/telemetry-v2/application.valid.json'),
  DATABASE: load('../examples/telemetry-v2/database.valid.json'),
  SYSTEM_RESOURCE: load('../examples/telemetry-v2/system-resource.valid.json'),
};
const schemaBySource = Object.fromEntries(Object.entries(fixtures).map(([source, event]) =>
  [source, ajv.getSchema(`https://sentinel-x.local/schemas/telemetry-${source.toLowerCase().replace('_', '-')}-source-v2.0.0.schema.json`)]));

const canonicalFrom = source => {
  const event = structuredClone(fixtures[source]);
  return {
    canonical_schema_name: 'sentinel.telemetry.canonical-event',
    canonical_schema_version: '2.0.0',
    collection_run_id: '90000000-0000-4000-8000-000000000001',
    source_schema_name: event.source_schema_name,
    source_schema_version: event.source_schema_version,
    telemetry_source: event.telemetry_source,
    event_id: event.event_id,
    event_time: event.event_time,
    ingest_time: '2026-09-01T10:01:00.000000Z',
    capture_point: event.capture_point,
    availability: event.availability,
    correlation: event.correlation,
    pseudonym_contexts: event.pseudonym_contexts,
    source_payload: event.payload,
    source_payload_sha256: 'f'.repeat(64),
    provenance: {topic: `sentinel.telemetry.v2.${source.toLowerCase().replace('_', '-')}`, partition: 0, offset: 1, collector_version: 'telemetry-collector-v2.0.0'},
  };
};

describe('Dataset v2 telemetry source schemas', () => {
  it.each(Object.entries(fixtures))('validates %s', (source, event) => {
    const validate = schemaBySource[source];
    expect(validate(event), JSON.stringify(validate.errors)).toBe(true);
  });

  it.each(Object.keys(fixtures))('validates canonical %s compatibility', source => {
    const validate = ajv.getSchema(canonical.$id);
    const event = canonicalFrom(source);
    expect(validate(event), JSON.stringify(validate.errors)).toBe(true);
  });

  it('rejects source/payload mismatch and unknown versions/enums', () => {
    const validate = ajv.getSchema(canonical.$id);
    const mismatch = canonicalFrom('HTTP_REQUEST');
    mismatch.telemetry_source = 'DATABASE';
    expect(validate(mismatch)).toBe(false);
    const sourceVersion = structuredClone(fixtures.AUTH);
    sourceVersion.source_schema_version = '2.1.0';
    expect(schemaBySource.AUTH(sourceVersion)).toBe(false);
    const canonicalVersion = canonicalFrom('AUTH');
    canonicalVersion.canonical_schema_version = '2.1.0';
    expect(validate(canonicalVersion)).toBe(false);
    const availability = structuredClone(fixtures.AUTH);
    availability.availability = 'AVAILABLE';
    expect(schemaBySource.AUTH(availability)).toBe(false);
    const capture = structuredClone(fixtures.AUTH);
    capture.capture_point = 'UNKNOWN_POINT';
    expect(schemaBySource.AUTH(capture)).toBe(false);
  });

  it('rejects malformed identifiers, timestamps and extra properties', () => {
    for (const [field, value] of [['event_id', 'not-a-uuid'], ['event_time', '2026-09-01T10:00:00Z']]) {
      const event = structuredClone(fixtures.AUTH);
      event[field] = value;
      expect(schemaBySource.AUTH(event), field).toBe(false);
    }
    const request = structuredClone(fixtures.HTTP_REQUEST);
    request.correlation.request_id = 'client-controlled';
    expect(schemaBySource.HTTP_REQUEST(request)).toBe(false);
    const source = structuredClone(fixtures.AUTH);
    source.correlation.source_id = '192.0.2.10';
    expect(schemaBySource.AUTH(source)).toBe(false);
    const extra = structuredClone(fixtures.DATABASE);
    extra.payload.raw_sql = 'forbidden';
    expect(schemaBySource.DATABASE(extra)).toBe(false);
    const contextMismatch = structuredClone(fixtures.AUTH);
    contextMismatch.correlation.account_key = null;
    expect(schemaBySource.AUTH(contextMismatch)).toBe(false);
  });

  it('rejects raw and truth-bearing fields at every source boundary', () => {
    const prohibited = ['raw_ip', 'password', 'access_token', 'refresh_token', 'authorization',
      'cookie', 'request_body', 'raw_query', 'raw_sql', 'bind_values', 'scenario_id',
      'episode_id', 'truth_label', 'assigned_intent', 'approval', 'dataset_split', 'generator_seed'];
    for (const [source, fixture] of Object.entries(fixtures)) {
      for (const field of prohibited) {
        const event = structuredClone(fixture);
        event.payload[field] = 'forbidden-sentinel';
        expect(schemaBySource[source](event), `${source}:${field}`).toBe(false);
      }
    }
  });

  it('exercises safe AUTH, response, application, database and resource variants', () => {
    const auth = schemaBySource.AUTH;
    for (const [type, result, category, tenant] of [
      ['AUTHENTICATION_FAILURE', 'FAILURE', 'BAD_CREDENTIALS', null],
      ['AUTHENTICATION_FAILURE', 'FAILURE', 'REQUEST_REJECTED', null],
      ['AUTHENTICATION_ATTEMPT', null, null, null],
    ]) {
      const event = structuredClone(fixtures.AUTH);
      event.payload.auth_event_type = type; event.payload.auth_result = result;
      event.payload.failure_category = category; event.correlation.tenant_id = tenant;
      expect(auth(event), JSON.stringify(auth.errors)).toBe(true);
    }
    for (const state of ['TIMEOUT', 'ABORTED', 'EXCEPTION']) {
      const event = structuredClone(fixtures.HTTP_RESPONSE);
      event.payload.completion_state = state; event.payload.status_code = null;
      event.payload.status_class = null; event.payload.measurement_complete = false;
      event.payload.error_category = state;
      expect(schemaBySource.HTTP_RESPONSE(event)).toBe(true);
    }
    const denied = structuredClone(fixtures.APPLICATION);
    denied.payload.authorization_outcome = 'DENIED'; denied.payload.business_outcome = 'DENIED';
    denied.payload.record_count = null;
    expect(schemaBySource.APPLICATION(denied)).toBe(true);
    for (const operation of ['UPDATE', 'OTHER']) {
      const event = structuredClone(fixtures.DATABASE);
      event.payload.operation = operation;
      if (operation === 'OTHER') { event.payload.normalization_status = 'FAILED'; event.payload.normalizer_version = null; event.payload.query_fingerprint = null; event.payload.db_outcome = 'FAILURE'; event.payload.error_category = 'SYNTAX_ERROR'; }
      expect(schemaBySource.DATABASE(event)).toBe(true);
    }
    const failed = structuredClone(fixtures.SYSTEM_RESOURCE);
    failed.availability = 'FAILED_COLLECTION';
    for (const key of Object.keys(failed.payload.metrics)) failed.payload.metrics[key] = null;
    for (const key of Object.keys(failed.payload.metric_availability)) failed.payload.metric_availability[key] = 'FAILED_COLLECTION';
    expect(schemaBySource.SYSTEM_RESOURCE(failed)).toBe(true);
  });
});
