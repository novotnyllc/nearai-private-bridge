import test from 'node:test';
import assert from 'node:assert/strict';
import { POLICY_OPTIONS, PolicyInferenceClient } from './inference.mjs';
import { BoundedInferenceClient } from './transport.mjs';

test('the exported client is the bounded SDK client under the complete-set policy', () => {
  assert.equal(Object.getPrototypeOf(PolicyInferenceClient), BoundedInferenceClient);
  assert.ok(PolicyInferenceClient.prototype instanceof BoundedInferenceClient);
  assert.throws(() => new PolicyInferenceClient({}), { code: 'options' });
});

test('policy options are fixed and deep-frozen', () => {
  assert.equal(POLICY_OPTIONS.baseUrl, 'https://cloud-api.near.ai/v1/');
  assert.deepEqual(
    [POLICY_OPTIONS.e2ee, POLICY_OPTIONS.e2eeVersion, POLICY_OPTIONS.ohttp, POLICY_OPTIONS.maxRetries, POLICY_OPTIONS.modelKeyMode],
    [true, 4, true, 0, 'ephemeral']);
  for (const value of [POLICY_OPTIONS, POLICY_OPTIONS.gatewayVerification.policy.acceptedTcbStatuses, POLICY_OPTIONS.modelVerification.policy]) {
    assert.ok(Object.isFrozen(value));
  }
  assert.throws(() => { POLICY_OPTIONS.baseUrl = 'https://example.invalid/'; }, TypeError);
  assert.throws(() => { POLICY_OPTIONS.modelVerification.policy.gpuEvidence = 'optional'; }, TypeError);
});
