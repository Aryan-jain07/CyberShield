const assert = require('node:assert/strict');
const { classifyIncident } = require('../src/services/mlClassifier');

async function main() {
  const expected = {
    predicted_category: 'Phishing',
    confidence: 0.62,
    manual_review_required: false,
    confidence_note: 'Model probability is uncalibrated.',
    extracted_keywords: ['credential', 'email'],
    suggested_severity: 'HIGH',
    severity_evidence: ['credential theft'],
    severity_explanation: 'Preliminary HIGH suggestion.',
  };
  let requestOptions;
  const response = await classifyIncident('Suspicious email', 'Credential theft reported.', {
    baseUrl: 'http://classifier.test/',
    token: 'test-token',
    fetchImpl: async (url, options) => {
      assert.equal(url, 'http://classifier.test/classify');
      requestOptions = options;
      return { ok: true, json: async () => expected };
    }
  });
  assert.deepEqual(response, expected);
  assert.equal(requestOptions.headers.Authorization, 'Bearer test-token');
  assert.deepEqual(JSON.parse(requestOptions.body), {
    title: 'Suspicious email',
    description: 'Credential theft reported.'
  });

  await assert.rejects(classifyIncident('Incident', 'Description', {
    fetchImpl: async () => ({
      ok: false,
      status: 503,
      json: async () => ({ detail: 'No trained incident classifier is installed.' })
    })
  }), (error) => error.status === 503 && /No trained incident classifier/.test(error.message));

  await assert.rejects(classifyIncident('Incident', 'Description', {
    fetchImpl: async () => ({
      ok: true,
      json: async () => ({ ...expected, predicted_category: 'Unsupported' })
    })
  }), (error) => error.status === 502 && /invalid prediction/.test(error.message));

  process.env.DATABASE_URL = 'postgres://test:test@127.0.0.1:5432/test';
  process.env.MONGODB_URI = 'mongodb://127.0.0.1:27017/test';
  process.env.JWT_SECRET = 'classifier-route-test-secret';
  const servicePath = require.resolve('../src/services/mlClassifier');
  let receivedInput;
  require.cache[servicePath].exports = {
    classifyIncident: async (title, description) => {
      receivedInput = { title, description };
      return expected;
    }
  };
  const app = require('../src/app');
  const jwt = require('jsonwebtoken');
  const { pool } = require('../src/db/postgres');
  const server = app.listen(0);
  await new Promise((resolve) => server.once('listening', resolve));
  const baseUrl = `http://127.0.0.1:${server.address().port}`;
  const token = jwt.sign({ user_id: 1, role_name: 'Viewer' }, process.env.JWT_SECRET);
  try {
    const unauthorized = await fetch(`${baseUrl}/api/nlp/classify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ title: 'Suspicious email', description: 'Credential theft reported.' })
    });
    assert.equal(unauthorized.status, 401);

    const classified = await fetch(`${baseUrl}/api/nlp/classify`, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${token}`,
        'Content-Type': 'application/json'
      },
      body: JSON.stringify({ title: 'Suspicious email', description: 'Credential theft reported.' })
    });
    assert.equal(classified.status, 200);
    assert.deepEqual(await classified.json(), expected);
    assert.deepEqual(receivedInput, {
      title: 'Suspicious email',
      description: 'Credential theft reported.'
    });
  } finally {
    await new Promise((resolve) => server.close(resolve));
    await pool.end();
  }

  console.log('NLP classifier service integration checks passed.');
}

main().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});
