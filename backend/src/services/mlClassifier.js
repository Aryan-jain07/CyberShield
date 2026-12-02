const { apiError } = require('../lib/http');

const categories = [
  'Phishing',
  'Malware',
  'Ransomware',
  'Unauthorized Access',
  'Data Breach',
  'Denial of Service',
  'Social Engineering',
  'Other'
];
const severities = ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'];
const defaultClassifierUrl = 'http://127.0.0.1:8001';

async function classifyIncident(title, description, options = {}) {
  const baseUrl = (options.baseUrl || process.env.NLP_CLASSIFIER_URL || defaultClassifierUrl)
    .replace(/\/+$/, '');
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), options.timeoutMs || 5_000);
  if (typeof timeout.unref === 'function') timeout.unref();
  const headers = { 'Content-Type': 'application/json' };
  const token = options.token ?? process.env.NLP_SERVICE_TOKEN;
  if (token) headers.Authorization = `Bearer ${token}`;

  try {
    const response = await (options.fetchImpl || fetch)(`${baseUrl}/classify`, {
      method: 'POST',
      headers,
      body: JSON.stringify({ title, description }),
      signal: controller.signal
    });
    let result;
    try {
      result = await response.json();
    } catch {
      throw apiError(502, 'The NLP classifier returned an invalid response.');
    }
    if (!response.ok) {
      if (response.status === 503) {
        throw apiError(503, result.detail || 'The NLP classifier is not ready.');
      }
      throw apiError(502, result.detail || 'The NLP classifier request failed.');
    }
    if (!categories.includes(result.predicted_category)
      || !Number.isFinite(result.confidence)
      || result.confidence < 0
      || result.confidence > 1
      || typeof result.manual_review_required !== 'boolean'
      || !Array.isArray(result.extracted_keywords)
      || !result.extracted_keywords.every((keyword) => typeof keyword === 'string')
      || typeof result.confidence_note !== 'string'
      || (result.suggested_severity !== null
        && !severities.includes(result.suggested_severity))
      || !Array.isArray(result.severity_evidence)
      || !result.severity_evidence.every((item) => typeof item === 'string')
      || typeof result.severity_explanation !== 'string') {
      throw apiError(502, 'The NLP classifier returned an invalid prediction.');
    }
    return result;
  } catch (error) {
    if (error.status) throw error;
    if (error.name === 'AbortError') {
      throw apiError(503, 'The NLP classifier did not respond before the timeout.');
    }
    throw apiError(503, 'The NLP classifier service is unavailable.');
  } finally {
    clearTimeout(timeout);
  }
}

module.exports = { classifyIncident };
