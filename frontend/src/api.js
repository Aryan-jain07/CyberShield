const base = import.meta.env.VITE_API_URL || '/api';

export async function request(path, token, options = {}) {
  const method = options.method || 'GET';
  const response = await fetch(`${base}${path}`, {
    ...options,
    headers: { ...(options.body ? { 'Content-Type': 'application/json' } : {}), ...(token ? { Authorization: `Bearer ${token}` } : {}), ...options.headers }
  });
  const body = await response.text();
  let data;
  try {
    data = body ? JSON.parse(body) : null;
  } catch (error) {
    if (import.meta.env.DEV) {
      console.error('Failed to parse API JSON response.', {
        path: path.split('?')[0],
        method,
        status: response.status,
        contentType: response.headers.get('content-type'),
        responseLength: body.length,
        errorType: error.name
      });
    }
    throw new Error('The server returned an invalid JSON response. Please try again.');
  }
  if (!response.ok) throw new Error(data?.error || data?.message || 'Request failed.');
  return data;
}

export const login = (email, password) => request('/auth/login', null, { method: 'POST', body: JSON.stringify({ email, password }) });
