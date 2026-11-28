import axios from 'axios';

const client = axios.create({
  baseURL: '/api/v1',
  headers: { 'Content-Type': 'application/json' },
  timeout: 30000,
  withCredentials: true, // send the httpOnly session cookie on every request
});

// Read-only demo sessions: the server refuses every change (403). Fail fast in
// the browser with a clear message instead of a confusing error toast.
let readOnly = false;
const READONLY_ALLOWED_WRITES = [/^\/?auth\/logout$/, /^\/?demo\/replay$/, /^\/?rules\/[^/]+\/run-tests$/];

export function setReadOnlySession(value: boolean): void {
  readOnly = value;
}

client.interceptors.request.use((config) => {
  const method = (config.method || 'get').toLowerCase();
  if (readOnly && !['get', 'head', 'options'].includes(method)) {
    const url = (config.url || '').split('?')[0];
    if (!READONLY_ALLOWED_WRITES.some((rx) => rx.test(url))) {
      return Promise.reject(new Error('Read-only demo: changes are disabled. Sign in as an analyst to make changes.'));
    }
  }
  return config;
});

client.interceptors.response.use(
  (response) => response,
  (error) => {
    if (error.response?.status === 401) {
      if (window.location.pathname !== '/login') {
        window.location.href = '/login';
      }
    }
    const message =
      error.response?.data?.detail ||
      error.response?.data?.message ||
      (error.request ? 'Network error — unable to reach the server' : error.message) ||
      'An unknown error occurred';
    return Promise.reject(new Error(message));
  }
);

export default client;
