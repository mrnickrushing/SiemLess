import axios from 'axios';

const client = axios.create({
  baseURL: '/api/v1',
  headers: { 'Content-Type': 'application/json' },
  timeout: 30000,
  withCredentials: true, // send the httpOnly session cookie on every request
});

client.interceptors.response.use(
  (response) => response,
  (error) => {
    if (error.response?.status === 401) {
      if (window.location.pathname !== '/login') {
        window.location.href = '/login';
      }
    }
    const detail = error.response?.data?.detail;
    // Structured errors ({error, position, token}) come from the hunt query API
    const structured =
      detail && typeof detail === 'object' && !Array.isArray(detail) && typeof detail.error === 'string';
    const message =
      (structured ? detail.error : typeof detail === 'string' ? detail : undefined) ||
      error.response?.data?.message ||
      (error.request ? 'Network error — unable to reach the server' : error.message) ||
      'An unknown error occurred';
    const err = new Error(message) as Error & { detail?: unknown; status?: number };
    err.detail = detail;
    err.status = error.response?.status;
    return Promise.reject(err);
  }
);

export default client;
