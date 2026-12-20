import axios from 'axios';

// Ensure we respect environment variables for the base URL, fallback to local dev
const BASE_URL = import.meta.env.VITE_API_BASE_URL || 'http://localhost:5000/api';

const api = axios.create({
  baseURL: BASE_URL,
  headers: {
    'Content-Type': 'application/json',
  },
  timeout: 35000, // 35 seconds timeout for deep scanning
});

// Idempotent HTTP methods safe for automatic retries
const IDEMPOTENT_METHODS = ['get', 'head', 'options', 'put', 'delete'];
const MAX_RETRIES = 2;

// Standard Error Normalizer
const normalizeError = (error) => {
  if (error.response) {
    // The request was made and the server responded with a status code outside of 2xx
    return {
      message: error.response.data?.error?.message || error.response.data?.message || 'Server error occurred.',
      status: error.response.status,
      data: error.response.data,
      isNetworkError: false,
    };
  } else if (error.request) {
    // The request was made but no response was received
    return {
      message: 'Network error. Please check your connection.',
      status: 0,
      data: null,
      isNetworkError: true,
    };
  } else {
    // Something happened in setting up the request
    return {
      message: error.message || 'An unexpected error occurred.',
      status: -1,
      data: null,
      isNetworkError: false,
    };
  }
};

// Request Interceptor
api.interceptors.request.use((config) => {
  const token = localStorage.getItem('qrtrust_token');
  if (token) {
    config.headers.Authorization = `Bearer ${token}`;
  }
  return config;
}, (error) => {
  return Promise.reject(normalizeError(error));
});

// Response Interceptor
api.interceptors.response.use(
  (response) => {
    // Can normalize success response shapes here if needed
    return response;
  },
  async (error) => {
    const originalConfig = error.config;
    
    // Check if the request is retryable (idempotent + network error or 5xx)
    if (originalConfig && !originalConfig._retryCount) {
      originalConfig._retryCount = 0;
    }

    const isRetryableError = !error.response || (error.response.status >= 500 && error.response.status < 600);
    const isIdempotent = originalConfig && IDEMPOTENT_METHODS.includes(originalConfig.method?.toLowerCase());

    if (isRetryableError && isIdempotent && originalConfig._retryCount < MAX_RETRIES) {
      originalConfig._retryCount += 1;
      const backoffDelay = originalConfig._retryCount * 1000; // 1s, 2s...
      await new Promise(res => setTimeout(res, backoffDelay));
      return api(originalConfig);
    }

    // Auth expiration handling
    if (error.response && (error.response.status === 401 || error.response.status === 403)) {
      localStorage.removeItem('qrtrust_token');
      localStorage.removeItem('qrtrust_user');
      
      const currentPath = window.location.pathname;
      const publicPaths = ['/login', '/register', '/'];
      
      if (!publicPaths.some(p => currentPath.startsWith(p))) {
         // Dispatch an event so the app can show a toast or redirect gracefully
         window.dispatchEvent(new CustomEvent('auth:expired'));
         // Fallback redirect if event is not caught
         window.location.href = '/login?expired=true';
      }
    }
    
    return Promise.reject(normalizeError(error));
  }
);

// Utility for creating cancel tokens
export const createCancelToken = () => {
  const controller = new AbortController();
  return {
    signal: controller.signal,
    cancel: (reason) => controller.abort(reason)
  };
};

export default api;

