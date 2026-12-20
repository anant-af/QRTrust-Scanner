import api from './api';

const delay = (ms) => new Promise(resolve => setTimeout(resolve, ms));

export const authService = {
  login: async (credentials) => {
    try {
      const response = await api.post('/auth/login', credentials);
      const data = response.data;
      if (data.token) {
        localStorage.setItem('qrtrust_token', data.token);
        localStorage.setItem('qrtrust_user', JSON.stringify(data.user));
      }
      return data;
    } catch (error) {
      // Fallback Adapter for local development when backend is unavailable
      if (error.isNetworkError || error.message === 'Network Error') {
        console.warn('[Mock Adapter] Backend unavailable or failing, simulating auth/login');
        await delay(800);
        
        if (credentials.email === 'admin@qrtrust.com' && credentials.password === 'admin123') {
          const data = { token: 'mock-admin-token', user: { id: 1, email: credentials.email, role: 'ADMIN' } };
          localStorage.setItem('qrtrust_token', data.token);
          localStorage.setItem('qrtrust_user', JSON.stringify(data.user));
          return data;
        }
        
        if (credentials.email === 'user@qrtrust.com' && credentials.password === 'user123') {
          const data = { token: 'mock-user-token', user: { id: 2, email: credentials.email, role: 'USER' } };
          localStorage.setItem('qrtrust_token', data.token);
          localStorage.setItem('qrtrust_user', JSON.stringify(data.user));
          return data;
        }
        
        throw { message: 'Email or password is incorrect.' };
      }
      throw error;
    }
  },
  
  register: async (userData) => {
    try {
      const response = await api.post('/auth/register', userData);
      const data = response.data;
      if (data.token) {
        localStorage.setItem('qrtrust_token', data.token);
        localStorage.setItem('qrtrust_user', JSON.stringify(data.user));
      }
      return data;
    } catch (error) {
      // Fallback Adapter
      if (error.isNetworkError || error.message === 'Network Error') {
        console.warn('[Mock Adapter] Backend unavailable or failing, simulating auth/register');
        await delay(800);
        
        if (!userData.email || !userData.password) {
          throw { message: 'Missing required fields.' };
        }
        
        if (userData.email === 'admin@qrtrust.com' || userData.email === 'user@qrtrust.com') {
          throw { message: 'An account with this email already exists.' };
        }

        const data = { token: 'mock-user-token', user: { id: Date.now(), email: userData.email, role: 'USER' } };
        localStorage.setItem('qrtrust_token', data.token);
        localStorage.setItem('qrtrust_user', JSON.stringify(data.user));
        return data;
      }
      throw error;
    }
  },
  
  logout: async () => {
    try {
      await api.post('/auth/logout');
    } catch {
      // Ignore network errors on logout
      console.warn('[Mock Adapter] Backend unavailable, simulating auth/logout');
    } finally {
      localStorage.removeItem('qrtrust_token');
      localStorage.removeItem('qrtrust_user');
    }
  }
};

