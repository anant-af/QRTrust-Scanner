import api from './api';

class UserService {
  async getProfile() {
    try {
      const response = await api.get('/user/profile');
      return response.data;
    } catch (error) {
      if (error.isNetworkError || error.message === 'Network Error') {
        console.warn('[Mock Adapter] Backend unavailable, simulating getProfile');
        await new Promise(resolve => setTimeout(resolve, 500));
        return {
          id: 'user_123',
          name: 'Security Analyst',
          email: 'analyst@qrtrust.com',
          role: 'ADMIN',
          preferences: {
            theme: 'dark',
            notifications: true
          },
          joinDate: '2026-01-15T00:00:00Z'
        };
      }
      throw error;
    }
  }

  async updateProfile(updates) {
    try {
      const response = await api.put('/user/profile', updates);
      return response.data;
    } catch (error) {
      if (error.isNetworkError || error.message === 'Network Error') {
        console.warn('[Mock Adapter] Backend unavailable, simulating updateProfile');
        await new Promise(resolve => setTimeout(resolve, 600));
        return {
          id: 'user_123',
          name: updates.name || 'Security Analyst',
          email: updates.email || 'analyst@qrtrust.com',
          role: 'ADMIN',
          preferences: updates.preferences || {
            theme: 'dark',
            notifications: true
          },
          joinDate: '2026-01-15T00:00:00Z',
          ...updates
        };
      }
      throw error;
    }
  }

  async updateSettings(settings) {
    try {
      const response = await api.put('/user/settings', settings);
      return response.data;
    } catch (error) {
      if (error.isNetworkError || error.message === 'Network Error') {
        console.warn('[Mock Adapter] Backend unavailable, simulating updateSettings');
        await new Promise(resolve => setTimeout(resolve, 600));
        return { success: true, settings };
      }
      throw error;
    }
  }
}

export const userService = new UserService();

