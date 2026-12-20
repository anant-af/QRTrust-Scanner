// eslint-disable-next-line no-unused-vars
import api from './api';

const REPORTS_STORAGE_KEY = 'qrtrust_reports_mock';

export const getStoredReports = () => {
  const data = localStorage.getItem(REPORTS_STORAGE_KEY);
  if (data) {
    try {
      return JSON.parse(data);
    } catch {
      return [];
    }
  }
  return [];
};

export const saveReports = (reports) => {
  localStorage.setItem(REPORTS_STORAGE_KEY, JSON.stringify(reports));
};

export const reportService = {
  // Get all reports for the current user
  getUserReports: async () => {
    try {
      const response = await api.get('/reports');
      return Array.isArray(response.data) ? response.data : (response.data?.items || []);
    } catch (error) {
      if (error.isNetworkError || error.message === 'Network Error') {
        console.warn('[Mock Adapter] Backend unavailable, simulating getUserReports');
        return new Promise((resolve) => {
          setTimeout(() => {
            resolve(getStoredReports());
          }, 600);
        });
      }
      throw error;
    }
  },

  // Submit a new report
  submitReport: async (reportData) => {
    try {
      const desc = (reportData.description ? reportData.description + ' | ' : '') + (reportData.payload ? `Original Payload: ${reportData.payload}` : '');
      const response = await api.post('/reports', {
        scanId: reportData.scanId,
        reason: reportData.category,
        description: desc || 'Reported Threat'
      });
      return response.data;
    } catch (error) {
      if (error.isNetworkError || error.message === 'Network Error') {
        console.warn('[Mock Adapter] Backend unavailable, simulating submitReport');
        return new Promise((resolve, reject) => {
          setTimeout(() => {
            try {
              if (!reportData.category || !reportData.description) {
                reject({ message: "Category and description are required." });
                return;
              }

              const newReport = {
                id: Math.random().toString(36).substr(2, 9),
                timestamp: new Date().toISOString(),
                status: 'PENDING', // PENDING, UNDER_REVIEW, ACCEPTED, REJECTED
                category: reportData.category,
                description: reportData.description,
                scanId: reportData.scanId || null,
                payload: reportData.payload || 'Unknown Payload',
              };

              const currentReports = getStoredReports();
              saveReports([newReport, ...currentReports]);

              resolve(newReport);
            } catch {
              reject({ message: "Failed to submit report." });
            }
          }, 800);
        });
      }
      throw error;
    }
  }
};



