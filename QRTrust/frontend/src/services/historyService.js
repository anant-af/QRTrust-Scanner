const MOCK_HISTORY = [
  { id: 'scan_101', date: '2026-10-06T09:12:00Z', type: 'URL', payload: 'https://secure.bank.com/auth', riskLevel: 'SAFE', destination: 'bank.com' },
  { id: 'scan_102', date: '2026-10-06T14:45:00Z', type: 'URL', payload: 'http://bit.ly/3xyzq', riskLevel: 'WARNING', destination: 'bit.ly' },
  { id: 'scan_103', date: '2026-10-05T18:30:00Z', type: 'URL', payload: 'http://192.168.1.100:8080/malware.apk', riskLevel: 'CRITICAL', destination: '192.168.1.100' },
  { id: 'scan_104', date: '2026-10-04T11:20:00Z', type: 'WIFI', payload: 'WIFI:T:WPA;S:GuestNetwork;P:password;;', riskLevel: 'SAFE', destination: 'GuestNetwork' },
  { id: 'scan_105', date: '2026-10-04T09:15:00Z', type: 'UPI', payload: 'upi://pay?pa=merchant@upi&pn=Merchant&am=500', riskLevel: 'LOW', payee: 'merchant@upi' },
  { id: 'scan_106', date: '2026-10-03T16:20:00Z', type: 'URL', payload: 'https://phishing-site-example.com/login', riskLevel: 'HIGH', destination: 'phishing-site-example.com' },
];

import api from './api';

class HistoryService {
  async getUserHistory(params = {}) {
    try {
      const response = await api.get('/history', { params });
      return response.data;
    } catch (error) {
      if (error.isNetworkError || error.message === 'Network Error') {
        console.warn('[Mock Adapter] Backend unavailable, simulating getUserHistory');
        await new Promise(resolve => setTimeout(resolve, 800));
        
        let results = [...MOCK_HISTORY];

        if (params.riskLevel && params.riskLevel !== 'ALL') {
          results = results.filter(s => s.riskLevel === params.riskLevel);
        }
        
        if (params.type && params.type !== 'ALL') {
          results = results.filter(s => s.type === params.type);
        }

        if (params.query) {
          const q = params.query.toLowerCase();
          results = results.filter(s => (s.payload || '').toLowerCase().includes(q) || (s.destination && s.destination.toLowerCase().includes(q)));
        }

        return {
          data: results,
          pagination: {
            total: results.length,
            page: params.page || 1,
            pageSize: params.pageSize || 10,
            hasMore: false
          },
          distribution: {
            SAFE: MOCK_HISTORY.filter(h => h.riskLevel === 'SAFE').length,
            LOW: MOCK_HISTORY.filter(h => h.riskLevel === 'LOW').length,
            WARNING: MOCK_HISTORY.filter(h => h.riskLevel === 'WARNING').length,
            HIGH: MOCK_HISTORY.filter(h => h.riskLevel === 'HIGH').length,
            CRITICAL: MOCK_HISTORY.filter(h => h.riskLevel === 'CRITICAL').length,
          }
        };
      }
      throw error;
    }
  }

  async getScanDetails(scanId) {
    try {
      const response = await api.get(`/history/${scanId}`);
      return response.data;
    } catch (error) {
      if (error.isNetworkError || error.message === 'Network Error') {
        console.warn('[Mock Adapter] Backend unavailable, simulating getScanDetails');
        await new Promise(resolve => setTimeout(resolve, 500));
        const scan = MOCK_HISTORY.find(s => s.id === scanId);
        if (!scan) throw { message: 'Scan not found or unauthorized' };
        return scan;
      }
      throw error;
    }
  }
}

export const historyService = new HistoryService();

