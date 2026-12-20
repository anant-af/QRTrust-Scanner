import { getStoredReports, saveReports } from './reportService';
import api from './api';

const MOCK_REPORTS = [
  { id: 'rep_1', date: '2026-10-06T10:00:00Z', scanId: 'scan_103', payload: 'http://192.168.1.100:8080/malware.apk', reporter: 'user@example.com', status: 'PENDING', severity: 'CRITICAL', category: 'Malware' },
  { id: 'rep_2', date: '2026-10-05T15:20:00Z', scanId: 'scan_106', payload: 'https://phishing-site-example.com/login', reporter: 'analyst@qrtrust.com', status: 'UNDER_REVIEW', severity: 'HIGH', category: 'Phishing' },
];

let MOCK_THREATS = [
  { id: 'th_1', indicator: 'phishing-site-example.com', type: 'DOMAIN', source: 'Internal', confidence: 'HIGH', status: 'ACTIVE', reason: 'Verified phishing campaign', creator: 'admin@qrtrust.com', createdAt: '2026-10-01T10:00:00Z', expiry: '2027-10-01T10:00:00Z' },
  { id: 'th_2', indicator: 'upi://pay?pa=scammer@bank', type: 'UPI_ID', source: 'User Report', confidence: 'MEDIUM', status: 'ACTIVE', reason: 'Multiple scam reports', creator: 'analyst@qrtrust.com', createdAt: '2026-10-02T12:00:00Z', expiry: null },
  { id: 'th_3', indicator: '192.168.1.100', type: 'IP', source: 'External Feed', confidence: 'CRITICAL', status: 'DISABLED', reason: 'Malware host, sinkholed', creator: 'system', createdAt: '2026-09-15T08:00:00Z', expiry: '2026-12-15T08:00:00Z' }
];

class AdminService {
  async getDashboardStats() {
    try {
      const response = await api.get('/admin/dashboard');
      return response.data;
    } catch (error) {
      if (error.isNetworkError || error.message === 'Network Error') {
        console.warn('[Mock Adapter] Backend unavailable, simulating getDashboardStats');
        await new Promise(resolve => setTimeout(resolve, 800));
        const userReports = getStoredReports();
        const pendingCount = userReports.filter(r => r.status === 'PENDING').length + MOCK_REPORTS.filter(r => r.status === 'PENDING').length;
        
        return {
          kpis: {
            totalScans: 14208,
            safePayloads: 12194,
            threatsPrevented: 2014,
            activeAgents: 84,
            pendingReports: pendingCount
          },
          systemHealth: [
            { service: 'Threat Intel API', status: 'HEALTHY' },
            { service: 'Global Database', status: 'HEALTHY' },
            { service: 'Heuristics Engine', status: 'HEALTHY' },
            { service: 'Payment Gateway Validator', status: 'HEALTHY' },
          ],
          recentThreats: [
            { payload: 'http://login-update.example.com', type: 'Phishing', action: 'BLOCKED', riskLevel: 'CRITICAL' },
            { payload: 'WIFI:T:WEP;S:FreeWifi;P:password;;', type: 'Insecure Network', action: 'WARNED', riskLevel: 'WARNING' },
            { payload: 'http://10.0.0.5/payload.exe', type: 'Malware Drop', action: 'BLOCKED', riskLevel: 'CRITICAL' }
          ],
          threatTrends: [
            { label: 'Phishing', count: 1250 },
            { label: 'Malware', count: 430 },
            { label: 'Scam/Fraud', count: 334 }
          ],
          riskDistribution: [
            { label: 'Safe', value: 85 },
            { label: 'Warning', value: 10 },
            { label: 'Critical', value: 5 }
          ],
          qrTypeDistribution: [
            { label: 'URL', value: 65 },
            { label: 'UPI/Payment', value: 20 },
            { label: 'WiFi', value: 10 },
            { label: 'Text/Other', value: 5 }
          ]
        };
      }
      throw error;
    }
  }

  async getReports(params = {}) {
    try {
      const response = await api.get('/admin/reports', { params });
      const data = response.data;
      const rawItems = Array.isArray(data) ? data : (data.items || data.data || []);
      const total = data.total || rawItems.length;
      const pageSize = params.pageSize || 10;
      
      const formatted = rawItems.map(r => ({
        id: String(r._id || r.id),
        payload: r.payload || 'URL / QR Code',
        reporter: 'Anonymous User',
        date: r.createdAt || r.date || new Date().toISOString(),
        status: r.status,
        severity: (r.reason === 'PHISHING' || r.reason === 'MALICIOUS_CONTENT' || r.category === 'Phishing') ? 'CRITICAL' : 'HIGH',
        category: r.reason || r.category || 'Malicious Content',
        description: r.description || ''
      }));

      return {
        data: formatted,
        pagination: {
          total,
          page: params.page || 1,
          pageSize,
          totalPages: Math.max(1, Math.ceil(total / pageSize))
        }
      };
    } catch (error) {
      if (error.isNetworkError || error.message === 'Network Error') {
        console.warn('[Mock Adapter] Backend unavailable, simulating getReports');
        await new Promise(resolve => setTimeout(resolve, 600));
        
        // Combine local user reports with mock reports
        const userReports = getStoredReports().map(r => ({
          ...r,
          date: r.timestamp,
          reporter: 'current_user@qrtrust.local',
          severity: r.category === 'Phishing' || r.category === 'Malware' ? 'CRITICAL' : 'WARNING'
        }));
        
        let results = [...userReports, ...MOCK_REPORTS];
        
        // Search
        if (params.search) {
          const q = params.search.toLowerCase();
          results = results.filter(r => 
            (r.payload && r.payload.toLowerCase().includes(q)) ||
            (r.description && r.description.toLowerCase().includes(q)) ||
            (r.id.toLowerCase().includes(q))
          );
        }
        
        // Filter
        if (params.status && params.status !== 'ALL') {
          results = results.filter(r => r.status === params.status);
        }
        
        // Sort
        if (params.sortBy === 'date_asc') {
          results.sort((a, b) => new Date(a.date) - new Date(b.date));
        } else { // default date_desc
          results.sort((a, b) => new Date(b.date) - new Date(a.date));
        }
        
        // Pagination
        const page = params.page || 1;
        const pageSize = params.pageSize || 10;
        const total = results.length;
        const startIndex = (page - 1) * pageSize;
        const paginatedResults = results.slice(startIndex, startIndex + pageSize);
        
        return {
          data: paginatedResults,
          pagination: {
            total,
            page,
            pageSize,
            totalPages: Math.ceil(total / pageSize)
          }
        };
      }
      throw error;
    }
  }

  async getReportDetails(reportId) {
    try {
      const response = await api.get(`/admin/reports/${reportId}`);
      const raw = response.data.report || response.data;
      return {
        id: String(raw._id || raw.id),
        scanId: String(raw.scanId?._id || raw.scanId || 'N/A'),
        payload: raw.payload || 'URL / QR Code',
        reporter: 'Anonymous User',
        category: raw.reason || raw.category || 'Malicious Content',
        description: raw.description || '',
        date: raw.createdAt || raw.date || new Date().toISOString(),
        status: raw.status,
        severity: (raw.reason === 'PHISHING' || raw.reason === 'MALICIOUS_CONTENT') ? 'CRITICAL' : 'HIGH',
        evidence: [
          { type: 'USER_REPORT', detail: `User reported: ${raw.reason || 'Malicious content'}` },
          { type: 'SCAN_ASSOCIATION', detail: `Referenced Scan ID: ${raw.scanId?._id || raw.scanId || 'N/A'}` },
          { type: 'STATUS', detail: `Current review status: ${raw.status}` }
        ]
      };
    } catch (error) {
      if (error.isNetworkError || error.message === 'Network Error') {
        console.warn('[Mock Adapter] Backend unavailable, simulating getReportDetails');
        await new Promise(resolve => setTimeout(resolve, 400));
        
        const userReports = getStoredReports().map(r => ({
          ...r,
          date: r.timestamp,
          reporter: 'current_user@qrtrust.local',
          severity: r.category === 'Phishing' || r.category === 'Malware' ? 'CRITICAL' : 'WARNING'
        }));
        
        const allReports = [...userReports, ...MOCK_REPORTS];
        const report = allReports.find(r => r.id === reportId);
        if (!report) throw { message: 'Report not found' };
        
        // Enrich with mock evidence
        return {
          ...report,
          evidence: [
            { type: 'DOMAIN_REPUTATION', detail: 'Domain flagged by multiple security vendors' },
            { type: 'SSL_CERTIFICATE', detail: 'Self-signed certificate established 2 days ago' },
            { type: 'PAYLOAD_ANALYSIS', detail: 'Matches known suspicious signature patterns' }
          ]
        };
      }
      throw error;
    }
  }

  async performReportAction(reportId, action) {
    try {
      const response = await api.post(`/admin/reports/${reportId}/action`, { action });
      return response.data;
    } catch (error) {
      if (error.isNetworkError || error.message === 'Network Error') {
        console.warn('[Mock Adapter] Backend unavailable, simulating performReportAction');
        await new Promise(resolve => setTimeout(resolve, 800));
        const validActions = ['ACCEPT', 'REJECT', 'INVESTIGATE', 'ASSIGN'];
        if (!validActions.includes(action)) throw { message: 'Unsupported action' };
        
        // Map actions to statuses
        const actionToStatus = {
          'ACCEPT': 'ACCEPTED',
          'REJECT': 'REJECTED',
          'INVESTIGATE': 'UNDER_REVIEW',
          'ASSIGN': 'UNDER_REVIEW'
        };
        
        const newStatus = actionToStatus[action];
        
        // Try updating user stored reports if it belongs there
        const userReports = getStoredReports();
        const userReportIndex = userReports.findIndex(r => r.id === reportId);
        
        if (userReportIndex >= 0) {
          userReports[userReportIndex].status = newStatus;
          saveReports(userReports);
        } else {
          // It's a mock report, just update the static array for this session
          const mockReport = MOCK_REPORTS.find(r => r.id === reportId);
          if (mockReport) {
            mockReport.status = newStatus;
          }
        }
        
        return { success: true, reportId, action, newStatus, timestamp: new Date().toISOString() };
      }
      throw error;
    }
  }

  // --- Threat Management ---

  async getThreats(params = {}) {
    try {
      const response = await api.get('/admin/threats', { params });
      return response.data;
    } catch (error) {
      if (error.isNetworkError || error.message === 'Network Error') {
        console.warn('[Mock Adapter] Backend unavailable, simulating getThreats');
        await new Promise(resolve => setTimeout(resolve, 600));
        let results = [...MOCK_THREATS];

        // Search
        if (params.search) {
          const q = params.search.toLowerCase();
          results = results.filter(t => 
            (t.indicator && t.indicator.toLowerCase().includes(q)) ||
            (t.reason && t.reason.toLowerCase().includes(q)) ||
            (t.id.toLowerCase().includes(q))
          );
        }
        
        // Filter by type
        if (params.type && params.type !== 'ALL') {
          results = results.filter(t => t.type === params.type);
        }

        // Filter by status
        if (params.status && params.status !== 'ALL') {
          results = results.filter(t => t.status === params.status);
        }

        // Sort (simple sort by date_desc)
        results.sort((a, b) => new Date(b.createdAt) - new Date(a.createdAt));

        // Pagination
        const page = params.page || 1;
        const pageSize = params.pageSize || 10;
        const total = results.length;
        const startIndex = (page - 1) * pageSize;
        const paginatedResults = results.slice(startIndex, startIndex + pageSize);
        
        return {
          data: paginatedResults,
          pagination: {
            total,
            page,
            pageSize,
            totalPages: Math.ceil(total / pageSize)
          }
        };
      }
      throw error;
    }
  }

  async addThreat(threatData) {
    try {
      const response = await api.post('/admin/threats', threatData);
      return response.data;
    } catch (error) {
      if (error.isNetworkError || error.message === 'Network Error') {
        console.warn('[Mock Adapter] Backend unavailable, simulating addThreat');
        await new Promise(resolve => setTimeout(resolve, 800));
        if (!threatData.indicator) throw { message: 'Indicator is required' };
        
        const newThreat = {
          ...threatData,
          id: `th_${Date.now()}`,
          creator: 'admin@qrtrust.com', // mock current user
          createdAt: new Date().toISOString()
        };
        
        MOCK_THREATS = [newThreat, ...MOCK_THREATS];
        return newThreat;
      }
      throw error;
    }
  }

  async updateThreat(id, updates) {
    try {
      const response = await api.put(`/admin/threats/${id}`, updates);
      return response.data;
    } catch (error) {
      if (error.isNetworkError || error.message === 'Network Error') {
        console.warn('[Mock Adapter] Backend unavailable, simulating updateThreat');
        await new Promise(resolve => setTimeout(resolve, 800));
        const index = MOCK_THREATS.findIndex(t => t.id === id);
        if (index === -1) throw { message: 'Threat not found' };
        
        MOCK_THREATS[index] = { ...MOCK_THREATS[index], ...updates };
        return MOCK_THREATS[index];
      }
      throw error;
    }
  }

  async deleteThreat(id) {
    try {
      const response = await api.delete(`/admin/threats/${id}`);
      return response.data;
    } catch (error) {
      if (error.isNetworkError || error.message === 'Network Error') {
        console.warn('[Mock Adapter] Backend unavailable, simulating deleteThreat');
        await new Promise(resolve => setTimeout(resolve, 800));
        const initialLength = MOCK_THREATS.length;
        MOCK_THREATS = MOCK_THREATS.filter(t => t.id !== id);
        if (MOCK_THREATS.length === initialLength) throw { message: 'Threat not found' };
        return { success: true };
      }
      throw error;
    }
  }

  // --- System Health ---

  async getDetailedSystemHealth() {
    try {
      const response = await api.get('/admin/health');
      return response.data;
    } catch (error) {
      if (error.isNetworkError || error.message === 'Network Error') {
        console.warn('[Mock Adapter] Backend unavailable, simulating getDetailedSystemHealth');
        await new Promise(resolve => setTimeout(resolve, 600));
        
        // Using real-world style health objects
        const now = new Date().toISOString();
        return [
          {
            id: 'sys_backend',
            service: 'Core Backend API',
            status: 'HEALTHY',
            latency: '45ms',
            lastChecked: now,
            error: null,
            recovery: 'None required. Operating normally.'
          },
          {
            id: 'sys_db',
            service: 'Global Database Cluster',
            status: 'HEALTHY',
            latency: '12ms',
            lastChecked: now,
            error: null,
            recovery: 'None required.'
          },
          {
            id: 'sys_threat',
            service: 'Threat Intelligence API',
            status: 'HEALTHY',
            latency: '145ms',
            lastChecked: now,
            error: null,
            recovery: 'None required.'
          },
          {
            id: 'sys_llm',
            service: 'LLM Analysis Service',
            status: 'HEALTHY',
            latency: '230ms',
            lastChecked: now,
            error: null,
            recovery: 'None required.'
          },
          {
            id: 'sys_payment',
            service: 'Payment Gateway Validator',
            status: 'HEALTHY',
            latency: '68ms',
            lastChecked: now,
            error: null,
            recovery: 'None required.'
          }
        ];
      }
      throw error;
    }
  }
}

export const adminService = new AdminService();

