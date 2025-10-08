import axios from 'axios';

const API_BASE_URL = process.env.REACT_APP_API_URL || 'http://localhost:8000/api/v1';

const api = axios.create({
  baseURL: API_BASE_URL,
  timeout: 30000,
  headers: {
    'Content-Type': 'application/json',
  },
});

// Request interceptor
api.interceptors.request.use(
  (config) => {
    // Add auth token if available
    const token = localStorage.getItem('authToken');
    if (token) {
      config.headers.Authorization = `Bearer ${token}`;
    }
    return config;
  },
  (error) => {
    return Promise.reject(error);
  }
);

// Response interceptor
api.interceptors.response.use(
  (response) => {
    return response;
  },
  (error) => {
    if (error.response?.status === 401) {
      // Handle unauthorized access
      localStorage.removeItem('authToken');
      window.location.href = '/login';
    }
    return Promise.reject(error);
  }
);

export const securityService = {
  // Health checks
  async getHealth() {
    const response = await api.get('/health');
    return response.data;
  },

  async getDetailedHealth() {
    const response = await api.get('/health/detailed');
    return response.data;
  },

  // Security scans
  async createScan(scanData) {
    const response = await api.post('/scans', scanData);
    return response.data;
  },

  async getScans(params = {}) {
    const response = await api.get('/scans', { params });
    return response.data;
  },

  async getScan(scanId) {
    const response = await api.get(`/scans/${scanId}`);
    return response.data;
  },

  async cancelScan(scanId) {
    const response = await api.post(`/scans/${scanId}/cancel`);
    return response.data;
  },

  async getScanFindings(scanId, params = {}) {
    const response = await api.get(`/scans/${scanId}/findings`, { params });
    return response.data;
  },

  // Security findings
  async getFindings(params = {}) {
    const response = await api.get('/findings', { params });
    return response.data;
  },

  async getFinding(findingId) {
    const response = await api.get(`/findings/${findingId}`);
    return response.data;
  },

  async updateFinding(findingId, data) {
    const response = await api.put(`/findings/${findingId}`, data);
    return response.data;
  },

  // Reports
  async generateReport(reportData) {
    const response = await api.post('/reports', reportData);
    return response.data;
  },

  async getReports(params = {}) {
    const response = await api.get('/reports', { params });
    return response.data;
  },

  async getReport(reportId) {
    const response = await api.get(`/reports/${reportId}`);
    return response.data;
  },

  async getSummary() {
    const response = await api.get('/summary');
    return response.data;
  },

  // Remediation
  async applyRemediation(findingId, remediationData) {
    const response = await api.post(`/findings/${findingId}/remediate`, remediationData);
    return response.data;
  },

  async getRemediationHistory(findingId) {
    const response = await api.get(`/findings/${findingId}/remediation-history`);
    return response.data;
  },
};

export const reportService = {
  async downloadReport(reportId, format = 'pdf') {
    const response = await api.get(`/reports/${reportId}/download`, {
      params: { format },
      responseType: 'blob',
    });
    return response.data;
  },

  async exportFindings(params = {}) {
    const response = await api.get('/findings/export', {
      params,
      responseType: 'blob',
    });
    return response.data;
  },
};

export const scanService = {
  async getScanProgress(scanId) {
    const response = await api.get(`/scans/${scanId}/progress`);
    return response.data;
  },

  async getScanLogs(scanId) {
    const response = await api.get(`/scans/${scanId}/logs`);
    return response.data;
  },

  async scheduleScan(scheduleData) {
    const response = await api.post('/scans/schedule', scheduleData);
    return response.data;
  },

  async getScheduledScans() {
    const response = await api.get('/scans/schedule');
    return response.data;
  },
};

export default api;
