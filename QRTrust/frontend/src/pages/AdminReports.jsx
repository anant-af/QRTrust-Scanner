import React, { useState, useEffect, useCallback } from 'react';
import { adminService } from '../services/adminService';
import { FileText, CheckCircle, XCircle, Search, Clock, Users, ArrowUpRight } from 'lucide-react';
import { Card, Badge, Button } from '../components/ui';
import { useToast } from '../context/ToastContext';

const AdminReports = () => {
  const { addToast } = useToast();
  const [reports, setReports] = useState([]);
  const [loading, setLoading] = useState(true);
  const [selectedReportId, setSelectedReportId] = useState(null);
  const [reportDetails, setReportDetails] = useState(null);
  const [detailsLoading, setDetailsLoading] = useState(false);
  
  // Search, Filter, Sort, Pagination
  const [search, setSearch] = useState('');
  const [filter, setFilter] = useState('ALL');
  const [sortBy, setSortBy] = useState('date_desc');
  const [page, setPage] = useState(1);
  const [totalPages, setTotalPages] = useState(1);

  const fetchReports = useCallback(async () => {
    setLoading(true);
    try {
      const result = await adminService.getReports({ status: filter, search, sortBy, page, pageSize: 5 });
      setReports(result.data);
      setTotalPages(result.pagination.totalPages);
    } catch (err) {
      console.error(err);
    } finally {
      setLoading(false);
    }
  }, [filter, search, sortBy, page]);

  // Debounced Search
  useEffect(() => {
    const handler = setTimeout(() => {
      fetchReports();
    }, 300);
    return () => clearTimeout(handler);
  }, [fetchReports]);


  const handleInspect = async (id) => {
    setSelectedReportId(id);
    setDetailsLoading(true);
    try {
      const details = await adminService.getReportDetails(id);
      setReportDetails(details);
    } catch (err) {
      console.error(err);
    } finally {
      setDetailsLoading(false);
    }
  };

  const handleAction = async (action) => {
    if (!reportDetails) return;
    const isDestructive = action === 'ACCEPT' || action === 'REJECT';
    if (isDestructive && !window.confirm(`CONFIRMATION REQUIRED:\nAre you sure you want to ${action} this report? This will update threat intelligence immediately.`)) {
      return;
    }
    
    try {
      const res = await adminService.performReportAction(reportDetails.id, action);
      addToast({ type: 'success', message: `Report updated to ${res.newStatus}.` });
      setSelectedReportId(null);
      setReportDetails(null);
      fetchReports();
    } catch (err) {
      console.error(err);
      addToast({ type: 'error', message: 'Failed to perform action' });
    }
  };

  return (
    <div style={{ padding: '0 var(--space-4)', maxWidth: '1400px', margin: '0 auto' }}>
      <div style={{ display: 'flex', alignItems: 'center', gap: 'var(--space-3)', marginBottom: 'var(--space-8)' }}>
        <FileText size={32} color="var(--color-brand)" />
        <h2 className="heading-cyber" style={{ margin: 0, fontSize: '1.8rem' }}>Threat Reports Investigation</h2>
      </div>

      <div className="reports-layout" style={{ display: 'grid', gridTemplateColumns: selectedReportId ? '1fr 1fr' : '1fr', gap: 'var(--space-6)', transition: 'all 0.3s ease' }}>
        
        {/* Reports List */}
        <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-4)' }}>
          <Card variant="glass" style={{ padding: 'var(--space-4)', display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(200px, 1fr))', gap: 'var(--space-4)', alignItems: 'center' }}>
            <div style={{ position: 'relative' }}>
              <Search size={18} color="var(--color-text-secondary)" style={{ position: 'absolute', left: '12px', top: '50%', transform: 'translateY(-50%)' }} />
              <input 
                type="text" 
                placeholder="Search payload or ID..." 
                value={search}
                onChange={(e) => { setSearch(e.target.value); setPage(1); }}
                style={{
                  width: '100%',
                  background: 'var(--color-bg-surface)',
                  border: '1px solid var(--color-border-subtle)',
                  color: 'var(--color-text-primary)',
                  padding: 'var(--space-2) var(--space-2) var(--space-2) var(--space-8)',
                  borderRadius: 'var(--radius-md)',
                  outline: 'none',
                  fontFamily: 'var(--font-mono)'
                }}
              />
            </div>
            
            <div style={{ display: 'flex', gap: 'var(--space-2)' }}>
              <select 
                value={filter}
                onChange={(e) => { setFilter(e.target.value); setPage(1); }}
                style={{
                  flex: 1,
                  background: 'var(--color-bg-surface)',
                  border: '1px solid var(--color-border-subtle)',
                  color: 'var(--color-text-primary)',
                  padding: 'var(--space-2)',
                  borderRadius: 'var(--radius-md)',
                  outline: 'none',
                  fontFamily: 'var(--font-mono)'
                }}
              >
                <option value="ALL">ALL STATUSES</option>
                <option value="PENDING">PENDING</option>
                <option value="UNDER_REVIEW">UNDER REVIEW</option>
                <option value="ACCEPTED">ACCEPTED</option>
                <option value="REJECTED">REJECTED</option>
              </select>

              <select 
                value={sortBy}
                onChange={(e) => { setSortBy(e.target.value); setPage(1); }}
                style={{
                  flex: 1,
                  background: 'var(--color-bg-surface)',
                  border: '1px solid var(--color-border-subtle)',
                  color: 'var(--color-text-primary)',
                  padding: 'var(--space-2)',
                  borderRadius: 'var(--radius-md)',
                  outline: 'none',
                  fontFamily: 'var(--font-mono)'
                }}
              >
                <option value="date_desc">Newest First</option>
                <option value="date_asc">Oldest First</option>
              </select>
            </div>
          </Card>

          {loading ? (
            <div style={{ textAlign: 'center', padding: 'var(--space-8)' }}>
              <div className="spinner"></div>
            </div>
          ) : reports.length === 0 ? (
            <Card variant="glass" style={{ textAlign: 'center', padding: 'var(--space-8)' }}>
              <p style={{ color: 'var(--color-text-secondary)' }}>No reports match the current criteria.</p>
            </Card>
          ) : (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-3)' }}>
              {reports.map(report => (
                <Card 
                  key={report.id} 
                  variant="glass" 
                  glowColor={selectedReportId === report.id ? 'var(--color-brand-glow)' : 'transparent'}
                  style={{ 
                    padding: 'var(--space-5)', 
                    cursor: 'pointer',
                    border: selectedReportId === report.id ? '1px solid var(--color-brand)' : '1px solid var(--color-border-subtle)'
                  }}
                  onClick={() => handleInspect(report.id)}
                  role="button"
                  tabIndex={0}
                  onKeyDown={(e) => { if (e.key === 'Enter' || e.key === ' ') handleInspect(report.id); }}
                  aria-label={`Inspect report ${report.id}`}
                  className="hover-lift"
                >
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', marginBottom: 'var(--space-4)' }}>
                    <div style={{ overflow: 'hidden' }}>
                      <h4 style={{ margin: '0 0 var(--space-2) 0', color: 'var(--color-text-primary)', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>{report.payload}</h4>
                      <span style={{ color: 'var(--color-text-tertiary)', fontSize: '0.8rem', fontFamily: 'var(--font-mono)' }}>Reporter: {report.reporter}</span>
                    </div>
                    <Badge variant={report.severity === 'CRITICAL' || report.severity === 'HIGH' ? 'danger' : 'warning'}>{report.severity || report.category}</Badge>
                  </div>
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                    <span style={{ color: 'var(--color-text-secondary)', fontSize: '0.8rem', display: 'flex', alignItems: 'center', gap: 'var(--space-1)' }}><Clock size={14}/> {new Date(report.date).toLocaleString()}</span>
                    <Badge variant="outline">{report.status}</Badge>
                  </div>
                </Card>
              ))}

              {/* Pagination */}
              {totalPages > 1 && (
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginTop: 'var(--space-4)', padding: 'var(--space-2) 0' }}>
                  <Button variant="secondary" disabled={page === 1} onClick={() => setPage(p => p - 1)}>Previous</Button>
                  <span style={{ color: 'var(--color-text-secondary)', fontSize: '0.875rem' }}>Page {page} of {totalPages}</span>
                  <Button variant="secondary" disabled={page === totalPages} onClick={() => setPage(p => p + 1)}>Next</Button>
                </div>
              )}
            </div>
          )}
        </div>

        {/* Report Details / Investigation Panel */}
        {selectedReportId && (
          <div style={{ position: 'sticky', top: '24px' }}>
            <Card variant="glass" style={{ padding: 'var(--space-6)', minHeight: '600px', display: 'flex', flexDirection: 'column' }}>
              {detailsLoading ? (
                <div style={{ flex: 1, display: 'flex', justifyContent: 'center', alignItems: 'center' }}>
                  <div className="spinner"></div>
                </div>
              ) : reportDetails ? (
                <div style={{ display: 'flex', flexDirection: 'column', height: '100%' }}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', borderBottom: '1px solid var(--color-border-subtle)', paddingBottom: 'var(--space-4)', marginBottom: 'var(--space-6)' }}>
                    <div>
                      <div style={{ display: 'flex', alignItems: 'center', gap: 'var(--space-3)', marginBottom: 'var(--space-2)' }}>
                        <h3 style={{ margin: 0, color: 'var(--color-brand)' }}>Investigation: {reportDetails.id}</h3>
                        <Badge variant="outline">{reportDetails.status}</Badge>
                      </div>
                      <p style={{ margin: 0, color: 'var(--color-text-secondary)', fontSize: '0.875rem' }}>Associated Scan ID: {reportDetails.scanId || 'N/A'}</p>
                    </div>
                    <Button variant="secondary" size="sm" onClick={() => setSelectedReportId(null)}>Close</Button>
                  </div>
                  
                  <div style={{ flex: 1, display: 'flex', flexDirection: 'column', gap: 'var(--space-6)', overflowY: 'auto', paddingRight: 'var(--space-2)' }}>
                    <div>
                      <h4 style={{ color: 'var(--color-text-secondary)', fontSize: '0.875rem', textTransform: 'uppercase', marginBottom: 'var(--space-2)' }}>Target Payload</h4>
                      <div style={{ background: 'var(--color-bg-surface-hover)', padding: 'var(--space-3)', borderRadius: 'var(--radius-md)', fontFamily: 'var(--font-mono)', fontSize: '0.875rem', wordBreak: 'break-all', borderLeft: '3px solid var(--color-danger)' }}>
                        {reportDetails.payload}
                      </div>
                    </div>
                    
                    <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 'var(--space-4)' }}>
                      <div>
                        <h4 style={{ color: 'var(--color-text-secondary)', fontSize: '0.875rem', textTransform: 'uppercase', marginBottom: 'var(--space-2)' }}>Reporter Context</h4>
                        <div style={{ background: 'rgba(255,255,255,0.02)', padding: 'var(--space-3)', borderRadius: 'var(--radius-md)', border: '1px solid var(--color-border-subtle)' }}>
                          <p style={{ margin: '0 0 var(--space-2) 0', fontSize: '0.875rem', color: 'var(--color-text-primary)' }}><strong>Reporter:</strong> {reportDetails.reporter}</p>
                          <p style={{ margin: '0 0 var(--space-2) 0', fontSize: '0.875rem', color: 'var(--color-text-primary)' }}><strong>Category:</strong> {reportDetails.category}</p>
                          <p style={{ margin: '0', fontSize: '0.875rem', color: 'var(--color-text-primary)', fontStyle: 'italic' }}>"{reportDetails.description}"</p>
                        </div>
                      </div>
                      <div>
                        <h4 style={{ color: 'var(--color-text-secondary)', fontSize: '0.875rem', textTransform: 'uppercase', marginBottom: 'var(--space-2)' }}>Temporal Data</h4>
                        <div style={{ background: 'rgba(255,255,255,0.02)', padding: 'var(--space-3)', borderRadius: 'var(--radius-md)', border: '1px solid var(--color-border-subtle)' }}>
                          <p style={{ margin: '0 0 var(--space-2) 0', fontSize: '0.875rem', color: 'var(--color-text-primary)' }}><strong>Reported:</strong> {new Date(reportDetails.date).toLocaleString()}</p>
                          <p style={{ margin: '0', fontSize: '0.875rem', color: 'var(--color-text-primary)' }}><strong>Risk Score:</strong> <span style={{ color: 'var(--color-danger)', fontWeight: 'bold' }}>98/100</span></p>
                        </div>
                      </div>
                    </div>

                    <div>
                      <h4 style={{ color: 'var(--color-text-secondary)', fontSize: '0.875rem', textTransform: 'uppercase', marginBottom: 'var(--space-2)' }}>Security Evidence</h4>
                      <ul style={{ listStyleType: 'none', padding: 0, display: 'flex', flexDirection: 'column', gap: 'var(--space-3)' }}>
                        {reportDetails.evidence?.map((ev, i) => (
                          <li key={i} style={{ background: 'var(--color-bg-base)', padding: 'var(--space-3)', border: '1px solid var(--color-border-subtle)', borderRadius: 'var(--radius-sm)' }}>
                            <Badge variant="warning" style={{ marginBottom: 'var(--space-2)' }}>{ev.type}</Badge>
                            <p style={{ margin: 0, fontSize: '0.875rem', color: 'var(--color-text-primary)' }}>{ev.detail}</p>
                          </li>
                        ))}
                      </ul>
                    </div>
                  </div>

                  <div style={{ marginTop: 'var(--space-6)', borderTop: '1px solid var(--color-border-subtle)', paddingTop: 'var(--space-6)', display: 'flex', flexDirection: 'column', gap: 'var(--space-4)' }}>
                    <div style={{ display: 'flex', gap: 'var(--space-4)' }}>
                      <Button variant="outline" style={{ flex: 1, display: 'flex', gap: 'var(--space-2)', justifyContent: 'center' }} onClick={() => handleAction('ASSIGN')}>
                        <Users size={18} /> Assign to me
                      </Button>
                      <Button variant="outline" style={{ flex: 1, display: 'flex', gap: 'var(--space-2)', justifyContent: 'center' }} onClick={() => handleAction('INVESTIGATE')}>
                        <ArrowUpRight size={18} /> Mark Investigating
                      </Button>
                    </div>
                    <div style={{ display: 'flex', gap: 'var(--space-4)' }}>
                      <Button variant="danger" style={{ flex: 1, display: 'flex', gap: 'var(--space-2)', justifyContent: 'center' }} onClick={() => handleAction('ACCEPT')}>
                        <CheckCircle size={18} /> Confirm Threat
                      </Button>
                      <Button variant="secondary" style={{ flex: 1, display: 'flex', gap: 'var(--space-2)', justifyContent: 'center' }} onClick={() => handleAction('REJECT')}>
                        <XCircle size={18} /> Reject (False Positive)
                      </Button>
                    </div>
                  </div>
                </div>
              ) : null}
            </Card>
          </div>
        )}
      </div>
    </div>
  );
};

export default AdminReports;
