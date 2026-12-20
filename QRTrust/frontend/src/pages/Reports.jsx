import React, { useState, useEffect } from 'react';
import { ShieldAlert, Clock, Search, FileWarning, CheckCircle, XCircle, Loader } from 'lucide-react';
import { useNavigate } from 'react-router-dom';
import { Card, Badge, Button, Input } from '../components/ui';
import { reportService } from '../services/reportService';
import { useToast } from '../context/ToastContext';

const getStatusProps = (status) => {
  switch (status) {
    case 'PENDING':
      return { variant: 'outline', icon: Clock, label: 'Pending' };
    case 'UNDER_REVIEW':
      return { variant: 'warning', icon: Loader, label: 'Under Review' };
    case 'ACCEPTED':
      return { variant: 'success', icon: CheckCircle, label: 'Accepted' };
    case 'REJECTED':
      return { variant: 'danger', icon: XCircle, label: 'Rejected' };
    default:
      return { variant: 'secondary', icon: Clock, label: status };
  }
};

const getCategoryLabel = (category) => {
  const map = {
    'PHISHING': 'Phishing',
    'FAKE_PAYMENT': 'Fake Payment Recipient',
    'SUSPICIOUS_REDIRECT': 'Suspicious Redirect',
    'IMPERSONATION': 'Impersonation',
    'MALICIOUS_CONTENT': 'Malicious Content',
    'OTHER': 'Other'
  };
  return map[category] || category;
};

const Reports = () => {
  const navigate = useNavigate();
  const { addToast } = useToast();
  const [loading, setLoading] = useState(true);
  const [reports, setReports] = useState([]);
  const [query, setQuery] = useState('');

  const fetchReports = React.useCallback(async () => {
    setLoading(true);
    try {
      const data = await reportService.getUserReports();
      setReports(data);
    } catch {
      addToast({ type: 'error', message: 'Failed to load reports' });
    } finally {
      setLoading(false);
    }
  }, [addToast]);

  useEffect(() => {
    fetchReports();
  }, [fetchReports]);



  const filteredReports = reports.filter(r => 
    (r.description || '').toLowerCase().includes(query.toLowerCase()) || 
    (r.payload || '').toLowerCase().includes(query.toLowerCase())
  );

  return (
    <div style={{ padding: '0 var(--space-4)', maxWidth: '1000px', margin: '0 auto' }}>
      <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: 'var(--space-8)' }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: 'var(--space-3)' }}>
          <FileWarning size={32} color="var(--color-danger)" />
          <h2 className="heading-cyber" style={{ margin: 0, fontSize: '1.8rem' }}>Submitted Reports</h2>
        </div>
      </div>
      
      <Card variant="glass" style={{ padding: 'var(--space-4)', marginBottom: 'var(--space-6)', display: 'flex', gap: 'var(--space-4)' }}>
        <div style={{ position: 'relative', flex: 1 }}>
          <Search size={18} style={{ position: 'absolute', left: '12px', top: '50%', transform: 'translateY(-50%)', color: 'var(--color-text-secondary)' }} />
          <Input 
            placeholder="Search reports by description or payload..." 
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            style={{ paddingLeft: '40px' }}
          />
        </div>
      </Card>

      {loading ? (
        <div style={{ textAlign: 'center', padding: 'var(--space-8)' }}>
          <div className="spinner"></div>
          <p style={{ color: 'var(--color-text-secondary)', marginTop: 'var(--space-4)' }}>Retrieving your reports...</p>
        </div>
      ) : filteredReports.length === 0 ? (
        <Card variant="glass" style={{ textAlign: 'center', padding: 'var(--space-10)' }}>
          <ShieldAlert size={48} color="var(--color-text-muted)" style={{ marginBottom: 'var(--space-4)' }} />
          <h3>No Reports Found</h3>
          <p style={{ color: 'var(--color-text-secondary)', marginBottom: 'var(--space-6)' }}>
            {query ? 'No reports match your search criteria.' : 'You have not submitted any threat reports.'}
          </p>
          <Button onClick={() => navigate('/scanner')}>Scan & Report</Button>
        </Card>
      ) : (
        <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-4)' }}>
          {filteredReports.map((report) => {
            const { variant, icon: StatusIcon, label } = getStatusProps(report.status);
            
            return (
              <Card key={report.id} variant="glass" style={{ padding: 'var(--space-5)', display: 'flex', flexDirection: 'column', gap: 'var(--space-3)' }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', flexWrap: 'wrap', gap: 'var(--space-3)' }}>
                  <div style={{ display: 'flex', alignItems: 'center', gap: 'var(--space-3)' }}>
                    <Badge variant={variant} style={{ display: 'flex', alignItems: 'center', gap: 'var(--space-1)' }}>
                      <StatusIcon size={12} /> {label}
                    </Badge>
                    <span style={{ color: 'var(--color-text-tertiary)', fontSize: '0.8rem', fontFamily: 'var(--font-mono)' }}>
                      ID: {report.id}
                    </span>
                    <span style={{ color: 'var(--color-text-tertiary)', fontSize: '0.8rem', fontFamily: 'var(--font-mono)' }}>
                      {new Date(report.timestamp).toLocaleString()}
                    </span>
                  </div>
                </div>

                <div>
                  <h4 style={{ color: 'var(--color-text-primary)', marginBottom: 'var(--space-2)' }}>{getCategoryLabel(report.category)}</h4>
                  <p style={{ color: 'var(--color-text-secondary)', fontSize: '0.95rem', lineHeight: 1.5, margin: 0 }}>
                    {report.description}
                  </p>
                </div>
                
                <div style={{ background: 'var(--color-bg-base)', padding: 'var(--space-3)', borderRadius: 'var(--radius-sm)', border: '1px solid var(--color-border-subtle)', marginTop: 'var(--space-2)' }}>
                  <span style={{ fontSize: '0.75rem', textTransform: 'uppercase', color: 'var(--color-text-tertiary)', display: 'block', marginBottom: 'var(--space-1)' }}>Reported Payload</span>
                  <div style={{ fontFamily: 'var(--font-mono)', fontSize: '0.85rem', color: 'var(--color-text-primary)', wordBreak: 'break-all' }}>
                    {report.payload}
                  </div>
                </div>
              </Card>
            );
          })}
        </div>
      )}
    </div>
  );
};

export default Reports;
