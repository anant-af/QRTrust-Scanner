import React, { useState, useEffect, useCallback } from 'react';
import { Plus, Search, AlertTriangle, Edit2, Trash2, X, Power, PowerOff } from 'lucide-react';
import { Card, Badge, Button, Input } from '../components/ui';
import { adminService } from '../services/adminService';
import { useNavigate } from 'react-router-dom';
import { useToast } from '../context/ToastContext';

const Modal = ({ isOpen, onClose, title, children }) => {
  if (!isOpen) return null;
  
  return (
    <div style={{
      position: 'fixed',
      top: 0, left: 0, right: 0, bottom: 0,
      backgroundColor: 'rgba(0,0,0,0.8)',
      backdropFilter: 'blur(4px)',
      display: 'flex',
      alignItems: 'center',
      justifyContent: 'center',
      zIndex: 1000
    }}>
      <div style={{
        backgroundColor: 'var(--color-bg-base)',
        border: '1px solid var(--color-border-strong)',
        borderRadius: 'var(--radius-lg)',
        width: '100%',
        maxWidth: '500px',
        padding: 'var(--space-6)',
        boxShadow: '0 25px 50px -12px rgba(0, 0, 0, 0.5)'
      }}>
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 'var(--space-6)' }}>
          <h3 style={{ margin: 0, color: 'var(--color-text-primary)' }}>{title}</h3>
          <button onClick={onClose} style={{ background: 'none', border: 'none', color: 'var(--color-text-secondary)', cursor: 'pointer' }}>
            <X size={24} />
          </button>
        </div>
        {children}
      </div>
    </div>
  );
};

const AdminThreats = () => {
  const { addToast } = useToast();
  const navigate = useNavigate();
  const [threats, setThreats] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  
  // Search and filters
  const [search, setSearch] = useState('');
  const [typeFilter, setTypeFilter] = useState('ALL');
  const [statusFilter, setStatusFilter] = useState('ALL');
  
  // Modals state
  const [isThreatModalOpen, setIsThreatModalOpen] = useState(false);
  const [isConfirmModalOpen, setIsConfirmModalOpen] = useState(false);
  
  // Form state
  const [currentThreat, setCurrentThreat] = useState(null);
  const [confirmAction, setConfirmAction] = useState(null);
  const [actionLoading, setActionLoading] = useState(false);

  const fetchThreats = useCallback(async () => {
    setLoading(true);
    try {
      const response = await adminService.getThreats({ search, type: typeFilter, status: statusFilter });
      setThreats(response.data);
    } catch (err) {
      console.error(err);
      setError('Failed to fetch threat indicators.');
    } finally {
      setLoading(false);
    }
  }, [search, typeFilter, statusFilter]);

  useEffect(() => {
    fetchThreats();
  }, [fetchThreats]);

  const handleOpenModal = (threat = null) => {
    setCurrentThreat(threat || {
      indicator: '',
      type: 'DOMAIN',
      source: 'Manual Entry',
      confidence: 'HIGH',
      status: 'ACTIVE',
      reason: '',
      expiry: ''
    });
    setIsThreatModalOpen(true);
  };

  const handleSaveThreat = async (e) => {
    e.preventDefault();
    setActionLoading(true);
    try {
      if (currentThreat.id) {
        await adminService.updateThreat(currentThreat.id, currentThreat);
      } else {
        await adminService.addThreat(currentThreat);
      }
      setIsThreatModalOpen(false);
      fetchThreats();
    } catch (err) {
      addToast({ type: 'error', message: 'Failed to save threat: ' + err.message });
    } finally {
      setActionLoading(false);
    }
  };

  const confirmToggleStatus = (threat) => {
    const newStatus = threat.status === 'ACTIVE' ? 'DISABLED' : 'ACTIVE';
    setConfirmAction({
      type: 'STATUS',
      threat,
      newStatus,
      title: `${newStatus === 'ACTIVE' ? 'Enable' : 'Disable'} Indicator?`,
      message: `Are you sure you want to ${newStatus === 'ACTIVE' ? 'enable' : 'disable'} ${threat.indicator}? ${newStatus === 'ACTIVE' ? 'This will block matching payloads.' : 'This indicator will no longer flag payloads.'}`
    });
    setIsConfirmModalOpen(true);
  };

  const confirmDelete = (threat) => {
    setConfirmAction({
      type: 'DELETE',
      threat,
      title: 'Delete Indicator?',
      message: `CRITICAL WARNING: Are you sure you want to permanently delete the indicator ${threat.indicator}? This action cannot be undone and may expose users to this threat.`
    });
    setIsConfirmModalOpen(true);
  };

  const executeConfirmAction = async () => {
    setActionLoading(true);
    try {
      if (confirmAction.type === 'STATUS') {
        await adminService.updateThreat(confirmAction.threat.id, { status: confirmAction.newStatus });
      } else if (confirmAction.type === 'DELETE') {
        await adminService.deleteThreat(confirmAction.threat.id);
      }
      setIsConfirmModalOpen(false);
      fetchThreats();
    } catch (err) {
      addToast({ type: 'error', message: 'Failed to execute action: ' + err.message });
    } finally {
      setActionLoading(false);
    }
  };

  return (
    <div style={{ padding: '0 var(--space-4)', maxWidth: '1400px', margin: '0 auto' }}>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-end', marginBottom: 'var(--space-8)' }}>
        <div>
          <h2 className="heading-cyber" style={{ margin: 0 }}>Threat Intelligence Management</h2>
          <p style={{ color: 'var(--color-text-secondary)', margin: 'var(--space-2) 0 0 0' }}>Manage Indicators of Compromise (IoC)</p>
        </div>
        <div style={{ display: 'flex', gap: 'var(--space-4)' }}>
          <Button variant="outline" onClick={() => navigate('/admin')}>Dashboard</Button>
          <Button variant="primary" onClick={() => handleOpenModal()} style={{ display: 'flex', alignItems: 'center', gap: 'var(--space-2)' }}>
            <Plus size={18} /> Add Indicator
          </Button>
        </div>
      </div>

      <Card variant="glass" style={{ padding: 'var(--space-6)', marginBottom: 'var(--space-6)' }}>
        <div style={{ display: 'flex', gap: 'var(--space-4)', marginBottom: 'var(--space-6)', flexWrap: 'wrap' }}>
          <div style={{ flex: 1, minWidth: '250px', position: 'relative' }}>
            <Search size={18} style={{ position: 'absolute', left: 'var(--space-3)', top: '50%', transform: 'translateY(-50%)', color: 'var(--color-text-secondary)' }} />
            <Input 
              placeholder="Search indicators or reasons..." 
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              style={{ paddingLeft: 'calc(var(--space-8) + var(--space-2))', width: '100%' }}
            />
          </div>
          
          <select 
            value={typeFilter} 
            onChange={(e) => setTypeFilter(e.target.value)}
            style={{ 
              backgroundColor: 'var(--color-bg-input)', 
              color: 'var(--color-text-primary)', 
              border: '1px solid var(--color-border-base)', 
              borderRadius: 'var(--radius-md)', 
              padding: 'var(--space-2) var(--space-4)' 
            }}
          >
            <option value="ALL">All Types</option>
            <option value="DOMAIN">Domain</option>
            <option value="URL">URL</option>
            <option value="UPI_ID">UPI ID</option>
            <option value="IP">IP Address</option>
          </select>

          <select 
            value={statusFilter} 
            onChange={(e) => setStatusFilter(e.target.value)}
            style={{ 
              backgroundColor: 'var(--color-bg-input)', 
              color: 'var(--color-text-primary)', 
              border: '1px solid var(--color-border-base)', 
              borderRadius: 'var(--radius-md)', 
              padding: 'var(--space-2) var(--space-4)' 
            }}
          >
            <option value="ALL">All Statuses</option>
            <option value="ACTIVE">Active</option>
            <option value="DISABLED">Disabled</option>
          </select>
        </div>

        {loading ? (
          <div style={{ padding: 'var(--space-8)', textAlign: 'center', color: 'var(--color-text-secondary)' }}>
            Loading threat data...
          </div>
        ) : error ? (
          <div style={{ padding: 'var(--space-8)', textAlign: 'center', color: 'var(--color-danger)' }}>
            {error}
          </div>
        ) : (
          <div style={{ overflowX: 'auto' }}>
            <table style={{ width: '100%', borderCollapse: 'collapse', textAlign: 'left' }}>
              <thead>
                <tr style={{ borderBottom: '1px solid var(--color-border-strong)' }}>
                  <th style={{ padding: 'var(--space-4) var(--space-2)', color: 'var(--color-text-secondary)', fontWeight: 600, fontSize: '0.875rem' }}>Indicator</th>
                  <th style={{ padding: 'var(--space-4) var(--space-2)', color: 'var(--color-text-secondary)', fontWeight: 600, fontSize: '0.875rem' }}>Type</th>
                  <th style={{ padding: 'var(--space-4) var(--space-2)', color: 'var(--color-text-secondary)', fontWeight: 600, fontSize: '0.875rem' }}>Confidence</th>
                  <th style={{ padding: 'var(--space-4) var(--space-2)', color: 'var(--color-text-secondary)', fontWeight: 600, fontSize: '0.875rem' }}>Reason</th>
                  <th style={{ padding: 'var(--space-4) var(--space-2)', color: 'var(--color-text-secondary)', fontWeight: 600, fontSize: '0.875rem' }}>Status</th>
                  <th style={{ padding: 'var(--space-4) var(--space-2)', color: 'var(--color-text-secondary)', fontWeight: 600, fontSize: '0.875rem' }}>Actions</th>
                </tr>
              </thead>
              <tbody>
                {threats.map((threat) => (
                  <tr key={threat.id} style={{ borderBottom: '1px solid var(--color-border-subtle)' }} className="table-row-hover">
                    <td style={{ padding: 'var(--space-4) var(--space-2)', fontFamily: 'var(--font-mono)', fontSize: '0.875rem', color: 'var(--color-text-primary)' }}>
                      {threat.indicator}
                      <div style={{ fontSize: '0.75rem', color: 'var(--color-text-muted)', marginTop: '4px', fontFamily: 'var(--font-sans)' }}>
                        Added: {new Date(threat.createdAt).toLocaleDateString()}
                      </div>
                    </td>
                    <td style={{ padding: 'var(--space-4) var(--space-2)' }}>
                      <Badge variant="outline">{threat.type}</Badge>
                    </td>
                    <td style={{ padding: 'var(--space-4) var(--space-2)' }}>
                      <Badge variant={threat.confidence === 'CRITICAL' || threat.confidence === 'HIGH' ? 'danger' : 'warning'}>
                        {threat.confidence}
                      </Badge>
                    </td>
                    <td style={{ padding: 'var(--space-4) var(--space-2)', fontSize: '0.875rem', color: 'var(--color-text-secondary)', maxWidth: '200px', textOverflow: 'ellipsis', overflow: 'hidden', whiteSpace: 'nowrap' }}>
                      {threat.reason}
                    </td>
                    <td style={{ padding: 'var(--space-4) var(--space-2)' }}>
                      <Badge variant={threat.status === 'ACTIVE' ? 'safe' : 'default'}>{threat.status}</Badge>
                    </td>
                    <td style={{ padding: 'var(--space-4) var(--space-2)' }}>
                      <div style={{ display: 'flex', gap: 'var(--space-2)' }}>
                        <button onClick={() => handleOpenModal(threat)} title="Edit" style={{ background: 'none', border: 'none', color: 'var(--color-text-secondary)', cursor: 'pointer', padding: '4px' }}>
                          <Edit2 size={16} />
                        </button>
                        <button onClick={() => confirmToggleStatus(threat)} title={threat.status === 'ACTIVE' ? 'Disable' : 'Enable'} style={{ background: 'none', border: 'none', color: threat.status === 'ACTIVE' ? 'var(--color-warning)' : 'var(--color-safe)', cursor: 'pointer', padding: '4px' }}>
                          {threat.status === 'ACTIVE' ? <PowerOff size={16} /> : <Power size={16} />}
                        </button>
                        <button onClick={() => confirmDelete(threat)} title="Delete" style={{ background: 'none', border: 'none', color: 'var(--color-danger)', cursor: 'pointer', padding: '4px' }}>
                          <Trash2 size={16} />
                        </button>
                      </div>
                    </td>
                  </tr>
                ))}
                {threats.length === 0 && (
                  <tr>
                    <td colSpan="6" style={{ padding: 'var(--space-8)', textAlign: 'center', color: 'var(--color-text-secondary)' }}>
                      No threat indicators found.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        )}
      </Card>

      {/* Add/Edit Modal */}
      <Modal 
        isOpen={isThreatModalOpen} 
        onClose={() => !actionLoading && setIsThreatModalOpen(false)}
        title={currentThreat?.id ? 'Edit Indicator' : 'Add Threat Indicator'}
      >
        <form onSubmit={handleSaveThreat}>
          <div style={{ display: 'grid', gap: 'var(--space-4)' }}>
            <div>
              <label style={{ display: 'block', marginBottom: 'var(--space-1)', fontSize: '0.875rem', color: 'var(--color-text-secondary)' }}>Indicator (Domain, URL, IP, etc.)</label>
              <Input 
                required 
                value={currentThreat?.indicator || ''} 
                onChange={(e) => setCurrentThreat({...currentThreat, indicator: e.target.value})}
                style={{ width: '100%', fontFamily: 'var(--font-mono)' }}
                placeholder="e.g., example-phish.com"
              />
            </div>
            
            <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 'var(--space-4)' }}>
              <div>
                <label style={{ display: 'block', marginBottom: 'var(--space-1)', fontSize: '0.875rem', color: 'var(--color-text-secondary)' }}>Type</label>
                <select 
                  value={currentThreat?.type || 'DOMAIN'}
                  onChange={(e) => setCurrentThreat({...currentThreat, type: e.target.value})}
                  style={{ width: '100%', padding: 'var(--space-2)', borderRadius: 'var(--radius-md)', background: 'var(--color-bg-input)', color: 'var(--color-text-primary)', border: '1px solid var(--color-border-base)' }}
                >
                  <option value="DOMAIN">Domain</option>
                  <option value="URL">URL</option>
                  <option value="UPI_ID">UPI ID</option>
                  <option value="IP">IP Address</option>
                  <option value="PATTERN">Regex Pattern</option>
                </select>
              </div>
              <div>
                <label style={{ display: 'block', marginBottom: 'var(--space-1)', fontSize: '0.875rem', color: 'var(--color-text-secondary)' }}>Confidence</label>
                <select 
                  value={currentThreat?.confidence || 'HIGH'}
                  onChange={(e) => setCurrentThreat({...currentThreat, confidence: e.target.value})}
                  style={{ width: '100%', padding: 'var(--space-2)', borderRadius: 'var(--radius-md)', background: 'var(--color-bg-input)', color: 'var(--color-text-primary)', border: '1px solid var(--color-border-base)' }}
                >
                  <option value="LOW">Low</option>
                  <option value="MEDIUM">Medium</option>
                  <option value="HIGH">High</option>
                  <option value="CRITICAL">Critical</option>
                </select>
              </div>
            </div>

            <div>
              <label style={{ display: 'block', marginBottom: 'var(--space-1)', fontSize: '0.875rem', color: 'var(--color-text-secondary)' }}>Reason / Context</label>
              <Input 
                required 
                value={currentThreat?.reason || ''} 
                onChange={(e) => setCurrentThreat({...currentThreat, reason: e.target.value})}
                style={{ width: '100%' }}
                placeholder="e.g., Confirmed phishing campaign targeting bank users"
              />
            </div>

            <div>
              <label style={{ display: 'block', marginBottom: 'var(--space-1)', fontSize: '0.875rem', color: 'var(--color-text-secondary)' }}>Expiry Date (Optional)</label>
              <Input 
                type="date"
                value={currentThreat?.expiry ? currentThreat.expiry.split('T')[0] : ''} 
                onChange={(e) => setCurrentThreat({...currentThreat, expiry: e.target.value ? new Date(e.target.value).toISOString() : null})}
                style={{ width: '100%' }}
              />
            </div>

            <div style={{ display: 'flex', justifyContent: 'flex-end', gap: 'var(--space-3)', marginTop: 'var(--space-4)' }}>
              <Button type="button" variant="outline" onClick={() => setIsThreatModalOpen(false)} disabled={actionLoading}>Cancel</Button>
              <Button type="submit" variant="primary" disabled={actionLoading}>
                {actionLoading ? 'Saving...' : 'Save Indicator'}
              </Button>
            </div>
          </div>
        </form>
      </Modal>

      {/* Confirm Action Modal */}
      <Modal 
        isOpen={isConfirmModalOpen} 
        onClose={() => !actionLoading && setIsConfirmModalOpen(false)}
        title={
          <div style={{ display: 'flex', alignItems: 'center', gap: 'var(--space-2)', color: confirmAction?.type === 'DELETE' ? 'var(--color-danger)' : 'var(--color-warning)' }}>
            <AlertTriangle size={24} /> {confirmAction?.title}
          </div>
        }
      >
        <div>
          <p style={{ color: 'var(--color-text-primary)', marginBottom: 'var(--space-6)', lineHeight: 1.5 }}>
            {confirmAction?.message}
          </p>
          <div style={{ display: 'flex', justifyContent: 'flex-end', gap: 'var(--space-3)' }}>
            <Button variant="outline" onClick={() => setIsConfirmModalOpen(false)} disabled={actionLoading}>Cancel</Button>
            <Button 
              variant={confirmAction?.type === 'DELETE' ? 'danger' : 'primary'} 
              onClick={executeConfirmAction}
              disabled={actionLoading}
            >
              {actionLoading ? 'Processing...' : 'Confirm Action'}
            </Button>
          </div>
        </div>
      </Modal>
    </div>
  );
};

export default AdminThreats;
