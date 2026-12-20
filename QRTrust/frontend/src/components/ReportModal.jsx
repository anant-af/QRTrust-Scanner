import React, { useState } from 'react';
import { Card, Button } from './ui';
import { reportService } from '../services/reportService';
import { ShieldAlert, X } from 'lucide-react';
import { useToast } from '../context/ToastContext';

const ReportModal = ({ isOpen, onClose, scanResult }) => {
  const { addToast } = useToast();
  const [category, setCategory] = useState('');
  const [description, setDescription] = useState('');
  const [isSubmitting, setIsSubmitting] = useState(false);

  if (!isOpen) return null;

  const handleSubmit = async (e) => {
    e.preventDefault();
    if (!category) {
      addToast({ type: 'error', message: 'Please select a category.' });
      return;
    }

    setIsSubmitting(true);
    try {
      await reportService.submitReport({
        scanId: scanResult?.id || null,
        payload: scanResult?.payload || 'Unknown',
        category,
        description
      });
      addToast({ type: 'success', message: 'Report submitted successfully.' });
      onClose();
    } catch (error) {
      addToast({ type: 'error', message: error.message || 'Failed to submit report' });
    } finally {
      setIsSubmitting(false);
    }
  };

  const categories = [
    { id: 'PHISHING', label: 'Phishing' },
    { id: 'FAKE_PAYMENT', label: 'Fake Payment Recipient' },
    { id: 'SUSPICIOUS_REDIRECT', label: 'Suspicious Redirect' },
    { id: 'IMPERSONATION', label: 'Impersonation' },
    { id: 'MALICIOUS_CONTENT', label: 'Malicious Content' },
    { id: 'OTHER', label: 'Other' },
  ];

  return (
    <div style={{
      position: 'fixed', top: 0, left: 0, right: 0, bottom: 0,
      backgroundColor: 'rgba(0,0,0,0.7)',
      display: 'flex', alignItems: 'center', justifyContent: 'center',
      zIndex: 1000, padding: 'var(--space-4)'
    }}>
      <Card variant="glass" style={{ width: '100%', maxWidth: '500px', position: 'relative' }}>
        <button 
          onClick={onClose}
          style={{ position: 'absolute', top: 'var(--space-4)', right: 'var(--space-4)', background: 'none', border: 'none', color: 'var(--color-text-secondary)', cursor: 'pointer' }}
        >
          <X size={24} />
        </button>
        
        <div style={{ display: 'flex', alignItems: 'center', gap: 'var(--space-3)', marginBottom: 'var(--space-6)' }}>
          <ShieldAlert size={28} color="var(--color-danger)" />
          <h2 style={{ margin: 0, color: 'var(--color-text-primary)' }}>Report Threat</h2>
        </div>

        <form onSubmit={handleSubmit} style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-4)' }}>
          <div>
            <label style={{ display: 'block', marginBottom: 'var(--space-2)', fontSize: '0.875rem', color: 'var(--color-text-secondary)' }}>
              Category
            </label>
            <select
              value={category}
              onChange={(e) => setCategory(e.target.value)}
              style={{
                width: '100%', padding: 'var(--space-3)',
                background: 'var(--color-bg-surface)', border: '1px solid var(--color-border-strong)',
                borderRadius: 'var(--radius-md)', color: 'var(--color-text-primary)',
                fontFamily: 'inherit'
              }}
              disabled={isSubmitting}
            >
              <option value="" disabled>Select a category</option>
              {categories.map(cat => (
                <option key={cat.id} value={cat.id}>{cat.label}</option>
              ))}
            </select>
          </div>

          <div>
            <label style={{ display: 'block', marginBottom: 'var(--space-2)', fontSize: '0.875rem', color: 'var(--color-text-secondary)' }}>
              Description
            </label>
            <textarea
              value={description}
              onChange={(e) => setDescription(e.target.value)}
              placeholder="Provide more details about why this is suspicious..."
              style={{
                width: '100%', padding: 'var(--space-3)',
                background: 'var(--color-bg-surface)', border: '1px solid var(--color-border-strong)',
                borderRadius: 'var(--radius-md)', color: 'var(--color-text-primary)',
                fontFamily: 'inherit', minHeight: '100px', resize: 'vertical'
              }}
              disabled={isSubmitting}
            />
          </div>

          <div style={{ display: 'flex', justifyContent: 'flex-end', gap: 'var(--space-3)', marginTop: 'var(--space-4)' }}>
            <Button type="button" variant="ghost" onClick={onClose} disabled={isSubmitting}>
              Cancel
            </Button>
            <Button type="submit" variant="danger" disabled={isSubmitting}>
              {isSubmitting ? 'Submitting...' : 'Submit Report'}
            </Button>
          </div>
        </form>
      </Card>
    </div>
  );
};

export default ReportModal;

