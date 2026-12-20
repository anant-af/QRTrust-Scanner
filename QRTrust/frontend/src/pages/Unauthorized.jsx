import React from 'react';
import { useNavigate } from 'react-router-dom';
import { AlertOctagon, ArrowLeft } from 'lucide-react';
import { Card, Button } from '../components/ui';

const Unauthorized = () => {
  const navigate = useNavigate();
  return (
    <div style={{ display: 'flex', justifyContent: 'center', alignItems: 'center', minHeight: '60vh', padding: 'var(--space-4)' }}>
      <Card variant="glass" style={{ textAlign: 'center', padding: 'var(--space-8)', maxWidth: '400px', borderTop: '4px solid var(--color-danger)' }}>
        <AlertOctagon size={48} color="var(--color-danger)" style={{ margin: '0 auto var(--space-4)' }} />
        <h1 className="heading-cyber" style={{ fontSize: '1.5rem', marginBottom: 'var(--space-2)', color: 'var(--color-danger)' }}>403 - Access Denied</h1>
        <p style={{ color: 'var(--color-text-secondary)', marginBottom: 'var(--space-6)' }}>You do not have the required authorization clearance to access this module.</p>
        <Button variant="primary" onClick={() => navigate('/')}>
          <ArrowLeft size={16} style={{ marginRight: 'var(--space-2)' }} /> Return to Home
        </Button>
      </Card>
    </div>
  );
};

export default Unauthorized;
