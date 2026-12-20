import React from 'react';
import { useNavigate } from 'react-router-dom';
import { ShieldAlert, ArrowLeft } from 'lucide-react';
import { Card, Button } from '../components/ui';

const NotFound = () => {
  const navigate = useNavigate();
  return (
    <div style={{ display: 'flex', justifyContent: 'center', alignItems: 'center', minHeight: '60vh', padding: 'var(--space-4)' }}>
      <Card variant="glass" style={{ textAlign: 'center', padding: 'var(--space-8)', maxWidth: '400px' }}>
        <ShieldAlert size={48} color="var(--color-danger)" style={{ margin: '0 auto var(--space-4)' }} />
        <h1 className="heading-cyber" style={{ fontSize: '1.5rem', marginBottom: 'var(--space-2)' }}>404 - Not Found</h1>
        <p style={{ color: 'var(--color-text-secondary)', marginBottom: 'var(--space-6)' }}>The requested security resource does not exist or has been moved.</p>
        <Button variant="primary" onClick={() => navigate('/')}>
          <ArrowLeft size={16} style={{ marginRight: 'var(--space-2)' }} /> Return to Safety
        </Button>
      </Card>
    </div>
  );
};

export default NotFound;
