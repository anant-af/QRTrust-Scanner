import React from 'react';
import { AlertOctagon } from 'lucide-react';
import { Card, Button } from '../components/ui';

export class AppErrorBoundary extends React.Component {
  constructor(props) {
    super(props);
    this.state = { hasError: false, error: null };
  }

  static getDerivedStateFromError(error) {
    return { hasError: true, error };
  }

  componentDidCatch(error, errorInfo) {
    console.error('AppErrorBoundary caught an error:', error, errorInfo);
    // In production, log to a secure error tracking service instead
    // of console.error to prevent leaking sensitive data.
  }

  render() {
    if (this.state.hasError) {
      return (
        <div style={{ display: 'flex', justifyContent: 'center', alignItems: 'center', minHeight: '100vh', padding: 'var(--space-4)', background: 'var(--color-bg-base)' }}>
          <Card variant="glass" style={{ textAlign: 'center', padding: 'var(--space-8)', maxWidth: '500px', borderTop: '4px solid var(--color-danger)' }}>
            <AlertOctagon size={48} color="var(--color-danger)" style={{ margin: '0 auto var(--space-4)' }} />
            <h1 className="heading-cyber" style={{ fontSize: '1.5rem', marginBottom: 'var(--space-2)', color: 'var(--color-danger)' }}>System Failure</h1>
            <p style={{ color: 'var(--color-text-secondary)', marginBottom: 'var(--space-6)' }}>A critical error occurred within the UI layer. Security posture remains intact, but the current module has crashed.</p>
            <Button variant="primary" onClick={() => window.location.href = '/'}>
              Reboot Application
            </Button>
          </Card>
        </div>
      );
    }

    return this.props.children;
  }
}
