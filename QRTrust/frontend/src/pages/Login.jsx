import React, { useState } from 'react';
import { useNavigate, Link, useLocation } from 'react-router-dom';
import { useAuth } from '../context/AuthContext';
import { Shield, Eye, EyeOff, AlertTriangle, Loader2 } from 'lucide-react';
import { Card, Button, Input } from '../components/ui';

const Login = () => {
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [error, setError] = useState(null);
  const [isLoading, setIsLoading] = useState(false);
  
  const { login } = useAuth();
  const navigate = useNavigate();
  const location = useLocation();

  // Check if redirected here due to expired session
  const queryParams = new URLSearchParams(location.search);
  const isExpired = queryParams.get('expired') === 'true';

  const handleSubmit = async (e) => {
    e.preventDefault();
    setError(null);
    setIsLoading(true);
    
    try {
      await login({ email, password });
      navigate('/dashboard');
    } catch (err) {
      setError(err.message || 'Authentication failed. Please check your credentials.');
    } finally {
      setIsLoading(false);
    }
  };

  return (
    <div style={{ 
      display: 'flex', 
      justifyContent: 'center', 
      alignItems: 'center',
      minHeight: 'calc(100vh - 100px)',
      padding: 'var(--space-6)' 
    }}>
      <Card variant="glass" style={{ 
        width: '100%', 
        maxWidth: '420px', 
        padding: 'var(--space-8)',
        position: 'relative',
        overflow: 'hidden'
      }}>
        {/* Subtle decorative glow */}
        <div style={{ 
          position: 'absolute', 
          top: '-50px', 
          right: '-50px', 
          width: '150px', 
          height: '150px', 
          background: 'var(--color-brand-glow)', 
          filter: 'blur(60px)',
          borderRadius: '50%',
          zIndex: 0
        }} />

        <div style={{ position: 'relative', zIndex: 1 }}>
          <div style={{ textAlign: 'center', marginBottom: 'var(--space-8)' }}>
            <div style={{ 
              display: 'inline-flex', 
              alignItems: 'center', 
              justifyContent: 'center', 
              width: '64px', 
              height: '64px', 
              borderRadius: '50%', 
              background: 'rgba(59, 130, 246, 0.1)', 
              border: '1px solid var(--color-brand-glow)',
              marginBottom: 'var(--space-4)' 
            }}>
              <Shield size={32} color="var(--color-brand)" />
            </div>
            <h1 className="heading-cyber" style={{ fontSize: '1.75rem', marginBottom: 'var(--space-2)' }}>Identity Gateway</h1>
            <p style={{ color: 'var(--color-text-secondary)', fontSize: '0.875rem' }}>
              Authenticate to access secure environments.
            </p>
          </div>

          {(error || isExpired) && (
            <div style={{ 
              display: 'flex', 
              alignItems: 'flex-start', 
              gap: 'var(--space-3)', 
              padding: 'var(--space-3)', 
              background: 'var(--color-danger-bg)', 
              border: '1px solid rgba(239, 68, 68, 0.3)', 
              borderRadius: 'var(--radius-md)',
              marginBottom: 'var(--space-6)'
            }}>
              <AlertTriangle size={18} color="var(--color-danger)" style={{ flexShrink: 0, marginTop: '2px' }} />
              <p style={{ color: 'var(--color-danger)', fontSize: '0.875rem', margin: 0, lineHeight: 1.4 }}>
                {error || 'Your secure session has expired. Please authenticate again.'}
              </p>
            </div>
          )}

          <form onSubmit={handleSubmit} style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-2)' }}>
            <Input 
              id="email"
              label="Email / Identifier"
              type="email" 
              value={email} 
              onChange={e => setEmail(e.target.value)} 
              required 
              placeholder="agent@qrtrust.com" 
              disabled={isLoading}
              autoComplete="username"
            />
            
            <Input 
              id="password"
              label="Passcode"
              type={showPassword ? "text" : "password"} 
              value={password} 
              onChange={e => setPassword(e.target.value)} 
              required 
              placeholder="••••••••" 
              disabled={isLoading}
              autoComplete="current-password"
              endIcon={
                <button 
                  type="button" 
                  onClick={() => setShowPassword(!showPassword)}
                  style={{ 
                    background: 'none', 
                    border: 'none', 
                    color: 'var(--color-text-tertiary)', 
                    cursor: 'pointer',
                    display: 'flex',
                    alignItems: 'center',
                    padding: 'var(--space-1)'
                  }}
                  aria-label={showPassword ? "Hide password" : "Show password"}
                >
                  {showPassword ? <EyeOff size={18} /> : <Eye size={18} />}
                </button>
              }
            />
            
            <Button 
              type="submit" 
              variant="primary" 
              style={{ width: '100%', marginTop: 'var(--space-4)', height: '44px' }}
              disabled={isLoading}
            >
              {isLoading ? (
                <>
                  <Loader2 size={18} className="spin" style={{ animation: 'spin 1s linear infinite' }} />
                  <span>Verifying Identity...</span>
                </>
              ) : (
                <span>Authenticate</span>
              )}
            </Button>
          </form>
          
          <div style={{ textAlign: 'center', marginTop: 'var(--space-6)', paddingTop: 'var(--space-6)', borderTop: '1px solid var(--color-border-subtle)' }}>
            <p style={{ color: 'var(--color-text-secondary)', fontSize: '0.875rem', margin: 0 }}>
              Unregistered? <Link to="/register" style={{ color: 'var(--color-brand)', fontWeight: 600 }}>Create Identity</Link>
            </p>
            <div style={{ marginTop: 'var(--space-4)', padding: 'var(--space-3)', background: 'rgba(255,255,255,0.03)', borderRadius: 'var(--radius-sm)', fontSize: '0.75rem', color: 'var(--color-text-tertiary)' }}>
              <strong>Demo accounts:</strong><br/>
              Admin: admin@qrtrust.com / admin123<br/>
              User: user@qrtrust.com / user123
            </div>
          </div>
        </div>
      </Card>
      
      <style>{`
        @keyframes spin {
          from { transform: rotate(0deg); }
          to { transform: rotate(360deg); }
        }
      `}</style>
    </div>
  );
};

export default Login;
