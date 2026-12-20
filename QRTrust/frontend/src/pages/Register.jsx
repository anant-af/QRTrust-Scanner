import React, { useState } from 'react';
import { useNavigate, Link } from 'react-router-dom';
import { useAuth } from '../context/AuthContext';
import { ShieldPlus, Eye, EyeOff, AlertTriangle, Loader2, CheckCircle2 } from 'lucide-react';
import { Card, Button, Input } from '../components/ui';

const Register = () => {
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [error, setError] = useState(null);
  const [isLoading, setIsLoading] = useState(false);
  
  const { register } = useAuth();
  const navigate = useNavigate();

  // Basic password strength calculation
  const getPasswordStrength = () => {
    if (!password) return { label: 'None', color: 'transparent', width: '0%' };
    if (password.length < 6) return { label: 'Weak', color: 'var(--color-danger)', width: '33%' };
    if (password.length < 10) return { label: 'Medium', color: 'var(--color-warning)', width: '66%' };
    return { label: 'Strong', color: 'var(--color-safe)', width: '100%' };
  };

  const strength = getPasswordStrength();

  const handleSubmit = async (e) => {
    e.preventDefault();
    setError(null);
    
    if (password.length < 6) {
      setError('Passcode must be at least 6 characters long.');
      return;
    }

    setIsLoading(true);
    try {
      await register({ email, password });
      navigate('/dashboard');
    } catch (err) {
      setError(err.message || 'Registration failed. Please try again.');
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
          bottom: '-50px', 
          left: '-50px', 
          width: '150px', 
          height: '150px', 
          background: 'rgba(16, 185, 129, 0.2)', 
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
              background: 'rgba(16, 185, 129, 0.1)', 
              border: '1px solid rgba(16, 185, 129, 0.4)',
              marginBottom: 'var(--space-4)' 
            }}>
              <ShieldPlus size={32} color="var(--color-safe)" />
            </div>
            <h1 className="heading-cyber" style={{ fontSize: '1.75rem', marginBottom: 'var(--space-2)' }}>New Identity</h1>
            <p style={{ color: 'var(--color-text-secondary)', fontSize: '0.875rem' }}>
              Register for secure access to QRTrust.
            </p>
          </div>

          {error && (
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
                {error}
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
            
            <div style={{ marginBottom: 'var(--space-2)' }}>
              <Input 
                id="password"
                label="Passcode"
                type={showPassword ? "text" : "password"} 
                value={password} 
                onChange={e => setPassword(e.target.value)} 
                required 
                placeholder="••••••••" 
                disabled={isLoading}
                autoComplete="new-password"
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
              
              {/* Password strength indicator */}
              {password.length > 0 && (
                <div style={{ marginTop: 'var(--space-2)' }}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: 'var(--space-1)', fontSize: '0.7rem', color: 'var(--color-text-secondary)', textTransform: 'uppercase', letterSpacing: '0.05em' }}>
                    <span>Strength</span>
                    <span style={{ color: strength.color }}>{strength.label}</span>
                  </div>
                  <div style={{ height: '4px', background: 'var(--color-border-strong)', borderRadius: '2px', overflow: 'hidden' }}>
                    <div style={{ 
                      height: '100%', 
                      width: strength.width, 
                      background: strength.color,
                      transition: 'all 0.3s ease'
                    }} />
                  </div>
                </div>
              )}
            </div>
            
            <Button 
              type="submit" 
              variant="primary" 
              style={{ width: '100%', marginTop: 'var(--space-4)', height: '44px' }}
              disabled={isLoading}
            >
              {isLoading ? (
                <>
                  <Loader2 size={18} className="spin" style={{ animation: 'spin 1s linear infinite' }} />
                  <span>Provisioning...</span>
                </>
              ) : (
                <>
                  <CheckCircle2 size={18} />
                  <span>Register Identity</span>
                </>
              )}
            </Button>
          </form>
          
          <div style={{ textAlign: 'center', marginTop: 'var(--space-6)', paddingTop: 'var(--space-6)', borderTop: '1px solid var(--color-border-subtle)' }}>
            <p style={{ color: 'var(--color-text-secondary)', fontSize: '0.875rem', margin: 0 }}>
              Already registered? <Link to="/login" style={{ color: 'var(--color-brand)', fontWeight: 600 }}>Authenticate</Link>
            </p>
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

export default Register;
