import React from 'react';
import { useAuth } from '../context/AuthContext';
import { useNavigate } from 'react-router-dom';
import { Shield, User, LogOut, Lock, Database, Info, AlertTriangle } from 'lucide-react';
import { Card, Button, Badge } from '../components/ui';
import { TrustLensScene, SecurityCore, DataLayer } from '../components/3d';
import { setSceneState } from '../context/sceneStore';

const Profile = () => {
  const { user, logout } = useAuth();
  const navigate = useNavigate();

  const handleLogout = () => {
    logout();
    navigate('/login');
  };

  React.useEffect(() => {
    setSceneState({
      cameraPosition: [0, 1, 6],
      parallaxEnabled: true,
      showGrid: true,
      showParticles: true,
      gridColor: '#3B82F6',
      particleColor: '#60A5FA',
      coreStatus: 'safe',
      corePosition: [0, 1, 0],
      coreScale: 1.2,
      showBeam: false,
      showDataLayer: true
    });
  }, []);

  if (!user) {
    return (
      <div style={{ padding: 'var(--space-8)', textAlign: 'center', color: 'var(--color-text-secondary)' }}>
        Loading profile information...
      </div>
    );
  }

  return (
    <div style={{ padding: '0 var(--space-4)', display: 'flex', flexDirection: 'column', alignItems: 'center' }}>
      
      {/* 3D Privacy Environment is handled globally by Global3DScene */}
      <div style={{ width: '100%', height: '140px', position: 'relative', marginTop: 'var(--space-4)', marginBottom: 'var(--space-8)' }}>
        <div style={{ position: 'absolute', bottom: '20px', left: 0, right: 0, textAlign: 'center', pointerEvents: 'none' }}>
          <h2 className="heading-cyber" style={{ fontSize: '2rem', margin: 0 }}>Account & Privacy</h2>
          <p style={{ color: 'var(--color-text-secondary)', fontSize: '0.875rem' }}>Secure Data Environment</p>
        </div>
      </div>

      <div style={{ width: '100%', maxWidth: '800px', display: 'grid', gap: 'var(--space-6)' }}>
        
        {/* User Information */}
        <section>
          <h3 style={{ color: 'var(--color-text-tertiary)', fontSize: '0.75rem', textTransform: 'uppercase', letterSpacing: '0.05em', marginBottom: 'var(--space-3)', display: 'flex', alignItems: 'center', gap: 'var(--space-2)' }}>
            <User size={14} /> User Information
          </h3>
          <Card variant="surface" style={{ padding: 'var(--space-5)' }}>
            <div style={{ display: 'grid', gap: 'var(--space-4)' }}>
              <div>
                <div style={{ color: 'var(--color-text-tertiary)', fontSize: '0.75rem', textTransform: 'uppercase' }}>Email Address</div>
                <div style={{ color: 'var(--color-text-primary)', fontSize: '1.125rem', fontWeight: 500, marginTop: 'var(--space-1)' }}>{user.email}</div>
              </div>
              <div style={{ height: '1px', background: 'var(--color-border-subtle)' }} />
              <div>
                <div style={{ color: 'var(--color-text-tertiary)', fontSize: '0.75rem', textTransform: 'uppercase' }}>Account ID</div>
                <div style={{ color: 'var(--color-text-secondary)', fontSize: '0.875rem', marginTop: 'var(--space-1)', fontFamily: 'var(--font-mono)' }}>{user.id}</div>
              </div>
            </div>
          </Card>
        </section>

        {/* Account & Role */}
        <section>
          <h3 style={{ color: 'var(--color-text-tertiary)', fontSize: '0.75rem', textTransform: 'uppercase', letterSpacing: '0.05em', marginBottom: 'var(--space-3)', display: 'flex', alignItems: 'center', gap: 'var(--space-2)' }}>
            <Shield size={14} /> Account Status & Role
          </h3>
          <Card variant="surface" style={{ padding: 'var(--space-5)' }}>
            <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 'var(--space-4)' }}>
              <div>
                <div style={{ color: 'var(--color-text-tertiary)', fontSize: '0.75rem', textTransform: 'uppercase', marginBottom: 'var(--space-2)' }}>Access Role</div>
                <Badge variant={user.role === 'ADMIN' ? 'brand' : 'outline'}>{user.role}</Badge>
              </div>
              <div>
                <div style={{ color: 'var(--color-text-tertiary)', fontSize: '0.75rem', textTransform: 'uppercase', marginBottom: 'var(--space-2)' }}>Status</div>
                <Badge variant="safe">ACTIVE</Badge>
              </div>
            </div>
            {user.role === 'ADMIN' && (
              <div style={{ marginTop: 'var(--space-4)', padding: 'var(--space-3)', background: 'var(--color-bg-base)', borderLeft: '2px solid var(--color-brand)', fontSize: '0.875rem', color: 'var(--color-text-secondary)' }}>
                Administrator access granted. You have access to the Admin Dashboard.
              </div>
            )}
          </Card>
        </section>

        {/* Privacy & Data */}
        <section>
          <h3 style={{ color: 'var(--color-text-tertiary)', fontSize: '0.75rem', textTransform: 'uppercase', letterSpacing: '0.05em', marginBottom: 'var(--space-3)', display: 'flex', alignItems: 'center', gap: 'var(--space-2)' }}>
            <Database size={14} /> Privacy & Data Handling
          </h3>
          <Card variant="glass" style={{ padding: 'var(--space-5)', border: '1px solid var(--color-border-strong)' }}>
            <div style={{ display: 'flex', gap: 'var(--space-3)', marginBottom: 'var(--space-4)' }}>
              <Info size={20} color="var(--color-brand)" style={{ flexShrink: 0, marginTop: '2px' }} />
              <div>
                <h4 style={{ color: 'var(--color-text-primary)', margin: '0 0 var(--space-1) 0', fontSize: '1rem' }}>Data Transparency</h4>
                <p style={{ color: 'var(--color-text-secondary)', fontSize: '0.875rem', lineHeight: 1.5, margin: 0 }}>
                  QRTrust processes and retains specific data to provide security analysis and historical records. Below is exactly what information is handled within your account.
                </p>
              </div>
            </div>

            <div style={{ display: 'grid', gap: 'var(--space-3)' }}>
              <div style={{ background: 'var(--color-bg-base)', padding: 'var(--space-3)', borderRadius: 'var(--radius-sm)' }}>
                <div style={{ color: 'var(--color-text-primary)', fontWeight: 600, fontSize: '0.875rem' }}>QR Scan History</div>
                <div style={{ color: 'var(--color-text-secondary)', fontSize: '0.875rem', marginTop: 'var(--space-1)' }}>Your analyzed QR scans and their security results appear in your account history.</div>
              </div>
              <div style={{ background: 'var(--color-bg-base)', padding: 'var(--space-3)', borderRadius: 'var(--radius-sm)' }}>
                <div style={{ color: 'var(--color-text-primary)', fontWeight: 600, fontSize: '0.875rem' }}>Decoded Payloads</div>
                <div style={{ color: 'var(--color-text-secondary)', fontSize: '0.875rem', marginTop: 'var(--space-1)' }}>Decoded QR information (such as URLs or UPI parameters) is retained in your scan records for your review.</div>
              </div>
            </div>

            <div style={{ marginTop: 'var(--space-4)', padding: 'var(--space-3)', display: 'flex', gap: 'var(--space-3)', background: 'rgba(245, 158, 11, 0.1)', border: '1px solid rgba(245, 158, 11, 0.2)', borderRadius: 'var(--radius-sm)' }}>
              <AlertTriangle size={16} color="var(--color-warning)" style={{ flexShrink: 0, marginTop: '2px' }} />
              <div style={{ color: 'var(--color-warning)', fontSize: '0.75rem', lineHeight: 1.5 }}>
                <strong>Note on Data Controls:</strong> Automated deletion of scan history or account data export is currently unavailable in this version of QRTrust.
              </div>
            </div>
          </Card>
        </section>

        {/* Security / Session Actions */}
        <section style={{ marginBottom: 'var(--space-12)' }}>
          <h3 style={{ color: 'var(--color-text-tertiary)', fontSize: '0.75rem', textTransform: 'uppercase', letterSpacing: '0.05em', marginBottom: 'var(--space-3)', display: 'flex', alignItems: 'center', gap: 'var(--space-2)' }}>
            <Lock size={14} /> Session & Actions
          </h3>
          <Card variant="surface" style={{ padding: 'var(--space-5)' }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 'var(--space-4)' }}>
              <div>
                <div style={{ color: 'var(--color-text-primary)', fontWeight: 500 }}>Active Session</div>
                <div style={{ color: 'var(--color-text-secondary)', fontSize: '0.875rem' }}>You are currently logged in securely.</div>
              </div>
              <Button variant="outline" onClick={handleLogout} style={{ color: 'var(--color-text-primary)' }}>
                <LogOut size={16} style={{ marginRight: 'var(--space-2)' }} /> Secure Logout
              </Button>
            </div>
          </Card>
        </section>

      </div>
    </div>
  );
};

export default Profile;
