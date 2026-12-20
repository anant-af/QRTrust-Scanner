import React, { useState } from 'react';
import { Link, useLocation, useNavigate } from 'react-router-dom';
import { useAuth } from '../context/AuthContext';
import { Shield, LogOut, Menu, X, User } from 'lucide-react';
import { Button } from './ui';

const GithubIcon = ({ size = 16 }) => (
  <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
    <path d="M9 19c-5 1.5-5-2.5-7-3m14 6v-3.87a3.37 3.37 0 0 0-.94-2.61c3.14-.35 6.44-1.54 6.44-7A5.44 5.44 0 0 0 20 4.77 5.07 5.07 0 0 0 19.91 1S18.73.65 16 2.48a13.38 13.38 0 0 0-7 0C6.27.65 5.09 1 5.09 1A5.07 5.07 0 0 0 5 4.77a5.44 5.44 0 0 0-1.5 3.78c0 5.42 3.3 6.61 6.44 7A3.37 3.37 0 0 0 9 18.13V22" />
  </svg>
);

const Navbar = () => {
  const { user, isAuthenticated, logout } = useAuth();
  const location = useLocation();
  const navigate = useNavigate();
  const [isMobileMenuOpen, setIsMobileMenuOpen] = useState(false);

  const toggleMobileMenu = () => setIsMobileMenuOpen(!isMobileMenuOpen);

  const navLinks = isAuthenticated ? [
    { name: 'DASHBOARD', path: '/dashboard' },
    { name: 'SCANNER', path: '/scanner' },
    { name: 'HISTORY', path: '/history' },
    { name: 'REPORTS', path: '/reports' },
    ...(user?.role === 'ADMIN' ? [{ name: 'ADMIN', path: '/admin' }] : [])
  ] : [
    { name: 'SECURITY HUB', path: '/scanner' },
    { name: 'HOW IT WORKS', path: '/#workflow' },
    { name: 'TELEMETRY', path: '/#telemetry' }
  ];

  return (
    <>
      <nav style={{
        display: 'flex',
        justifyContent: 'space-between',
        alignItems: 'center',
        padding: '0.875rem 2rem',
        borderBottom: '1px solid rgba(255, 255, 255, 0.08)',
        background: 'rgba(0, 0, 0, 0.92)',
        backdropFilter: 'blur(16px)',
        position: 'sticky',
        top: 0,
        zIndex: 100
      }}>
        {/* Brand Logo */}
        <Link to="/" style={{ display: 'flex', alignItems: 'center', gap: '0.625rem', textDecoration: 'none' }}>
          {/* Watermelon cyber glyph */}
          <div style={{
            width: '28px',
            height: '28px',
            borderRadius: '4px',
            background: 'var(--color-brand)',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'center',
            color: '#000000',
            boxShadow: '0 0 14px var(--color-brand-glow)'
          }}>
            <Shield size={18} strokeWidth={2.5} />
          </div>
          <div style={{ display: 'flex', alignItems: 'baseline', gap: '0.4rem' }}>
            <span style={{ 
              color: '#FFFFFF', 
              fontWeight: 800, 
              fontSize: '1.05rem', 
              letterSpacing: '0.06em', 
              fontFamily: 'var(--font-sans)' 
            }}>
              QRTRUST
            </span>
            <span style={{ 
              color: 'var(--color-brand)', 
              fontSize: '0.65rem', 
              fontFamily: 'var(--font-mono)', 
              fontWeight: 600,
              letterSpacing: '0.1em'
            }}>
              // PROTOCOL
            </span>
          </div>
        </Link>
        
        {/* Desktop Navigation */}
        <div className="desktop-nav" style={{ display: 'flex', gap: '1.75rem', alignItems: 'center' }}>
          {navLinks.map((link) => {
            const isActive = location.pathname === link.path;
            return (
              <Link 
                key={link.name} 
                to={link.path} 
                style={{ 
                  color: isActive ? 'var(--color-brand)' : '#A1A1AA', 
                  fontWeight: isActive ? 700 : 500, 
                  fontSize: '0.75rem',
                  fontFamily: 'var(--font-mono)',
                  letterSpacing: '0.08em',
                  textDecoration: 'none',
                  transition: 'color 0.15s ease',
                  position: 'relative',
                  padding: '4px 0'
                }}
              >
                {link.name}
                {isActive && (
                  <span style={{
                    position: 'absolute',
                    bottom: 0,
                    left: 0,
                    right: 0,
                    height: '2px',
                    background: 'var(--color-brand)',
                    boxShadow: '0 0 8px var(--color-brand)'
                  }} />
                )}
              </Link>
            );
          })}
        </div>

        {/* Desktop Actions / Status */}
        <div className="desktop-nav" style={{ display: 'flex', alignItems: 'center', gap: '1rem' }}>
          {/* Telemetry Status indicator */}
          <div style={{
            display: 'flex',
            alignItems: 'center',
            gap: '0.4rem',
            fontFamily: 'var(--font-mono)',
            fontSize: '0.6875rem',
            color: '#71717A',
            padding: '0.3rem 0.6rem',
            borderRadius: '4px',
            border: '1px solid rgba(255, 255, 255, 0.08)',
            background: 'rgba(255, 255, 255, 0.02)'
          }}>
            <span style={{
              width: '6px',
              height: '6px',
              borderRadius: '50%',
              background: 'var(--color-brand)',
              boxShadow: '0 0 6px var(--color-brand)',
              display: 'inline-block'
            }} />
            <span style={{ color: '#D4D4D8' }}>SYS.READY</span>
          </div>

          {/* Social / Repo link */}
          <a 
            href="https://github.com" 
            target="_blank" 
            rel="noopener noreferrer"
            aria-label="GitHub repository"
            style={{
              width: '32px',
              height: '32px',
              borderRadius: '4px',
              border: '1px solid rgba(255, 255, 255, 0.15)',
              background: '#000000',
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'center',
              color: '#A1A1AA',
              transition: 'border-color 0.15s ease, color 0.15s ease'
            }}
          >
            <GithubIcon size={16} />
          </a>

          {isAuthenticated ? (
            <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
              <Link to="/profile" style={{ 
                display: 'flex', 
                alignItems: 'center', 
                gap: '0.4rem', 
                color: location.pathname === '/profile' ? 'var(--color-brand)' : '#D4D4D8', 
                fontSize: '0.75rem', 
                fontFamily: 'var(--font-mono)',
                textDecoration: 'none', 
                padding: '0.35rem 0.65rem',
                border: '1px solid rgba(255, 255, 255, 0.1)',
                borderRadius: '4px',
                background: '#090909'
              }}>
                <User size={13} color="var(--color-brand)" />
                <span>{user?.email?.split('@')[0]}</span>
              </Link>
              <Button variant="ghost" size="sm" onClick={logout} style={{ color: '#A1A1AA', padding: '0.35rem 0.5rem' }}>
                <LogOut size={14} />
              </Button>
            </div>
          ) : (
            <div style={{ display: 'flex', alignItems: 'center', gap: '0.75rem' }}>
              <Link to="/login" style={{ 
                color: '#D4D4D8', 
                fontFamily: 'var(--font-mono)',
                fontSize: '0.75rem', 
                letterSpacing: '0.05em',
                textDecoration: 'none',
                padding: '0.35rem 0.6rem'
              }}>
                LOGIN
              </Link>
              <Button 
                variant="primary" 
                size="sm" 
                onClick={() => navigate('/scanner')}
                style={{
                  padding: '0.4rem 1rem',
                  fontSize: '0.75rem',
                  letterSpacing: '0.05em'
                }}
              >
                GET STARTED
              </Button>
            </div>
          )}
        </div>

        {/* Mobile Menu Toggle */}
        <div className="mobile-nav-toggle" style={{ display: 'none' }}>
          <Button 
            variant="ghost" 
            size="icon" 
            onClick={toggleMobileMenu} 
            style={{ color: '#FFFFFF', padding: 0 }}
            aria-label="Toggle mobile menu"
            aria-expanded={isMobileMenuOpen}
          >
            {isMobileMenuOpen ? <X size={22} /> : <Menu size={22} />}
          </Button>
        </div>
      </nav>

      {/* Mobile Navigation Menu */}
      {isMobileMenuOpen && (
        <div style={{
          position: 'fixed',
          top: '57px',
          left: 0,
          right: 0,
          bottom: 0,
          background: '#000000',
          borderTop: '1px solid rgba(255, 255, 255, 0.1)',
          zIndex: 99,
          display: 'flex',
          flexDirection: 'column',
          padding: 'var(--space-6)',
          gap: 'var(--space-4)'
        }}>
          {isAuthenticated ? (
            <>
              <Link to="/profile" onClick={() => setIsMobileMenuOpen(false)} style={{ display: 'flex', alignItems: 'center', gap: 'var(--space-3)', paddingBottom: 'var(--space-4)', borderBottom: '1px solid rgba(255,255,255,0.08)', marginBottom: 'var(--space-2)', textDecoration: 'none' }}>
                 <User size={20} color="var(--color-brand)" />
                 <div>
                   <div style={{ color: '#FFFFFF', fontWeight: 600 }}>{user?.name || 'User Profile'}</div>
                   <div style={{ color: 'var(--color-brand)', fontFamily: 'var(--font-mono)', fontSize: '0.75rem' }}>{user?.email}</div>
                 </div>
              </Link>
              
              {navLinks.map((link) => (
                <Link 
                  key={link.path} 
                  to={link.path} 
                  onClick={() => setIsMobileMenuOpen(false)}
                  style={{ 
                    color: location.pathname === link.path ? 'var(--color-brand)' : '#D4D4D8', 
                    fontFamily: 'var(--font-mono)',
                    fontWeight: 600, 
                    fontSize: '1rem',
                    textDecoration: 'none',
                    padding: 'var(--space-2) 0',
                    borderBottom: '1px solid rgba(255,255,255,0.04)'
                  }}
                >
                  {link.name}
                </Link>
              ))}
              
              <div style={{ marginTop: 'auto', borderTop: '1px solid rgba(255,255,255,0.08)', paddingTop: 'var(--space-4)' }}>
                <Button variant="ghost" onClick={() => { logout(); setIsMobileMenuOpen(false); }} style={{ width: '100%', justifyContent: 'flex-start', color: '#A1A1AA' }}>
                  <LogOut size={18} style={{ marginRight: 'var(--space-3)' }} /> LOGOUT
                </Button>
              </div>
            </>
          ) : (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-4)', marginTop: 'var(--space-4)' }}>
              <Button variant="outline" onClick={() => { navigate('/login'); setIsMobileMenuOpen(false); }}>LOGIN</Button>
              <Button variant="primary" onClick={() => { navigate('/scanner'); setIsMobileMenuOpen(false); }}>GET STARTED</Button>
            </div>
          )}
        </div>
      )}

      <style>{`
        @media (max-width: 768px) {
          .desktop-nav { display: none !important; }
          .mobile-nav-toggle { display: block !important; }
        }
      `}</style>
    </>
  );
};

export default Navbar;
