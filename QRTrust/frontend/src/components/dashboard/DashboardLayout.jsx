import React from 'react';
import DashboardSidebar from './DashboardSidebar';
import DashboardHeader from './DashboardHeader';

const DashboardLayout = ({ children, title, subtitle, onRefresh }) => {
  return (
    <div style={{ display: 'flex', minHeight: '100vh', width: '100%' }}>
      <DashboardSidebar />
      <main style={{ 
        flex: 1, 
        marginLeft: '260px', 
        padding: 'var(--space-8)',
        maxWidth: 'calc(100vw - 260px)',
        position: 'relative',
        zIndex: 10
      }}>
        <DashboardHeader title={title} subtitle={subtitle} onRefresh={onRefresh} />
        <div className="dashboard-content">
          {children}
        </div>
      </main>

      <style>{`
        @media (max-width: 1024px) {
          main {
            margin-left: 0 !important;
            max-width: 100vw !important;
            padding: var(--space-4) !important;
          }
        }
      `}</style>
    </div>
  );
};

export default DashboardLayout;
