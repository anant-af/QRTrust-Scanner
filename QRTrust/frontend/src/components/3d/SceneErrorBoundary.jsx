import React from 'react';

export class SceneErrorBoundary extends React.Component {
  constructor(props) {
    super(props);
    this.state = { hasError: false };
  }
  
  static getDerivedStateFromError(error) {
    return { hasError: true };
  }
  
  componentDidCatch(error, errorInfo) {
    console.warn("3D Scene failed to load. Falling back to static background.", error);
  }
  
  render() {
    if (this.state.hasError) {
      // Fallback CSS background that mimics the 3D grid and environment
      return (
        <div style={{
          width: '100%',
          height: '100%',
          background: 'var(--color-bg-base)',
          backgroundImage: `
            radial-gradient(circle at 50% 50%, rgba(59, 130, 246, 0.15) 0%, transparent 60%),
            linear-gradient(rgba(59, 130, 246, 0.05) 1px, transparent 1px),
            linear-gradient(90deg, rgba(59, 130, 246, 0.05) 1px, transparent 1px)
          `,
          backgroundSize: '100% 100%, 40px 40px, 40px 40px',
          backgroundPosition: 'center, center, center',
          position: 'absolute',
          top: 0,
          left: 0,
          zIndex: -2,
        }}>
          {/* Subtle glowing core fallback */}
          <div style={{
            position: 'absolute',
            top: '50%',
            left: '50%',
            transform: 'translate(-50%, -50%)',
            width: '150px',
            height: '150px',
            borderRadius: '50%',
            background: 'radial-gradient(circle, rgba(59, 130, 246, 0.2) 0%, transparent 70%)',
            boxShadow: '0 0 40px rgba(59, 130, 246, 0.1)',
          }} />
        </div>
      );
    }
    return this.props.children;
  }
}
