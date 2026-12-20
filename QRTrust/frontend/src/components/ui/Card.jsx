import React from 'react';

export const Card = ({ 
  children, 
  variant = 'surface', // 'surface' | 'glass' | 'bordered'
  className = '', 
  glowColor = null,
  style = {},
  corners = true,
  ...props 
}) => {
  const glowStyle = glowColor ? { boxShadow: `0 8px 32px ${glowColor}` } : {};
  
  return (
    <div 
      className={`card card-${variant} ${corners ? 'wm-card-wrapper' : ''} ${className}`}
      style={{ ...glowStyle, ...style }}
      {...props}
    >
      {corners && (
        <>
          <span className="wm-corner wm-corner-tl" />
          <span className="wm-corner wm-corner-tr" />
          <span className="wm-corner wm-corner-bl" />
          <span className="wm-corner wm-corner-br" />
        </>
      )}
      {children}
    </div>
  );
};
