import React from 'react';

export const Badge = ({ 
  children, 
  variant = 'safe', // 'safe' | 'warning' | 'danger' | 'unknown' | 'brand'
  className = '', 
  ...props 
}) => {
  return (
    <span 
      className={`badge badge-${variant} ${className}`}
      {...props}
    >
      {children}
    </span>
  );
};
