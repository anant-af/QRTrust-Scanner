import React from 'react';

export const Input = ({ 
  label, 
  id, 
  error,
  endIcon,
  className = '', 
  style = {},
  ...props 
}) => {
  return (
    <div className={`input-wrapper ${className}`}>
      {label && <label htmlFor={id} className="input-label">{label}</label>}
      <div style={{ position: 'relative', display: 'flex', alignItems: 'center' }}>
        <input 
          id={id}
          className={`input-field ${error ? 'input-error' : ''}`}
          style={{ width: '100%', paddingRight: endIcon ? 'var(--space-10)' : 'var(--space-4)', ...style }}
          {...props} 
        />
        {endIcon && (
          <div style={{ position: 'absolute', right: 'var(--space-3)', display: 'flex', alignItems: 'center', justifyContent: 'center' }}>
            {endIcon}
          </div>
        )}
      </div>
      {error && <span className="input-error-msg">{error}</span>}
    </div>
  );
};
