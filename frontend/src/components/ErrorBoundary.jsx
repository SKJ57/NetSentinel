import React from 'react';
import { useNavigate } from 'react-router-dom';

/* ── Fallback shown when a route crashes ─────────────────────────── */
function ErrorFallback({ error, resetError }) {
  return (
    <div style={{
      display: 'flex', flexDirection: 'column', alignItems: 'center',
      justifyContent: 'center', height: '100%', gap: 16, padding: 48,
      textAlign: 'center',
    }}>
      <div style={{ fontSize: 32, lineHeight: 1 }}>⚠️</div>
      <div style={{ fontSize: 16, fontWeight: 700, color: 'var(--text-primary)' }}>
        Something went wrong
      </div>
      <div style={{ fontSize: 12, color: 'var(--text-muted)', maxWidth: 400, lineHeight: 1.6 }}>
        {error?.message || 'An unexpected error occurred rendering this page.'}
      </div>
      <button
        className="btn btn-primary"
        onClick={resetError}
        style={{ marginTop: 8 }}
      >
        Go back
      </button>
    </div>
  );
}

/* ── Class-based Error Boundary (required by React) ─────────────── */
export class ErrorBoundary extends React.Component {
  constructor(props) {
    super(props);
    this.state = { hasError: false, error: null };
  }

  static getDerivedStateFromError(error) {
    return { hasError: true, error };
  }

  componentDidCatch(error, info) {
    console.error('[ErrorBoundary] Caught render error:', error, info);
  }

  reset() {
    this.setState({ hasError: false, error: null });
  }

  render() {
    if (this.state.hasError) {
      return (
        <ErrorFallback
          error={this.state.error}
          resetError={() => this.reset()}
        />
      );
    }
    return this.props.children;
  }
}

/* ── Route-level wrapper that resets on navigation ───────────────── */
export function RouteErrorBoundary({ children }) {
  const ref = React.useRef();
  // Reset error state whenever navigation changes
  React.useEffect(() => {
    if (ref.current) ref.current.reset();
  });
  return (
    <ErrorBoundary ref={ref}>
      {children}
    </ErrorBoundary>
  );
}
