import React, { useState, useEffect } from 'react';
import { Outlet, NavLink } from 'react-router-dom';
import { Shield, LayoutDashboard, AlertTriangle, ShieldAlert } from 'lucide-react';
import { fetchDashboard } from '../api/client';

const SIDEBAR_COLLAPSED = 56;
const SIDEBAR_EXPANDED = 220;

const Layout = () => {
  const [expanded, setExpanded] = useState(false);
  const [captureStatus, setCaptureStatus] = useState('IDLE');

  // Poll capture status for the header badge
  useEffect(() => {
    const poll = async () => {
      try {
        const res = await fetch('/api/status');
        if (res.ok) {
          const data = await res.json();
          setCaptureStatus(data.capture_status || 'IDLE');
        }
      } catch { /* ignore */ }
    };
    poll();
    const id = setInterval(poll, 4000);
    return () => clearInterval(id);
  }, []);

  const statusColor = captureStatus === 'CAPTURING' || captureStatus === 'REPLAYING'
    ? '#10b981' : captureStatus === 'ERROR' ? '#ef4444' : '#64748b';
  const statusLabel = captureStatus === 'CAPTURING' ? 'LIVE'
    : captureStatus === 'REPLAYING' ? 'REPLAY'
    : captureStatus === 'COMPLETED' ? 'DONE'
    : captureStatus === 'ERROR' ? 'ERROR' : 'IDLE';

  return (
    <div style={{ display: 'flex', height: '100vh', overflow: 'hidden', background: 'var(--bg-primary)', color: 'var(--text-primary)' }}>

      {/* ── Sliding Sidebar ──────────────────────────── */}
      <aside
        onMouseEnter={() => setExpanded(true)}
        onMouseLeave={() => setExpanded(false)}
        style={{
          position: 'fixed',
          left: 0, top: 0,
          zIndex: 40,
          height: '100vh',
          width: expanded ? SIDEBAR_EXPANDED : SIDEBAR_COLLAPSED,
          background: 'var(--bg-secondary)',
          borderRight: '1px solid var(--border-color)',
          display: 'flex',
          flexDirection: 'column',
          transition: 'width 0.25s cubic-bezier(0.4,0,0.2,1)',
          overflow: 'hidden',
          boxShadow: expanded ? '4px 0 24px rgba(0,0,0,0.35)' : 'none',
        }}
      >
        {/* Brand */}
        <div style={{
          height: 56,
          display: 'flex',
          alignItems: 'center',
          padding: '0 14px',
          borderBottom: '1px solid var(--border-color)',
          gap: 12,
          flexShrink: 0,
        }}>
          <Shield style={{ width: 26, height: 26, color: 'var(--accent-blue)', flexShrink: 0 }} />
          <span style={{
            fontWeight: 700,
            fontSize: 14,
            letterSpacing: '0.12em',
            whiteSpace: 'nowrap',
            opacity: expanded ? 1 : 0,
            transition: 'opacity 0.2s',
          }}>
            NET<span style={{ color: 'var(--accent-blue)' }}>SENTINEL</span>
          </span>
        </div>

        {/* Nav */}
        <nav style={{ flex: 1, display: 'flex', flexDirection: 'column', gap: 4, padding: '16px 8px' }}>
          <SidebarLink to="/" icon={LayoutDashboard} label="Dashboard" expanded={expanded} />
          <SidebarLink to="/alerts" icon={AlertTriangle} label="Alerts" expanded={expanded} />
          <SidebarLink to="/incidents" icon={ShieldAlert} label="Incidents" expanded={expanded} />
        </nav>

        {/* Version */}
        <div style={{
          padding: '12px 8px',
          borderTop: '1px solid var(--border-color)',
          textAlign: 'center',
          fontSize: 10,
          color: 'var(--text-muted)',
          letterSpacing: '0.06em',
          opacity: expanded ? 1 : 0,
          transition: 'opacity 0.2s',
        }}>
          v1.0.0-rc
        </div>
      </aside>

      {/* ── Main Area ────────────────────────────────── */}
      <div style={{
        flex: 1,
        display: 'flex',
        flexDirection: 'column',
        marginLeft: SIDEBAR_COLLAPSED,
        transition: 'margin-left 0.25s',
      }}>
        {/* Header */}
        <header style={{
          height: 48,
          background: 'var(--bg-primary)',
          borderBottom: '1px solid var(--border-color)',
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
          padding: '0 24px',
          flexShrink: 0,
          position: 'sticky',
          top: 0,
          zIndex: 10,
        }}>
          <span style={{ fontSize: 12, fontWeight: 500, color: 'var(--text-muted)', letterSpacing: '0.08em' }}>
            AI-POWERED NETWORK DETECTION & RESPONSE
          </span>

          <div style={{
            display: 'flex',
            alignItems: 'center',
            gap: 8,
            padding: '4px 12px',
            background: 'var(--bg-card)',
            border: '1px solid var(--border-color)',
            borderRadius: 20,
            fontSize: 11,
            fontWeight: 600,
            color: 'var(--text-secondary)',
          }}>
            <span style={{
              width: 7, height: 7,
              borderRadius: '50%',
              background: statusColor,
              boxShadow: captureStatus === 'CAPTURING' ? `0 0 6px ${statusColor}` : 'none',
              animation: captureStatus === 'CAPTURING' ? 'pulse 2s infinite' : 'none',
            }} />
            {statusLabel}
          </div>
        </header>

        {/* Content */}
        <main style={{ flex: 1, overflow: 'auto', padding: 24 }}>
          <Outlet />
        </main>
      </div>

      <style>{`
        @keyframes pulse {
          0%, 100% { opacity: 1; }
          50% { opacity: 0.4; }
        }
      `}</style>
    </div>
  );
};

/* ── Sidebar Nav Link ────────────────────────────────────── */

const SidebarLink = ({ to, icon: Icon, label, expanded }) => (
  <NavLink
    to={to}
    end={to === '/'}
    style={({ isActive }) => ({
      display: 'flex',
      alignItems: 'center',
      gap: 12,
      padding: '10px 12px',
      borderRadius: 8,
      textDecoration: 'none',
      transition: 'background 0.15s, color 0.15s',
      background: isActive ? 'rgba(59,130,246,0.1)' : 'transparent',
      color: isActive ? 'var(--accent-blue)' : 'var(--text-muted)',
      fontWeight: isActive ? 600 : 400,
      fontSize: 13,
      overflow: 'hidden',
      whiteSpace: 'nowrap',
    })}
  >
    <Icon style={{ width: 20, height: 20, flexShrink: 0 }} />
    <span style={{
      opacity: expanded ? 1 : 0,
      transition: 'opacity 0.2s',
    }}>
      {label}
    </span>
  </NavLink>
);

export default Layout;
