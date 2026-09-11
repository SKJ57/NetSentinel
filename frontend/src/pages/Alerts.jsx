import React, { useState, useEffect, useCallback } from 'react';
import { Search, ChevronDown, ChevronRight, RefreshCw } from 'lucide-react';
import { fetchAlerts } from '../api/client';

const DETECTIONS = ['ALL', 'Port Scan', 'SYN Flood', 'Brute Force', 'DNS Anomaly', 'Data Exfiltration', 'ML Anomaly'];

const Alerts = () => {
  const [alerts, setAlerts] = useState([]);
  const [loading, setLoading] = useState(true);
  const [expandedRow, setExpandedRow] = useState(null);
  const [autoRefresh, setAutoRefresh] = useState(true);
  const [filters, setFilters] = useState({ severity: 'ALL', detection: 'ALL', source_ip: '' });

  const loadAlerts = useCallback(async () => {
    const data = await fetchAlerts(filters);
    setAlerts(data);
    setLoading(false);
  }, [filters]);

  useEffect(() => {
    setLoading(true);
    loadAlerts();
  }, [loadAlerts]);

  useEffect(() => {
    if (!autoRefresh) return;
    const id = setInterval(loadAlerts, 5000);
    return () => clearInterval(id);
  }, [autoRefresh, loadAlerts]);

  const handleSearch = (e) => { e.preventDefault(); setLoading(true); loadAlerts(); };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', height: '100%', gap: 16 }}>

      {/* Header */}
      <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
          <h2 style={{ fontSize: 20, fontWeight: 700 }}>Alerts</h2>
          {alerts.length > 0 && (
            <span style={{
              fontSize: 11, fontWeight: 600, background: 'rgba(59,130,246,0.12)',
              color: '#3b82f6', padding: '2px 8px', borderRadius: 6,
            }}>
              {alerts.length}
            </span>
          )}
        </div>
        <button
          className={`btn btn-outline`}
          onClick={() => setAutoRefresh(!autoRefresh)}
          style={{ gap: 6, color: autoRefresh ? '#10b981' : 'var(--text-muted)' }}
        >
          <RefreshCw style={{ width: 14, height: 14, animation: autoRefresh ? 'spin 3s linear infinite' : 'none' }} />
          {autoRefresh ? 'Auto' : 'Paused'}
        </button>
      </div>

      {/* Filters */}
      <div className="card" style={{ padding: 12 }}>
        <form onSubmit={handleSearch} style={{ display: 'flex', flexWrap: 'wrap', gap: 10, alignItems: 'flex-end' }}>
          <div style={{ display: 'flex', flexDirection: 'column', gap: 4 }}>
            <label style={{ fontSize: 10, fontWeight: 600, color: 'var(--text-muted)', textTransform: 'uppercase', letterSpacing: '0.06em' }}>Severity</label>
            <select className="input" value={filters.severity} onChange={e => setFilters({ ...filters, severity: e.target.value })}
              style={{ width: 120 }}>
              <option value="ALL">ALL</option>
              <option value="CRITICAL">CRITICAL</option>
              <option value="HIGH">HIGH</option>
              <option value="MEDIUM">MEDIUM</option>
              <option value="LOW">LOW</option>
            </select>
          </div>
          <div style={{ display: 'flex', flexDirection: 'column', gap: 4 }}>
            <label style={{ fontSize: 10, fontWeight: 600, color: 'var(--text-muted)', textTransform: 'uppercase', letterSpacing: '0.06em' }}>Detection</label>
            <select className="input" value={filters.detection} onChange={e => setFilters({ ...filters, detection: e.target.value })}
              style={{ width: 160 }}>
              {DETECTIONS.map(d => <option key={d} value={d}>{d}</option>)}
            </select>
          </div>
          <div style={{ display: 'flex', flexDirection: 'column', gap: 4, flex: 1, minWidth: 160 }}>
            <label style={{ fontSize: 10, fontWeight: 600, color: 'var(--text-muted)', textTransform: 'uppercase', letterSpacing: '0.06em' }}>Source IP</label>
            <input className="input" type="text" placeholder="e.g. 192.168.1.100" value={filters.source_ip}
              onChange={e => setFilters({ ...filters, source_ip: e.target.value })} style={{ width: '100%' }} />
          </div>
          <button type="submit" className="btn btn-primary" style={{ height: 34 }}>
            <Search style={{ width: 14, height: 14 }} /> Search
          </button>
        </form>
      </div>

      {/* Table */}
      <div className="card" style={{ flex: 1, overflow: 'hidden', display: 'flex', flexDirection: 'column', padding: 0 }}>
        <div className="table-container" style={{ flex: 1, overflowY: 'auto' }}>
          {loading ? (
            <div style={{ padding: 32, textAlign: 'center', color: 'var(--text-muted)' }}>Loading…</div>
          ) : alerts.length === 0 ? (
            <div style={{ padding: 32, textAlign: 'center', color: 'var(--text-muted)' }}>No alerts match criteria.</div>
          ) : (
            <table>
              <thead style={{ position: 'sticky', top: 0, background: 'var(--bg-card)', zIndex: 2 }}>
                <tr>
                  <th style={{ width: 28, padding: '8px' }}></th>
                  <th>Time</th>
                  <th>Source</th>
                  <th>Destination</th>
                  <th>Detection</th>
                  <th>ML Label</th>
                  <th>Severity</th>
                  <th>Risk</th>
                  <th>MITRE</th>
                </tr>
              </thead>
              <tbody>
                {alerts.map((a) => (
                  <React.Fragment key={a.event_id}>
                    <tr style={{ cursor: 'pointer' }}
                      onClick={() => setExpandedRow(expandedRow === a.event_id ? null : a.event_id)}>
                      <td style={{ padding: '8px', color: 'var(--text-muted)' }}>
                        {expandedRow === a.event_id
                          ? <ChevronDown style={{ width: 14, height: 14 }} />
                          : <ChevronRight style={{ width: 14, height: 14 }} />}
                      </td>
                      <td className="mono" style={{ whiteSpace: 'nowrap' }}>{new Date(a.timestamp).toLocaleString()}</td>
                      <td className="mono">{a.source_ip}</td>
                      <td className="mono">{a.destination_ip || '—'}</td>
                      <td style={{ fontWeight: 500, fontSize: 12 }}>{a.detection}</td>
                      <td>
                        {a.ml_label ? (
                          <div style={{ display: 'flex', alignItems: 'center', gap: 5 }}>
                            <span style={{
                              fontSize: 10, fontWeight: 700, padding: '2px 7px', borderRadius: 5,
                              background: 'rgba(139,92,246,0.15)', color: '#a78bfa',
                              border: '1px solid rgba(139,92,246,0.3)', whiteSpace: 'nowrap',
                            }}>
                              {a.ml_label}
                            </span>
                            {a.ml_confidence != null && (
                              <span style={{ fontSize: 10, color: 'var(--text-muted)' }}>
                                {Math.round(a.ml_confidence * 100)}%
                              </span>
                            )}
                          </div>
                        ) : (
                          a.detection_source === 'ML_ANOMALY'
                            ? <span style={{ fontSize: 10, color: '#64748b' }}>anomaly</span>
                            : <span style={{ color: 'var(--text-muted)' }}>—</span>
                        )}
                      </td>
                      <td><span className={`badge badge-${a.severity.toLowerCase()}`}>{a.severity}</span></td>
                      <td>
                        <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                          <div style={{ width: 48, height: 4, background: 'var(--bg-base)', borderRadius: 2, overflow: 'hidden' }}>
                            <div style={{
                              height: '100%', borderRadius: 2, width: `${a.risk_score}%`,
                              background: a.risk_score > 80 ? '#ef4444' : a.risk_score > 60 ? '#f97316' : '#eab308',
                            }} />
                          </div>
                          <span className="mono" style={{ fontSize: 11 }}>{a.risk_score}</span>
                        </div>
                      </td>
                      <td>
                        {a.mitre_id ? (
                          <span style={{ fontSize: 10, background: 'var(--bg-base)', padding: '2px 6px', borderRadius: 4, border: '1px solid var(--border-color)' }}>
                            {a.mitre_id}
                          </span>
                        ) : '—'}
                      </td>
                    </tr>
                    {expandedRow === a.event_id && (
                      <tr style={{ background: 'rgba(0,0,0,0.15)' }}>
                        <td colSpan="9" style={{ padding: 16 }}>
                          <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 16 }}>
                            <div>
                              <div style={{ fontSize: 10, fontWeight: 600, color: 'var(--text-muted)', textTransform: 'uppercase', letterSpacing: '0.06em', marginBottom: 6 }}>Description</div>
                              <p style={{ fontSize: 13, lineHeight: 1.6 }}>{a.description}</p>
                              {a.mitre_technique && (
                                <p style={{ fontSize: 12, marginTop: 8, color: 'var(--text-secondary)' }}>
                                  <span style={{ color: 'var(--text-muted)' }}>Technique:</span> {a.mitre_technique}
                                </p>
                              )}
                              {a.ml_label && (
                                <p style={{ fontSize: 12, marginTop: 6, color: 'var(--text-secondary)' }}>
                                  <span style={{ color: 'var(--text-muted)' }}>ML Classification:</span>{' '}
                                  <span style={{ color: '#a78bfa', fontWeight: 600 }}>{a.ml_label}</span>
                                  {a.ml_confidence != null && ` (${Math.round(a.ml_confidence * 100)}% confidence)`}
                                </p>
                              )}
                            </div>
                            <div>
                              <div style={{ fontSize: 10, fontWeight: 600, color: 'var(--text-muted)', textTransform: 'uppercase', letterSpacing: '0.06em', marginBottom: 6 }}>Evidence</div>
                              <pre className="mono" style={{
                                background: 'var(--bg-base)', padding: 10, borderRadius: 6, fontSize: 11,
                                color: 'var(--text-secondary)', overflowX: 'auto', maxHeight: 160,
                                border: '1px solid var(--border-color)',
                              }}>
                                {JSON.stringify(a.evidence, null, 2)}
                              </pre>
                            </div>
                          </div>
                        </td>
                      </tr>
                    )}
                  </React.Fragment>
                ))}
              </tbody>

            </table>
          )}
        </div>
      </div>

      <style>{`@keyframes spin { to { transform: rotate(360deg); } }`}</style>
    </div>
  );
};

export default Alerts;
