import React, { useState, useEffect } from 'react';
import { useNavigate } from 'react-router-dom';
import { Shield, Clock, AlertCircle, RefreshCw } from 'lucide-react';
import { fetchIncidents } from '../api/client';

const Incidents = () => {
  const [incidents, setIncidents] = useState([]);
  const [loading, setLoading] = useState(true);
  const [autoRefresh, setAutoRefresh] = useState(true);
  const [severityFilter, setSeverityFilter] = useState('ALL');
  const navigate = useNavigate();

  const loadData = async () => {
    const data = await fetchIncidents({ severity: severityFilter });
    setIncidents(data);
    setLoading(false);
  };

  useEffect(() => {
    setLoading(true);
    loadData();
  }, [severityFilter]);

  useEffect(() => {
    if (!autoRefresh) return;
    const id = setInterval(loadData, 5000);
    return () => clearInterval(id);
  }, [autoRefresh, severityFilter]);

  return (
    <div style={{ display: 'flex', flexDirection: 'column', height: '100%', gap: 16 }}>

      {/* Header */}
      <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
          <h2 style={{ fontSize: 20, fontWeight: 700 }}>Incidents</h2>
          {incidents.length > 0 && (
            <span style={{
              fontSize: 11, fontWeight: 600, background: 'rgba(239,68,68,0.12)',
              color: '#ef4444', padding: '2px 8px', borderRadius: 6,
            }}>
              {incidents.length}
            </span>
          )}
        </div>
        <div style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
          <select className="input" value={severityFilter} onChange={e => setSeverityFilter(e.target.value)}
            style={{ width: 120, height: 32, fontSize: 12 }}>
            <option value="ALL">All Severity</option>
            <option value="CRITICAL">Critical</option>
            <option value="HIGH">High</option>
            <option value="MEDIUM">Medium</option>
          </select>
          <button className="btn btn-outline" onClick={() => setAutoRefresh(!autoRefresh)}
            style={{ gap: 6, color: autoRefresh ? '#10b981' : 'var(--text-muted)', height: 32, fontSize: 12 }}>
            <RefreshCw style={{ width: 13, height: 13, animation: autoRefresh ? 'spin 3s linear infinite' : 'none' }} />
            {autoRefresh ? 'Auto' : 'Paused'}
          </button>
        </div>
      </div>

      {/* Content */}
      {loading ? (
        <div style={{ textAlign: 'center', color: 'var(--text-muted)', marginTop: 48 }}>Loading incidents…</div>
      ) : incidents.length === 0 ? (
        <div style={{ textAlign: 'center', color: 'var(--text-muted)', marginTop: 48, display: 'flex', flexDirection: 'column', alignItems: 'center' }}>
          <Shield style={{ width: 40, height: 40, opacity: 0.15, marginBottom: 12 }} />
          <p>No incidents detected.</p>
        </div>
      ) : (
        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fill, minmax(320px, 1fr))', gap: 14 }}>
          {incidents.map((inc) => {
            const riskColor = inc.risk_score > 80 ? '#ef4444' : inc.risk_score > 60 ? '#f97316' : '#eab308';
            return (
              <div key={inc.incident_id}
                onClick={() => navigate(`/incidents/${inc.incident_id}`)}
                className="card"
                style={{ cursor: 'pointer', display: 'flex', flexDirection: 'column', padding: 16 }}>

                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', marginBottom: 10 }}>
                  <div>
                    <span className={`badge badge-${inc.severity.toLowerCase()}`} style={{ marginBottom: 4 }}>{inc.severity}</span>
                    <div className="mono" style={{ fontSize: 10, color: 'var(--text-muted)', marginTop: 4 }}>{inc.incident_id}</div>
                  </div>
                  <div style={{ fontSize: 28, fontWeight: 800, color: riskColor, fontFamily: 'var(--font-mono)', lineHeight: 1 }}>
                    {inc.risk_score}
                  </div>
                </div>

                <h3 style={{ fontSize: 15, fontWeight: 600, marginBottom: 8, lineHeight: 1.3, display: '-webkit-box', WebkitLineClamp: 2, WebkitBoxOrient: 'vertical', overflow: 'hidden' }}>
                  {inc.title}
                </h3>

                <div style={{ flex: 1 }} />

                <div style={{ borderTop: '1px solid var(--border-color)', paddingTop: 10, marginTop: 10, display: 'flex', flexDirection: 'column', gap: 4 }}>
                  <div style={{ display: 'flex', alignItems: 'center', gap: 6, fontSize: 11, color: 'var(--text-muted)' }}>
                    <AlertCircle style={{ width: 13, height: 13 }} />
                    {inc.events?.length || 0} Events
                  </div>
                  <div style={{ display: 'flex', alignItems: 'center', gap: 6, fontSize: 11, color: 'var(--text-muted)' }}>
                    <Clock style={{ width: 13, height: 13 }} />
                    {new Date(inc.created_at).toLocaleString()}
                  </div>
                  {inc.attack_chain?.length > 0 && (
                    <div style={{ display: 'flex', flexWrap: 'wrap', gap: 4, marginTop: 6 }}>
                      {inc.attack_chain.slice(0, 3).map((stage, i) => (
                        <span key={i} style={{
                          fontSize: 9, textTransform: 'uppercase', letterSpacing: '0.06em',
                          background: 'var(--bg-base)', padding: '2px 6px', borderRadius: 4,
                          border: '1px solid var(--border-color)', color: 'var(--text-secondary)',
                        }}>
                          {stage}
                        </span>
                      ))}
                      {inc.attack_chain.length > 3 && (
                        <span style={{ fontSize: 9, padding: '2px 4px', color: 'var(--text-muted)' }}>+{inc.attack_chain.length - 3}</span>
                      )}
                    </div>
                  )}
                </div>
              </div>
            );
          })}
        </div>
      )}

      <style>{`@keyframes spin { to { transform: rotate(360deg); } }`}</style>
    </div>
  );
};

export default Incidents;
