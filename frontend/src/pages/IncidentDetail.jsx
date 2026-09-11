import React, { useState, useEffect } from 'react';
import { useParams, useNavigate } from 'react-router-dom';
import { ArrowLeft, Bot, CheckCircle, AlertTriangle, ArrowRight } from 'lucide-react';
import { fetchIncident, analyzeIncident } from '../api/client';

const IncidentDetail = () => {
  const { id } = useParams();
  const navigate = useNavigate();
  const [incident, setIncident] = useState(null);
  const [loading, setLoading] = useState(true);
  const [analyzing, setAnalyzing] = useState(false);
  const [aiAnalysis, setAiAnalysis] = useState(null);

  const [error, setError] = useState(null);

  useEffect(() => {
    const load = async () => {
      setLoading(true);
      setError(null);
      try {
        const data = await fetchIncident(id);
        setIncident(data);
        if (data?.ai_summary) setAiAnalysis(data.ai_summary);
        if (!data) setError('not_found');
      } catch (e) {
        setError('fetch_error');
      }
      setLoading(false);
    };
    load();
  }, [id]);

  const handleAnalyze = async () => {
    setAnalyzing(true);
    const result = await analyzeIncident(id);
    if (result && result.analysis) {
      setAiAnalysis({ analysis: result.analysis, confidence_note: result.confidence_note, model: result.model_used });
    }
    setAnalyzing(false);
  };

  if (loading) return (
    <div style={{ padding: 64, textAlign: 'center', color: 'var(--text-muted)' }}>
      <div style={{ fontSize: 13, marginBottom: 8 }}>Loading investigation...</div>
    </div>
  );

  if (error || !incident) return (
    <div style={{ padding: 64, textAlign: 'center', color: 'var(--text-muted)', display: 'flex', flexDirection: 'column', alignItems: 'center', gap: 12 }}>
      <AlertTriangle style={{ width: 36, height: 36, opacity: 0.3 }} />
      <div style={{ fontSize: 15, fontWeight: 600, color: 'var(--text-secondary)' }}>Incident not found</div>
      <div style={{ fontSize: 12, maxWidth: 380, lineHeight: 1.6 }}>
        <strong>{id}</strong> is not in the current session. Backend state resets on restart — run the demo again to generate new incidents.
      </div>
      <button className="btn btn-primary" onClick={() => navigate('/incidents')} style={{ marginTop: 8 }}>
        Back to Incidents
      </button>
    </div>
  );

  const riskColor = incident.risk_score > 80 ? '#ef4444' : incident.risk_score > 60 ? '#f97316' : '#eab308';

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 20, maxWidth: 1100, margin: '0 auto', paddingBottom: 40 }}>

      {/* ── Header ──────────────────────────────────── */}
      <div style={{
        display: 'flex', alignItems: 'center', gap: 12,
        borderBottom: '1px solid var(--border-color)', paddingBottom: 16,
        position: 'sticky', top: 0, background: 'var(--bg-primary)', zIndex: 10, paddingTop: 4,
      }}>
        <button onClick={() => navigate('/incidents')}
          style={{ padding: 6, borderRadius: 6, transition: 'background 0.15s' }}
          onMouseOver={e => e.currentTarget.style.background = 'var(--bg-card)'}
          onMouseOut={e => e.currentTarget.style.background = 'transparent'}>
          <ArrowLeft style={{ width: 18, height: 18 }} />
        </button>

        <div style={{ flex: 1 }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
            <h2 style={{ fontSize: 18, fontWeight: 700, fontFamily: 'var(--font-mono)' }}>
              {incident.incident_id}
            </h2>
            <span className={`badge badge-${String(incident.severity).toLowerCase()}`}>{incident.severity}</span>
            <span className="badge" style={{ background: 'var(--bg-card)', border: '1px solid var(--border-color)' }}>
              {incident.status}
            </span>
          </div>
          <div style={{ fontSize: 11, color: 'var(--text-muted)', marginTop: 2 }}>
            {new Date(incident.created_at).toLocaleString()}
          </div>
        </div>

        <div style={{ display: 'flex', alignItems: 'center', gap: 16 }}>
          <div style={{ textAlign: 'right' }}>
            <div style={{ fontSize: 9, fontWeight: 600, color: 'var(--text-muted)', textTransform: 'uppercase', letterSpacing: '0.08em' }}>Confidence</div>
            <div style={{ fontFamily: 'var(--font-mono)', fontSize: 14 }}>{incident.confidence}%</div>
          </div>
          <div style={{ width: 1, height: 28, background: 'var(--border-color)' }} />
          <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
            <div style={{ textAlign: 'right' }}>
              <div style={{ fontSize: 9, fontWeight: 600, color: 'var(--text-muted)', textTransform: 'uppercase', letterSpacing: '0.08em' }}>Risk</div>
              <div style={{ fontSize: 22, fontWeight: 800, color: riskColor, fontFamily: 'var(--font-mono)', lineHeight: 1 }}>{incident.risk_score}</div>
            </div>
            <svg width="36" height="36" style={{ transform: 'rotate(-90deg)' }}>
              <circle cx="18" cy="18" r="15" stroke="var(--border-color)" strokeWidth="3" fill="none" />
              <circle cx="18" cy="18" r="15" stroke={riskColor} strokeWidth="3" fill="none"
                strokeDasharray="94.2" strokeDashoffset={94.2 - (94.2 * incident.risk_score) / 100}
                style={{ transition: 'stroke-dashoffset 0.8s ease' }} />
            </svg>
          </div>
        </div>
      </div>

      {/* ── Body ────────────────────────────────────── */}
      <div style={{ display: 'grid', gridTemplateColumns: '2fr 1fr', gap: 20 }}>

        {/* Left column */}
        <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>

          {/* Summary */}
          <section className="card">
            <h3 style={{ fontSize: 16, fontWeight: 700, marginBottom: 6 }}>{incident.title}</h3>
            <p style={{ color: 'var(--text-secondary)', fontSize: 13, lineHeight: 1.7 }}>{incident.description}</p>
            {incident.affected_hosts?.length > 0 && (
              <div style={{ marginTop: 12 }}>
                <div style={{ fontSize: 10, fontWeight: 600, color: 'var(--text-muted)', textTransform: 'uppercase', letterSpacing: '0.06em', marginBottom: 6 }}>Affected Hosts</div>
                <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
                  {incident.affected_hosts.map(h => (
                    <span key={h} className="mono" style={{ fontSize: 11, background: 'var(--bg-base)', padding: '3px 8px', borderRadius: 4, border: '1px solid var(--border-color)' }}>
                      {h}
                    </span>
                  ))}
                </div>
              </div>
            )}
          </section>

          {/* AI Analysis */}
          <section className="card" style={{ position: 'relative', overflow: 'hidden' }}>
            <div style={{ position: 'absolute', top: 0, left: 0, right: 0, height: 2, background: 'linear-gradient(90deg, #3b82f6, #06b6d4)' }} />
            <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: 12 }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                <Bot style={{ width: 18, height: 18, color: '#06b6d4' }} />
                <h3 style={{ fontSize: 15, fontWeight: 700 }}>AI Investigation Summary</h3>
              </div>
              {!aiAnalysis && (
                <button className="btn btn-primary" onClick={handleAnalyze} disabled={analyzing} style={{ fontSize: 12, padding: '5px 12px' }}>
                  <Bot style={{ width: 14, height: 14 }} />
                  {analyzing ? 'Analyzing…' : 'Analyze'}
                </button>
              )}
            </div>

            {aiAnalysis ? (
              <div>
                <div style={{ fontSize: 13, color: 'var(--text-secondary)', lineHeight: 1.8, whiteSpace: 'pre-wrap' }}>
                  {aiAnalysis.analysis}
                </div>
                {aiAnalysis.confidence_note && (
                  <div style={{
                    marginTop: 12, padding: 10, background: 'var(--bg-base)', borderRadius: 6,
                    border: '1px solid var(--border-color)', fontSize: 11, color: 'var(--text-muted)',
                    display: 'flex', alignItems: 'flex-start', gap: 6,
                  }}>
                    <AlertTriangle style={{ width: 14, height: 14, flexShrink: 0, marginTop: 1 }} />
                    {aiAnalysis.confidence_note}
                  </div>
                )}
                {aiAnalysis.model && (
                  <div style={{ fontSize: 9, textAlign: 'right', color: 'var(--text-muted)', marginTop: 6 }}>
                    Model: {aiAnalysis.model}
                  </div>
                )}
              </div>
            ) : (
              <div style={{ padding: 24, textAlign: 'center', color: 'var(--text-muted)' }}>
                <Bot style={{ width: 32, height: 32, opacity: 0.15, marginBottom: 8 }} />
                <p style={{ fontSize: 12 }}>Click Analyze to generate an AI investigation report.</p>
              </div>
            )}
          </section>

          {/* Event Timeline */}
          <section className="card">
            <h3 style={{ fontSize: 15, fontWeight: 700, marginBottom: 16 }}>Event Timeline</h3>
            <div style={{ position: 'relative', borderLeft: '2px solid var(--border-color)', marginLeft: 8, paddingBottom: 8 }}>
              {incident.events?.map((event, idx) => {
                const sev = event.severity ? String(event.severity).toUpperCase() : 'UNKNOWN';
                const dotColor = sev === 'CRITICAL' ? '#ef4444'
                  : sev === 'HIGH' ? '#f97316'
                  : sev === 'MEDIUM' ? '#eab308' : '#22c55e';
                return (
                  <div key={idx} style={{ position: 'relative', paddingLeft: 20, marginBottom: idx < (incident.events.length - 1) ? 20 : 0 }}>
                    <div style={{
                      position: 'absolute', left: -6, top: 4,
                      width: 10, height: 10, borderRadius: '50%',
                      background: dotColor, border: '2px solid var(--bg-card)',
                    }} />
                    <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap', marginBottom: 4 }}>
                      <span className="mono" style={{ fontSize: 10, color: 'var(--text-muted)', background: 'var(--bg-base)', padding: '1px 6px', borderRadius: 4 }}>
                        {new Date(event.timestamp).toLocaleTimeString()}
                      </span>
                      <span className={`badge badge-${sev.toLowerCase()}`}>{sev}</span>
                      <span style={{ fontWeight: 600, fontSize: 13 }}>{event.detection}</span>
                    </div>
                    <div className="mono" style={{ fontSize: 11, color: 'var(--text-secondary)', display: 'flex', alignItems: 'center', gap: 4, marginBottom: 4 }}>
                      {event.source_ip} <ArrowRight style={{ width: 10, height: 10 }} /> {event.destination_ip || '—'}
                    </div>
                    <p style={{ fontSize: 12, color: 'var(--text-secondary)', lineHeight: 1.5 }}>{event.description}</p>
                  </div>
                );
              })}
            </div>
          </section>
        </div>

        {/* Right column */}
        <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>

          {/* Attack Chain */}
          <section className="card">
            <div className="section-title">Attack Chain</div>
            {incident.attack_chain?.length > 0 ? (
              <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
                {incident.attack_chain.map((stage, idx) => (
                  <div key={idx} style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
                    <div style={{ display: 'flex', flexDirection: 'column', alignItems: 'center' }}>
                      <div style={{
                        width: 22, height: 22, borderRadius: '50%',
                        background: 'rgba(59,130,246,0.1)', border: '1px solid rgba(59,130,246,0.3)',
                        display: 'flex', alignItems: 'center', justifyContent: 'center',
                        fontSize: 10, fontWeight: 700, color: '#3b82f6',
                      }}>
                        {idx + 1}
                      </div>
                      {idx < incident.attack_chain.length - 1 && (
                        <div style={{ width: 1, height: 10, background: 'var(--border-color)', marginTop: 2 }} />
                      )}
                    </div>
                    <span style={{ fontSize: 12, fontWeight: 500 }}>{stage}</span>
                  </div>
                ))}
              </div>
            ) : (
              <div style={{ fontSize: 12, color: 'var(--text-muted)' }}>No attack chain identified.</div>
            )}
          </section>

          {/* MITRE ATT&CK */}
          <section className="card">
            <div className="section-title">MITRE ATT&CK</div>
            <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
              {incident.mitre_techniques?.length > 0 ? (
                incident.mitre_techniques.map((t, idx) => (
                  <div key={idx} style={{
                    background: 'var(--bg-base)', border: '1px solid var(--border-color)',
                    borderRadius: 6, padding: 10,
                  }}>
                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                      <span style={{ fontWeight: 600, fontSize: 12 }}>
                        {typeof t === 'string' ? t : (t.technique || t.name || JSON.stringify(t))}
                      </span>
                      {t.id && <span className="mono" style={{ fontSize: 10, color: '#3b82f6' }}>{t.id}</span>}
                    </div>
                  </div>
                ))
              ) : (
                <div style={{ fontSize: 12, color: 'var(--text-muted)' }}>No MITRE mapping available.</div>
              )}
            </div>
          </section>

          {/* Recommended Actions */}
          <section className="card">
            <div className="section-title">Recommended Actions</div>
            <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
              {incident.recommended_actions?.length > 0 ? (
                incident.recommended_actions.map((action, idx) => (
                  <div key={idx} style={{ display: 'flex', alignItems: 'flex-start', gap: 8 }}>
                    <CheckCircle style={{ width: 16, height: 16, color: '#10b981', flexShrink: 0, marginTop: 1 }} />
                    <span style={{ fontSize: 12, color: 'var(--text-secondary)', lineHeight: 1.5 }}>{action}</span>
                  </div>
                ))
              ) : (
                <div style={{ fontSize: 12, color: 'var(--text-muted)' }}>No actions recommended.</div>
              )}
            </div>
          </section>
        </div>
      </div>
    </div>
  );
};

export default IncidentDetail;
