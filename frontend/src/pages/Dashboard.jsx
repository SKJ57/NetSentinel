import React, { useState, useEffect } from 'react';
import { Activity, Server, AlertTriangle, ShieldAlert, Shield, Cpu, Play, Radio, Square, Download } from 'lucide-react';
import {
  AreaChart, Area, XAxis, YAxis, CartesianGrid, Tooltip, ResponsiveContainer,
  PieChart, Pie, Cell, Legend
} from 'recharts';
import { fetchDashboard, fetchTraffic, fetchAlerts, startDemo, startLiveCapture, stopCapture } from '../api/client';

const API_BASE = 'http://localhost:8000';

const CHART_COLORS = ['#3b82f6', '#10b981', '#f97316', '#8b5cf6', '#06b6d4', '#ef4444'];

function formatBytes(bytes) {
  if (!bytes || bytes === 0) return '0 B';
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  const i = Math.floor(Math.log(bytes) / Math.log(1024));
  return `${(bytes / Math.pow(1024, i)).toFixed(i > 0 ? 1 : 0)} ${units[i]}`;
}

/* ── Metric Card ──────────────────────────────────────────── */

const MetricCard = ({ icon: Icon, label, value, sub, accent }) => (
  <div className="card" style={{ display: 'flex', alignItems: 'center', gap: 12, padding: '14px 16px' }}>
    <div style={{
      width: 36, height: 36,
      borderRadius: 8,
      display: 'flex', alignItems: 'center', justifyContent: 'center',
      background: accent ? `${accent}15` : 'var(--bg-base)',
      color: accent || 'var(--accent-blue)',
      border: accent ? `1px solid ${accent}30` : '1px solid var(--border-color)',
      flexShrink: 0,
    }}>
      <Icon style={{ width: 18, height: 18 }} />
    </div>
    <div>
      <div style={{ fontSize: 10, fontWeight: 600, letterSpacing: '0.08em', color: 'var(--text-muted)', textTransform: 'uppercase' }}>
        {label}
      </div>
      <div style={{ fontSize: 20, fontWeight: 700, fontFamily: 'var(--font-mono)', lineHeight: 1.2 }}>
        {typeof value === 'number' ? value.toLocaleString() : value}
      </div>
      {sub && <div style={{ fontSize: 10, color: 'var(--text-muted)' }}>{sub}</div>}
    </div>
  </div>
);

/* ── Custom Recharts Tooltip ──────────────────────────────── */

const ChartTooltip = ({ active, payload, label }) => {
  if (!active || !payload?.length) return null;
  return (
    <div style={{
      background: '#1e293b', border: '1px solid rgba(148,163,184,0.15)',
      borderRadius: 8, padding: '8px 12px', fontSize: 12,
    }}>
      <div style={{ color: '#94a3b8', marginBottom: 2 }}>{label}</div>
      {payload.map((p, i) => (
        <div key={i} style={{ color: p.color || '#f1f5f9', fontWeight: 600 }}>
          {p.name}: {p.value?.toLocaleString()}
        </div>
      ))}
    </div>
  );
};

/* ── Dashboard ────────────────────────────────────────────── */

const Dashboard = () => {
  const [data, setData] = useState(null);
  const [traffic, setTraffic] = useState(null);
  const [recentAlerts, setRecentAlerts] = useState([]);
  const [busy, setBusy] = useState(false);
  const [exportInfo, setExportInfo] = useState({ pcap_available: false, csv_available: false, packet_count: 0 });
  const [mlInfo, setMlInfo] = useState(null);

  const loadData = async () => {
    const [d, t, a] = await Promise.all([
      fetchDashboard(), fetchTraffic(), fetchAlerts({ limit: 8 }),
    ]);
    setData(d);
    setTraffic(t);
    setRecentAlerts(a);
  };

  useEffect(() => {
    loadData();
    const id = setInterval(loadData, 3000);
    return () => clearInterval(id);
  }, []);

  // Poll export availability separately
  useEffect(() => {
    const pollExport = async () => {
      try {
        const r = await fetch(`${API_BASE}/api/capture/export/summary`);
        if (r.ok) setExportInfo(await r.json());
      } catch {}
    };
    pollExport();
    const id = setInterval(pollExport, 5000);
    return () => clearInterval(id);
  }, []);

  // Poll ML info
  useEffect(() => {
    const pollML = async () => {
      try {
        const r = await fetch(`${API_BASE}/api/ml/info`);
        if (r.ok) setMlInfo(await r.json());
      } catch {}
    };
    pollML();
    const id = setInterval(pollML, 6000);
    return () => clearInterval(id);
  }, []);

  const action = async (fn) => {
    setBusy(true);
    await fn();
    await loadData();
    setBusy(false);
  };

  if (!data) {
    return (
      <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'center', height: '100%', color: 'var(--text-muted)' }}>
        Connecting to sensor…
      </div>
    );
  }

  const isRunning = data.capture_status === 'REPLAYING' || data.capture_status === 'CAPTURING';
  const pieData = Object.entries(data.protocol_distribution || {}).map(([name, value]) => ({ name, value }));
  const totalPkts = pieData.reduce((a, b) => a + b.value, 0);

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 20 }}>

      {/* ── Header Row ────────────────────────────── */}
      <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: 8 }}>
        <h2 style={{ fontSize: 20, fontWeight: 700 }}>Overview</h2>
        <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
          {/* Export buttons — shown only when data is available */}
          {exportInfo.pcap_available && (
            <a
              href={`${API_BASE}/api/capture/export/pcap`}
              download="netsentinel_capture.pcap"
              className="btn btn-outline"
              style={{ fontSize: 12, textDecoration: 'none', display: 'flex', alignItems: 'center', gap: 6 }}
            >
              <Download style={{ width: 13, height: 13 }} /> PCAP
            </a>
          )}
          {exportInfo.csv_available && (
            <a
              href={`${API_BASE}/api/capture/export/csv`}
              download="netsentinel_packets.csv"
              className="btn btn-outline"
              style={{ fontSize: 12, textDecoration: 'none', display: 'flex', alignItems: 'center', gap: 6 }}
            >
              <Download style={{ width: 13, height: 13 }} /> CSV ({exportInfo.packet_count.toLocaleString()} pkts)
            </a>
          )}
          {isRunning ? (
            <button className="btn btn-danger" onClick={() => action(stopCapture)} disabled={busy}>
              <Square style={{ width: 14, height: 14 }} /> Stop
            </button>
          ) : (
            <>
              <button className="btn btn-outline" onClick={() => action(startLiveCapture)} disabled={busy}
                style={{ borderColor: '#10b98140', color: '#10b981' }}>
                <Radio style={{ width: 14, height: 14 }} /> Live Capture
              </button>
              <button className="btn btn-primary" onClick={() => action(startDemo)} disabled={busy}>
                <Play style={{ width: 14, height: 14 }} /> Load Demo
              </button>
            </>
          )}
        </div>
      </div>

      {/* ── Metric Cards ──────────────────────────── */}
      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(150px, 1fr))', gap: 12 }}>
        <MetricCard icon={Activity} label="Packets" value={data.total_packets || 0} sub={formatBytes(data.total_bytes)} />
        <MetricCard icon={Server} label="Hosts" value={data.unique_hosts || 0} />
        <MetricCard icon={AlertTriangle} label="Alerts" value={data.active_alerts || 0}
          accent={data.active_alerts > 0 ? '#f97316' : undefined} />
        <MetricCard icon={ShieldAlert} label="Critical" value={data.critical_alerts || 0}
          accent={data.critical_alerts > 0 ? '#ef4444' : undefined} />
        <MetricCard icon={Shield} label="Incidents" value={data.total_incidents || 0} />
        <MetricCard icon={Cpu} label="ML Anomalies" value={data.anomalies_detected || 0}
          accent={data.anomalies_detected > 0 ? '#8b5cf6' : undefined} />
      </div>

      {/* ── Charts Row ────────────────────────────── */}
      <div style={{ display: 'grid', gridTemplateColumns: '3fr 2fr', gap: 16 }}>
        {/* Timeline */}
        <div className="card" style={{ display: 'flex', flexDirection: 'column' }}>
          <div className="section-title">Traffic Timeline</div>
          <div style={{ flex: 1, minHeight: 220 }}>
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={traffic?.packets_timeline || []}>
                <defs>
                  <linearGradient id="pktsGrad" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#3b82f6" stopOpacity={0.25} />
                    <stop offset="95%" stopColor="#3b82f6" stopOpacity={0} />
                  </linearGradient>
                </defs>
                <CartesianGrid strokeDasharray="3 3" stroke="rgba(148,163,184,0.08)" vertical={false} />
                <XAxis dataKey="time" stroke="#64748b" fontSize={11} tickMargin={8} />
                <YAxis stroke="#64748b" fontSize={11} tickFormatter={v => v.toLocaleString()} width={45} />
                <Tooltip content={<ChartTooltip />} />
                <Area type="monotone" dataKey="packets" stroke="#3b82f6" strokeWidth={2} fill="url(#pktsGrad)" />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </div>

        {/* Protocol Distribution */}
        <div className="card" style={{ display: 'flex', flexDirection: 'column' }}>
          <div className="section-title">Protocol Distribution</div>
          <div style={{ flex: 1, minHeight: 220, display: 'flex', alignItems: 'center', justifyContent: 'center', position: 'relative' }}>
            {pieData.length > 0 ? (
              <ResponsiveContainer width="100%" height="100%">
                <PieChart>
                  <Pie data={pieData} cx="50%" cy="45%" innerRadius={50} outerRadius={70}
                    paddingAngle={3} dataKey="value" stroke="none">
                    {pieData.map((_, i) => <Cell key={i} fill={CHART_COLORS[i % CHART_COLORS.length]} />)}
                  </Pie>
                  <Tooltip content={<ChartTooltip />} />
                  <Legend
                    verticalAlign="bottom"
                    iconType="circle"
                    iconSize={8}
                    formatter={(val) => <span style={{ color: '#cbd5e1', fontSize: 11 }}>{val}</span>}
                  />
                </PieChart>
              </ResponsiveContainer>
            ) : (
              <div style={{ color: 'var(--text-muted)', fontSize: 13 }}>No protocol data</div>
            )}
            {pieData.length > 0 && (
              <div style={{
                position: 'absolute', top: '38%', left: '50%', transform: 'translate(-50%, -50%)',
                textAlign: 'center', pointerEvents: 'none',
              }}>
                <div style={{ fontSize: 18, fontWeight: 700, fontFamily: 'var(--font-mono)' }}>{totalPkts.toLocaleString()}</div>
                <div style={{ fontSize: 9, color: 'var(--text-muted)', textTransform: 'uppercase', letterSpacing: '0.08em' }}>Total</div>
              </div>
            )}
          </div>
        </div>
      </div>

      {/* ── ML Intelligence Panel ────────────────── */}
      {mlInfo && (
        <div className="card" style={{ padding: '14px 16px' }}>
          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: 12 }}>
            <div className="section-title" style={{ margin: 0 }}>ML Intelligence</div>
            <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
              <div style={{
                width: 7, height: 7, borderRadius: '50%',
                background: mlInfo.model_info?.pretrained ? '#10b981' : '#f97316',
              }} />
              <span style={{ fontSize: 11, color: 'var(--text-muted)' }}>
                {mlInfo.model_info?.pretrained ? 'Pre-trained · NF-UNSW-NB15-V2' : 'Self-trained · session data'}
              </span>
            </div>
          </div>
          <div style={{ display: 'grid', gridTemplateColumns: 'auto auto auto 1fr', gap: '0 32px', alignItems: 'start' }}>
            {/* Stats */}
            <div>
              <div style={{ fontSize: 10, color: 'var(--text-muted)', textTransform: 'uppercase', letterSpacing: '0.07em', marginBottom: 3 }}>ML Events</div>
              <div style={{ fontSize: 22, fontWeight: 700, fontFamily: 'var(--font-mono)', color: '#8b5cf6' }}>
                {mlInfo.ml_events_total ?? 0}
              </div>
            </div>
            <div>
              <div style={{ fontSize: 10, color: 'var(--text-muted)', textTransform: 'uppercase', letterSpacing: '0.07em', marginBottom: 3 }}>Classified</div>
              <div style={{ fontSize: 22, fontWeight: 700, fontFamily: 'var(--font-mono)', color: '#a78bfa' }}>
                {mlInfo.ml_classified ?? 0}
              </div>
            </div>
            <div>
              <div style={{ fontSize: 10, color: 'var(--text-muted)', textTransform: 'uppercase', letterSpacing: '0.07em', marginBottom: 3 }}>Model</div>
              <div style={{ fontSize: 11, color: 'var(--text-secondary)', marginTop: 4, lineHeight: 1.5 }}>
                <div>IsolationForest · AUC 0.94</div>
                <div>RandomForest · F1 0.99</div>
              </div>
            </div>
            {/* Attack label distribution */}
            {mlInfo.attack_label_distribution && Object.keys(mlInfo.attack_label_distribution).length > 0 && (
              <div>
                <div style={{ fontSize: 10, color: 'var(--text-muted)', textTransform: 'uppercase', letterSpacing: '0.07em', marginBottom: 6 }}>Attack Classes Detected</div>
                <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6 }}>
                  {Object.entries(mlInfo.attack_label_distribution)
                    .sort((a, b) => b[1] - a[1])
                    .map(([label, count]) => (
                      <span key={label} style={{
                        fontSize: 11, padding: '2px 8px', borderRadius: 5,
                        background: 'rgba(139,92,246,0.12)', color: '#a78bfa',
                        border: '1px solid rgba(139,92,246,0.25)',
                      }}>
                        {label} <strong>{count}</strong>
                      </span>
                    ))
                  }
                </div>
              </div>
            )}
          </div>
        </div>
      )}

      {/* ── Tables Row ────────────────────────────── */}
      <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 16 }}>
        {/* Top Talkers */}
        <div className="card">
          <div className="section-title">Top Talkers</div>
          <div className="table-container">
            <table>
              <thead>
                <tr>
                  <th>IP Address</th>
                  <th style={{ textAlign: 'right' }}>Packets</th>
                  <th style={{ textAlign: 'right' }}>Traffic</th>
                </tr>
              </thead>
              <tbody>
                {data.top_talkers?.length > 0 ? data.top_talkers.slice(0, 6).map((t, i) => (
                  <tr key={i}>
                    <td className="mono">{t.ip}</td>
                    <td className="mono" style={{ textAlign: 'right' }}>{t.packets.toLocaleString()}</td>
                    <td className="mono" style={{ textAlign: 'right' }}>{formatBytes(t.bytes)}</td>
                  </tr>
                )) : (
                  <tr><td colSpan="3" style={{ textAlign: 'center', color: 'var(--text-muted)', padding: 24 }}>No data</td></tr>
                )}
              </tbody>
            </table>
          </div>
        </div>

        {/* Recent Alerts */}
        <div className="card">
          <div className="section-title">Recent Alerts</div>
          <div className="table-container">
            <table>
              <thead>
                <tr>
                  <th>Time</th>
                  <th>Source</th>
                  <th>Detection</th>
                  <th>Severity</th>
                </tr>
              </thead>
              <tbody>
                {recentAlerts.length > 0 ? recentAlerts.map((a, i) => (
                  <tr key={i}>
                    <td className="mono" style={{ whiteSpace: 'nowrap' }}>{new Date(a.timestamp).toLocaleTimeString()}</td>
                    <td className="mono">{a.source_ip}</td>
                    <td style={{ fontSize: 12 }}>{a.detection}</td>
                    <td><span className={`badge badge-${a.severity.toLowerCase()}`}>{a.severity}</span></td>
                  </tr>
                )) : (
                  <tr><td colSpan="4" style={{ textAlign: 'center', color: 'var(--text-muted)', padding: 24 }}>No alerts detected</td></tr>
                )}
              </tbody>
            </table>
          </div>
        </div>
      </div>
    </div>
  );
};

export default Dashboard;
