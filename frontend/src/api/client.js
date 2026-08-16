const API_BASE = '/api';

async function fetchWithFallback(url, options = {}, fallback = null) {
  try {
    const res = await fetch(url, options);
    if (!res.ok) {
      console.warn(`API Error: ${url} returned ${res.status}`);
      return fallback;
    }
    return await res.json();
  } catch (err) {
    console.error(`Fetch failed for ${url}:`, err);
    return fallback;
  }
}

export const fetchDashboard = () => 
  fetchWithFallback(`${API_BASE}/dashboard/overview`, {}, {
    total_packets: 0, total_bytes: 0, unique_hosts: 0,
    active_alerts: 0, critical_alerts: 0, total_incidents: 0,
    anomalies_detected: 0, packets_per_second: 0, bytes_per_second: 0,
    capture_status: 'IDLE', protocol_distribution: {},
    top_talkers: [], top_destinations: [], severity_distribution: {}
  });

export const fetchAlerts = (filters = {}) => {
  const params = new URLSearchParams();
  if (filters.severity && filters.severity !== 'ALL') params.append('severity', filters.severity);
  if (filters.detection && filters.detection !== 'ALL') params.append('detection', filters.detection);
  if (filters.source_ip) params.append('source_ip', filters.source_ip);
  if (filters.limit) params.append('limit', filters.limit);
  if (filters.offset) params.append('offset', filters.offset);
  
  return fetchWithFallback(`${API_BASE}/alerts?${params.toString()}`, {}, []);
};

export const fetchAlert = (id) => 
  fetchWithFallback(`${API_BASE}/alerts/${id}`, {}, null);

export const fetchIncidents = (filters = {}) => {
  const params = new URLSearchParams();
  if (filters.severity && filters.severity !== 'ALL') params.append('severity', filters.severity);
  if (filters.status && filters.status !== 'ALL') params.append('status', filters.status);
  if (filters.limit) params.append('limit', filters.limit);
  if (filters.offset) params.append('offset', filters.offset);

  return fetchWithFallback(`${API_BASE}/incidents?${params.toString()}`, {}, []);
};

export const fetchIncident = (id) => 
  fetchWithFallback(`${API_BASE}/incidents/${id}`, {}, null);

export const analyzeIncident = (id) => 
  fetchWithFallback(`${API_BASE}/incidents/${id}/analyze`, { method: 'POST' }, { error: 'Analysis failed' });

export const startDemo = () => 
  fetchWithFallback(`${API_BASE}/capture/demo`, { method: 'POST' }, { status: 'error', message: 'Demo start failed' });

export const startLiveCapture = (interfaceName = null) => 
  fetchWithFallback(`${API_BASE}/capture/live`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(interfaceName ? { interface: interfaceName } : {})
  }, { status: 'error', message: 'Live capture start failed' });

export const stopCapture = () => 
  fetchWithFallback(`${API_BASE}/capture/stop`, { method: 'POST' }, { status: 'error' });

export const replayPcap = (path, speed = 1.0) => 
  fetchWithFallback(`${API_BASE}/capture/replay`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ pcap_path: path, speed })
  }, { status: 'error' });

export const fetchTraffic = () => 
  fetchWithFallback(`${API_BASE}/traffic/live`, {}, {
    protocol_distribution: {}, top_talkers: [], packets_timeline: []
  });
