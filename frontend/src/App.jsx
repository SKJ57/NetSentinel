import React from 'react';
import { Routes, Route, useLocation } from 'react-router-dom';
import Layout from './components/Layout';
import Dashboard from './pages/Dashboard';
import Alerts from './pages/Alerts';
import Incidents from './pages/Incidents';
import IncidentDetail from './pages/IncidentDetail';
import { ErrorBoundary } from './components/ErrorBoundary';

/* Resets the error boundary whenever the route changes */
function RouteErrorBoundary({ children }) {
  const location = useLocation();
  const ref = React.useRef(null);

  React.useEffect(() => {
    if (ref.current?.state?.hasError) {
      ref.current.setState({ hasError: false, error: null });
    }
  }, [location.pathname]);

  return <ErrorBoundary ref={ref}>{children}</ErrorBoundary>;
}

function App() {
  return (
    <Routes>
      <Route path="/" element={<Layout />}>
        <Route index element={
          <RouteErrorBoundary><Dashboard /></RouteErrorBoundary>
        } />
        <Route path="alerts" element={
          <RouteErrorBoundary><Alerts /></RouteErrorBoundary>
        } />
        <Route path="incidents" element={
          <RouteErrorBoundary><Incidents /></RouteErrorBoundary>
        } />
        <Route path="incidents/:id" element={
          <RouteErrorBoundary><IncidentDetail /></RouteErrorBoundary>
        } />
      </Route>
    </Routes>
  );
}

export default App;
