import React, { useState, useEffect } from 'react';
import {
  Grid,
  Card,
  CardContent,
  Typography,
  Box,
  Chip,
  Button,
  Alert,
  CircularProgress,
  Paper,
  Table,
  TableBody,
  TableCell,
  TableContainer,
  TableHead,
  TableRow,
} from '@mui/material';
import {
  Security as SecurityIcon,
  Assessment as AssessmentIcon,
  BugReport as BugReportIcon,
  TrendingUp as TrendingUpIcon,
  Add as AddIcon,
} from '@mui/icons-material';
import { PieChart, Pie, Cell, BarChart, Bar, XAxis, YAxis, CartesianGrid, Tooltip, ResponsiveContainer, Legend } from 'recharts';
import { useNavigate } from 'react-router-dom';
import { securityService } from '../services/api';

const COLORS = ['#ff4444', '#ff8800', '#ffbb33', '#00C851', '#33b5e5'];

function Dashboard() {
  const [summary, setSummary] = useState(null);
  const [providerStackData, setProviderStackData] = useState([]);
  const [projectKeys, setProjectKeys] = useState([]);
  const [criticalFindings, setCriticalFindings] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const navigate = useNavigate();

  useEffect(() => {
    fetchSummary();
  }, []);

  const fetchSummary = async () => {
    try {
      setLoading(true);
      const data = await securityService.getSummary();
      setSummary(data);

      // Fetch critical findings list for the table
      try {
        const crit = await securityService.getFindings({ severity: 'critical' });
        setCriticalFindings(crit.findings || []);
      } catch (e) {
        // non-fatal
      }

      // Build stacked provider-by-project data from recent scans (best-effort)
      try {
        const scansResp = await securityService.getScans({ limit: 5 });
        const scans = scansResp.scans || [];
        // Aggregate findings by provider and project
        const agg = {}; // provider -> { projectId -> count }
        const projectIdSet = new Set();
        for (const scan of scans) {
          try {
            const findingsResp = await securityService.getScanFindings(scan.id);
            const findings = findingsResp.findings || [];
            for (const f of findings) {
              const provider = (scan.provider || 'unknown').toUpperCase();
              const projectId = f.project_id || scan.project_id || 'unknown';
              projectIdSet.add(projectId);
              if (!agg[provider]) agg[provider] = {};
              agg[provider][projectId] = (agg[provider][projectId] || 0) + 1;
            }
          } catch (_) {
            // skip scan on error
          }
        }

        const projects = Array.from(projectIdSet);
        const rows = Object.entries(agg).map(([provider, projectsMap]) => {
          const row = { provider };
          for (const p of projects) {
            row[p] = projectsMap[p] || 0;
          }
          return row;
        });
        setProjectKeys(projects);
        setProviderStackData(rows);
      } catch (e) {
        // non-fatal
      }
    } catch (err) {
      setError('Failed to load dashboard data');
      console.error('Dashboard error:', err);
    } finally {
      setLoading(false);
    }
  };

  const handleCreateScan = () => {
    navigate('/scans');
  };

  if (loading) {
    return (
      <Box display="flex" justifyContent="center" alignItems="center" minHeight="400px">
        <CircularProgress />
      </Box>
    );
  }

  if (error) {
    return (
      <Alert severity="error" sx={{ mb: 2 }}>
        {error}
      </Alert>
    );
  }

  if (!summary) {
    return (
      <Box textAlign="center" py={4}>
        <Typography variant="h6" color="textSecondary">
          No data available
        </Typography>
      </Box>
    );
  }

  const sev = summary.findings_by_severity || {};
  const severityData = [
    { name: 'Critical', value: sev.critical || 0, color: '#ff4444' },
    { name: 'High', value: sev.high || 0, color: '#ff8800' },
    { name: 'Medium', value: sev.medium || 0, color: '#ffbb33' },
    { name: 'Low', value: sev.low || 0, color: '#00C851' },
  ].filter(item => item.value > 0);

  const providerData = providerStackData; // stacked data built above

  return (
    <Box>
      <Box display="flex" justifyContent="space-between" alignItems="center" mb={3}>
        <Typography variant="h4" component="h1">
          Security Dashboard
        </Typography>
        <Button
          variant="contained"
          startIcon={<AddIcon />}
          onClick={handleCreateScan}
        >
          New Security Scan
        </Button>
      </Box>

      <Grid container spacing={3}>
        {/* Summary Cards */}
        <Grid item xs={12} sm={6} md={3}>
          <Card>
            <CardContent>
              <Box display="flex" alignItems="center">
                <SecurityIcon color="primary" sx={{ mr: 2 }} />
                <Box>
                  <Typography color="textSecondary" gutterBottom>
                    Total Scans
                  </Typography>
                  <Typography variant="h4">
                    {summary.total_scans}
                  </Typography>
                </Box>
              </Box>
            </CardContent>
          </Card>
        </Grid>

        <Grid item xs={12} sm={6} md={3}>
          <Card>
            <CardContent>
              <Box display="flex" alignItems="center">
                <TrendingUpIcon color="secondary" sx={{ mr: 2 }} />
                <Box>
                  <Typography color="textSecondary" gutterBottom>
                    Active Scans
                  </Typography>
                  <Typography variant="h4">
                    {summary.active_scans}
                  </Typography>
                </Box>
              </Box>
            </CardContent>
          </Card>
        </Grid>

        <Grid item xs={12} sm={6} md={3}>
          <Card>
            <CardContent>
              <Box display="flex" alignItems="center">
                <BugReportIcon color="error" sx={{ mr: 2 }} />
                <Box>
                  <Typography color="textSecondary" gutterBottom>
                    Total Findings
                  </Typography>
                  <Typography variant="h4">
                    {summary.total_findings}
                  </Typography>
                </Box>
              </Box>
            </CardContent>
          </Card>
        </Grid>

        <Grid item xs={12} sm={6} md={3}>
          <Card>
            <CardContent>
              <Box display="flex" alignItems="center">
                <AssessmentIcon color="warning" sx={{ mr: 2 }} />
                <Box>
                  <Typography color="textSecondary" gutterBottom>
                    Critical Issues
                  </Typography>
                  <Typography variant="h4" color="error">
                    {(summary.findings_by_severity?.critical) || 0}
                  </Typography>
                </Box>
              </Box>
            </CardContent>
          </Card>
        </Grid>

        {/* Charts */}
        <Grid item xs={12} md={6}>
          <Card>
            <CardContent>
              <Typography variant="h6" gutterBottom>
                Findings by Severity
              </Typography>
              <ResponsiveContainer width="100%" height={300}>
                <PieChart>
                  <Pie
                    data={severityData}
                    cx="50%"
                    cy="50%"
                    labelLine={false}
                    label={({ name, percent }) => `${name} ${(percent * 100).toFixed(0)}%`}
                    outerRadius={80}
                    fill="#8884d8"
                    dataKey="value"
                  >
                    {severityData.map((entry, index) => (
                      <Cell key={`cell-${index}`} fill={entry.color} />
                    ))}
                  </Pie>
                  <Tooltip />
                </PieChart>
              </ResponsiveContainer>
            </CardContent>
          </Card>
        </Grid>

        <Grid item xs={12} md={6}>
          <Card>
            <CardContent>
              <Typography variant="h6" gutterBottom>
                Findings by Provider (stacked by project)
              </Typography>
              <ResponsiveContainer width="100%" height={300}>
                <BarChart data={providerData}>
                  <CartesianGrid strokeDasharray="3 3" />
                  <XAxis dataKey="provider" />
                  <YAxis />
                  <Tooltip />
                  <Legend />
                  {projectKeys.map((p, idx) => (
                    <Bar key={p} dataKey={p} stackId="a" fill={["#1976d2","#2e7d32","#ed6c02","#9c27b0","#0288d1","#c62828"][idx % 6]} />
                  ))}
                </BarChart>
              </ResponsiveContainer>
            </CardContent>
          </Card>
        </Grid>

        {/* Recent Scans */}
        <Grid item xs={12} md={6}>
          <Card>
            <CardContent>
              <Typography variant="h6" gutterBottom>
                Recent Scans
              </Typography>
              <TableContainer component={Paper} variant="outlined">
                <Table size="small">
                  <TableHead>
                    <TableRow>
                      <TableCell>Scan Name</TableCell>
                      <TableCell>Provider</TableCell>
                      <TableCell>Status</TableCell>
                      <TableCell>Started</TableCell>
                    </TableRow>
                  </TableHead>
                  <TableBody>
                    {summary.recent_scans.slice(0, 5).map((scan) => (
                      <TableRow key={scan.id}>
                        <TableCell>{scan.scan_name}</TableCell>
                        <TableCell>
                          <Chip
                            label={scan.provider.toUpperCase()}
                            size="small"
                            color="primary"
                            variant="outlined"
                          />
                        </TableCell>
                        <TableCell>
                          <Chip
                            label={scan.status}
                            size="small"
                            color={
                              scan.status === 'completed' ? 'success' :
                              scan.status === 'failed' ? 'error' :
                              scan.status === 'running' ? 'warning' : 'default'
                            }
                          />
                        </TableCell>
                        <TableCell>
                          {new Date(scan.started_at).toLocaleDateString()}
                        </TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              </TableContainer>
            </CardContent>
          </Card>
        </Grid>

        {/* Critical Findings */}
        <Grid item xs={12} md={6}>
          <Card>
            <CardContent>
              <Typography variant="h6" gutterBottom>
                Critical Findings
              </Typography>
              <TableContainer component={Paper} variant="outlined">
                <Table size="small">
                  <TableHead>
                    <TableRow>
                      <TableCell>Resource</TableCell>
                      <TableCell>Type</TableCell>
                      <TableCell>Severity</TableCell>
                    </TableRow>
                  </TableHead>
                  <TableBody>
                    {criticalFindings.slice(0, 5).map((finding) => (
                      <TableRow key={finding.id}>
                        <TableCell>
                          <Typography variant="body2" noWrap>
                            {finding.resource_id}
                          </Typography>
                        </TableCell>
                        <TableCell>{finding.finding_type}</TableCell>
                        <TableCell>
                          <Chip
                            label={finding.severity}
                            size="small"
                            color="error"
                          />
                        </TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              </TableContainer>
            </CardContent>
          </Card>
        </Grid>
      </Grid>
    </Box>
  );
}

export default Dashboard;
