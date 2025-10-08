import React, { useState, useEffect } from 'react';
import {
  Box,
  Typography,
  Button,
  Card,
  CardContent,
  Grid,
  Chip,
  Table,
  TableBody,
  TableCell,
  TableContainer,
  TableHead,
  TableRow,
  Paper,
  IconButton,
  Dialog,
  DialogTitle,
  DialogContent,
  DialogActions,
  TextField,
  FormControl,
  InputLabel,
  Select,
  MenuItem,
  Alert,
  CircularProgress,
  Tooltip,
  Accordion,
  AccordionSummary,
  AccordionDetails,
  Badge,
} from '@mui/material';
import {
  Refresh as RefreshIcon,
  Visibility as VisibilityIcon,
  CheckCircle as CheckCircleIcon,
  BugReport as BugReportIcon,
  ExpandMore as ExpandMoreIcon,
  FilterList as FilterIcon,
} from '@mui/icons-material';
import { useNavigate } from 'react-router-dom';
import { securityService } from '../services/api';

function FindingsPage() {
  const [findings, setFindings] = useState([]);
  const [allFindings, setAllFindings] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [selectedFinding, setSelectedFinding] = useState(null);
  const [detailDialogOpen, setDetailDialogOpen] = useState(false);
  const [filters, setFilters] = useState({
    project: '',
    severity: '',
    resource_type: '',
    finding_type: '',
    is_resolved: '',
  });
  const navigate = useNavigate();

  useEffect(() => {
    fetchFindings();
  }, []);

  useEffect(() => {
    setFindings(applyFilters(allFindings));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [filters, allFindings]);

  const getProjectId = (f) => f.project_id || f.project || f.provider_project || f.projectName || '';

  const applyFilters = (items) => {
    return items.filter((f) => {
      if (filters.project && getProjectId(f) !== filters.project) return false;
      if (filters.severity && f.severity !== filters.severity) return false;
      if (filters.resource_type && f.resource_type !== filters.resource_type) return false;
      if (filters.finding_type && f.finding_type !== filters.finding_type) return false;
      if (filters.is_resolved !== '' && Boolean(f.is_resolved).toString() !== filters.is_resolved) return false;
      return true;
    });
  };

  const fetchFindings = async () => {
    try {
      setLoading(true);
      // Load all findings across scans by aggregating /scans/{id}/findings
      // Fetch many recent scans to aggregate across them
      const scansResp = await securityService.getScans({ limit: 1000 });
      const scans = scansResp.scans || [];
      const results = await Promise.all(
        scans.map((s) => securityService.getScanFindings(s.id).catch(() => ({ findings: [] })))
      );
      const aggregated = results.flatMap((r) => r.findings || []);
      setAllFindings(aggregated);
      setFindings(applyFilters(aggregated));
    } catch (err) {
      setError('Failed to load findings');
      console.error('Findings error:', err);
    } finally {
      setLoading(false);
    }
  };

  const handleViewFinding = (finding) => {
    setSelectedFinding(finding);
    setDetailDialogOpen(true);
  };

  const handleResolveFinding = async (findingId) => {
    try {
      await securityService.updateFinding(findingId, { is_resolved: true });
      fetchFindings();
    } catch (err) {
      setError('Failed to resolve finding');
      console.error('Resolve finding error:', err);
    }
  };

  const getSeverityColor = (severity) => {
    switch (severity) {
      case 'critical':
        return 'error';
      case 'high':
        return 'warning';
      case 'medium':
        return 'info';
      case 'low':
        return 'success';
      default:
        return 'default';
    }
  };

  const getResourceTypeColor = (resourceType) => {
    switch (resourceType) {
      case 'storage_bucket':
      case 's3_bucket':
        return 'primary';
      case 'iam_policy':
      case 'iam_user':
        return 'secondary';
      case 'security_group':
      case 'databricks_cluster':
        return 'warning';
      default:
        return 'default';
    }
  };

  const getFindingTypeColor = (findingType) => {
    switch (findingType) {
      case 'public_bucket_access':
      case 'public_schema_access':
        return 'error';
      case 'overly_permissive_role':
      case 'admin_access':
        return 'warning';
      case 'unencrypted_bucket':
      case 'unencrypted_dataset':
        return 'info';
      default:
        return 'default';
    }
  };

  const getSeverityCounts = () => {
    const counts = {
      critical: 0,
      high: 0,
      medium: 0,
      low: 0,
    };
    findings.forEach(finding => {
      counts[finding.severity] = (counts[finding.severity] || 0) + 1;
    });
    return counts;
  };

  const severityCounts = getSeverityCounts();

  if (loading) {
    return (
      <Box display="flex" justifyContent="center" alignItems="center" minHeight="400px">
        <CircularProgress />
      </Box>
    );
  }

  return (
    <Box>
      <Box display="flex" justifyContent="space-between" alignItems="center" mb={3}>
        <Typography variant="h4" component="h1">
          Security Findings
        </Typography>
        <Box display="flex" alignItems="center" gap={2}>
          <FormControl size="small" sx={{ minWidth: 160 }}>
            <InputLabel id="project-label">Project</InputLabel>
            <Select
              labelId="project-label"
              label="Project"
              value={filters.project}
              onChange={(e) => setFilters((prev) => ({ ...prev, project: e.target.value }))}
            >
              <MenuItem value="">All</MenuItem>
              {Array.from(new Set(allFindings.map(getProjectId).filter(Boolean))).map((p) => (
                <MenuItem key={p} value={p}>{p}</MenuItem>
              ))}
            </Select>
          </FormControl>
          <FormControl size="small" sx={{ minWidth: 140 }}>
            <InputLabel id="severity-label">Severity</InputLabel>
            <Select
              labelId="severity-label"
              label="Severity"
              value={filters.severity}
              onChange={(e) => setFilters((prev) => ({ ...prev, severity: e.target.value }))}
            >
              <MenuItem value="">All</MenuItem>
              <MenuItem value="critical">Critical</MenuItem>
              <MenuItem value="high">High</MenuItem>
              <MenuItem value="medium">Medium</MenuItem>
              <MenuItem value="low">Low</MenuItem>
            </Select>
          </FormControl>

          <FormControl size="small" sx={{ minWidth: 160 }}>
            <InputLabel id="rtype-label">Resource Type</InputLabel>
            <Select
              labelId="rtype-label"
              label="Resource Type"
              value={filters.resource_type}
              onChange={(e) => setFilters((prev) => ({ ...prev, resource_type: e.target.value }))}
            >
              <MenuItem value="">All</MenuItem>
              <MenuItem value="storage_bucket">storage_bucket</MenuItem>
              <MenuItem value="iam_policy">iam_policy</MenuItem>
              <MenuItem value="security_group">security_group</MenuItem>
              <MenuItem value="databricks_cluster">databricks_cluster</MenuItem>
            </Select>
          </FormControl>

          <FormControl size="small" sx={{ minWidth: 180 }}>
            <InputLabel id="ftype-label">Finding Type</InputLabel>
            <Select
              labelId="ftype-label"
              label="Finding Type"
              value={filters.finding_type}
              onChange={(e) => setFilters((prev) => ({ ...prev, finding_type: e.target.value }))}
            >
              <MenuItem value="">All</MenuItem>
              <MenuItem value="public_bucket_access">public_bucket_access</MenuItem>
              <MenuItem value="overly_permissive_role">overly_permissive_role</MenuItem>
              <MenuItem value="unencrypted_bucket">unencrypted_bucket</MenuItem>
            </Select>
          </FormControl>

          <FormControl size="small" sx={{ minWidth: 140 }}>
            <InputLabel id="resolved-label">Status</InputLabel>
            <Select
              labelId="resolved-label"
              label="Status"
              value={filters.is_resolved}
              onChange={(e) => setFilters((prev) => ({ ...prev, is_resolved: e.target.value }))}
            >
              <MenuItem value="">All</MenuItem>
              <MenuItem value="false">Open</MenuItem>
              <MenuItem value="true">Resolved</MenuItem>
            </Select>
          </FormControl>

          <Button
            variant="outlined"
            startIcon={<RefreshIcon />}
            onClick={fetchFindings}
          >
            Refresh
          </Button>
          <Button
            variant="text"
            startIcon={<FilterIcon />}
            onClick={() => setFilters({ project: '', severity: '', resource_type: '', finding_type: '', is_resolved: '' })}
          >
            Clear Filters
          </Button>
        </Box>
      </Box>

      {error && (
        <Alert severity="error" sx={{ mb: 2 }} onClose={() => setError(null)}>
          {error}
        </Alert>
      )}

      {/* Severity Summary */}
      <Grid container spacing={2} sx={{ mb: 3 }}>
        <Grid item xs={12} sm={6} md={3}>
          <Card>
            <CardContent>
              <Box display="flex" alignItems="center">
                <BugReportIcon color="error" sx={{ mr: 2 }} />
                <Box>
                  <Typography color="textSecondary" gutterBottom>
                    Critical
                  </Typography>
                  <Typography variant="h4" color="error">
                    {severityCounts.critical}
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
                <BugReportIcon color="warning" sx={{ mr: 2 }} />
                <Box>
                  <Typography color="textSecondary" gutterBottom>
                    High
                  </Typography>
                  <Typography variant="h4" color="warning.main">
                    {severityCounts.high}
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
                <BugReportIcon color="info" sx={{ mr: 2 }} />
                <Box>
                  <Typography color="textSecondary" gutterBottom>
                    Medium
                  </Typography>
                  <Typography variant="h4" color="info.main">
                    {severityCounts.medium}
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
                <BugReportIcon color="success" sx={{ mr: 2 }} />
                <Box>
                  <Typography color="textSecondary" gutterBottom>
                    Low
                  </Typography>
                  <Typography variant="h4" color="success.main">
                    {severityCounts.low}
                  </Typography>
                </Box>
              </Box>
            </CardContent>
          </Card>
        </Grid>
      </Grid>

      {/* Findings Table */}
      <Card>
        <CardContent>
          <TableContainer component={Paper} variant="outlined">
            <Table>
              <TableHead>
                <TableRow>
                  <TableCell>Resource</TableCell>
                  <TableCell>Type</TableCell>
                  <TableCell>Finding</TableCell>
                  <TableCell>Severity</TableCell>
                  <TableCell>Status</TableCell>
                  <TableCell>Detected</TableCell>
                  <TableCell>Actions</TableCell>
                </TableRow>
              </TableHead>
              <TableBody>
                {findings.map((finding) => (
                  <TableRow key={finding.id}>
                    <TableCell>
                      <Typography variant="body2" noWrap sx={{ maxWidth: 200 }}>
                        {finding.resource_id}
                      </Typography>
                    </TableCell>
                    <TableCell>
                      <Chip
                        label={finding.resource_type}
                        color={getResourceTypeColor(finding.resource_type)}
                        size="small"
                        variant="outlined"
                      />
                    </TableCell>
                    <TableCell>
                      <Typography variant="body2" fontWeight="medium">
                        {finding.title}
                      </Typography>
                    </TableCell>
                    <TableCell>
                      <Chip
                        label={finding.severity}
                        color={getSeverityColor(finding.severity)}
                        size="small"
                      />
                    </TableCell>
                    <TableCell>
                      <Chip
                        label={finding.is_resolved ? 'Resolved' : 'Open'}
                        color={finding.is_resolved ? 'success' : 'warning'}
                        size="small"
                        variant={finding.is_resolved ? 'filled' : 'outlined'}
                      />
                    </TableCell>
                    <TableCell>
                      {new Date(finding.detected_at).toLocaleDateString()}
                    </TableCell>
                    <TableCell>
                      <Box display="flex" gap={1}>
                        <Tooltip title="View Details">
                          <IconButton
                            size="small"
                            onClick={() => handleViewFinding(finding)}
                          >
                            <VisibilityIcon />
                          </IconButton>
                        </Tooltip>
                        {!finding.is_resolved && (
                          <Tooltip title="Mark as Resolved">
                            <IconButton
                              size="small"
                              color="success"
                              onClick={() => handleResolveFinding(finding.id)}
                            >
                              <CheckCircleIcon />
                            </IconButton>
                          </Tooltip>
                        )}
                      </Box>
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </TableContainer>
        </CardContent>
      </Card>

      {findings.length === 0 && (
        <Box textAlign="center" py={4}>
          <Typography variant="h6" color="textSecondary" gutterBottom>
            No findings found
          </Typography>
          <Typography variant="body2" color="textSecondary">
            Run a security scan to discover vulnerabilities
          </Typography>
        </Box>
      )}

      {/* Finding Detail Dialog */}
      <Dialog
        open={detailDialogOpen}
        onClose={() => setDetailDialogOpen(false)}
        maxWidth="md"
        fullWidth
      >
        <DialogTitle>
          {selectedFinding?.title}
        </DialogTitle>
        <DialogContent>
          {selectedFinding && (
            <Box>
              <Grid container spacing={2} sx={{ mb: 2 }}>
                <Grid item xs={12} sm={6}>
                  <Typography variant="subtitle2" gutterBottom>
                    Resource ID:
                  </Typography>
                  <Typography variant="body2" sx={{ wordBreak: 'break-all' }}>
                    {selectedFinding.resource_id}
                  </Typography>
                </Grid>
                <Grid item xs={12} sm={6}>
                  <Typography variant="subtitle2" gutterBottom>
                    Severity:
                  </Typography>
                  <Chip
                    label={selectedFinding.severity}
                    color={getSeverityColor(selectedFinding.severity)}
                    size="small"
                  />
                </Grid>
                <Grid item xs={12} sm={6}>
                  <Typography variant="subtitle2" gutterBottom>
                    Resource Type:
                  </Typography>
                  <Chip
                    label={selectedFinding.resource_type}
                    color={getResourceTypeColor(selectedFinding.resource_type)}
                    size="small"
                    variant="outlined"
                  />
                </Grid>
                <Grid item xs={12} sm={6}>
                  <Typography variant="subtitle2" gutterBottom>
                    Finding Type:
                  </Typography>
                  <Chip
                    label={selectedFinding.finding_type}
                    color={getFindingTypeColor(selectedFinding.finding_type)}
                    size="small"
                    variant="outlined"
                  />
                </Grid>
              </Grid>

              <Typography variant="subtitle2" gutterBottom>
                Description:
              </Typography>
              <Typography variant="body2" sx={{ mb: 2 }}>
                {selectedFinding.description}
              </Typography>

              {selectedFinding.recommendation && (
                <Accordion>
                  <AccordionSummary expandIcon={<ExpandMoreIcon />}>
                    <Typography variant="subtitle2">Recommendation</Typography>
                  </AccordionSummary>
                  <AccordionDetails>
                    <Typography variant="body2">
                      {selectedFinding.recommendation}
                    </Typography>
                  </AccordionDetails>
                </Accordion>
              )}

              {selectedFinding.ai_analysis && (
                <Accordion>
                  <AccordionSummary expandIcon={<ExpandMoreIcon />}>
                    <Typography variant="subtitle2">AI Analysis</Typography>
                  </AccordionSummary>
                  <AccordionDetails>
                    <Typography variant="body2">
                      {selectedFinding.ai_analysis}
                    </Typography>
                  </AccordionDetails>
                </Accordion>
              )}

              {selectedFinding.remediation_steps && (
                <Accordion>
                  <AccordionSummary expandIcon={<ExpandMoreIcon />}>
                    <Typography variant="subtitle2">Remediation Steps</Typography>
                  </AccordionSummary>
                  <AccordionDetails>
                    <Box>
                      {selectedFinding.remediation_steps.map((step, index) => (
                        <Typography key={index} variant="body2" sx={{ mb: 1 }}>
                          {index + 1}. {step}
                        </Typography>
                      ))}

                      {selectedFinding.cli_commands && selectedFinding.cli_commands.length > 0 && (
                        <Box sx={{ mt: 2 }}>
                          <Typography variant="subtitle2" gutterBottom>
                            Commands:
                          </Typography>
                          <Box
                            component="pre"
                            sx={{
                              backgroundColor: '#f5f5f5',
                              padding: 2,
                              borderRadius: 1,
                              overflow: 'auto',
                              fontSize: '0.875rem',
                            }}
                          >
                            {selectedFinding.cli_commands.join('\n')}
                          </Box>
                        </Box>
                      )}
                    </Box>
                  </AccordionDetails>
                </Accordion>
              )}

              {selectedFinding.terraform_fix && (
                <Accordion>
                  <AccordionSummary expandIcon={<ExpandMoreIcon />}>
                    <Typography variant="subtitle2">Terraform Fix</Typography>
                  </AccordionSummary>
                  <AccordionDetails>
                    <Box
                      component="pre"
                      sx={{
                        backgroundColor: '#f5f5f5',
                        padding: 2,
                        borderRadius: 1,
                        overflow: 'auto',
                        fontSize: '0.875rem',
                      }}
                    >
                      {selectedFinding.terraform_fix}
                    </Box>
                  </AccordionDetails>
                </Accordion>
              )}
            </Box>
          )}
        </DialogContent>
        <DialogActions>
          <Button onClick={() => setDetailDialogOpen(false)}>Close</Button>
          {selectedFinding && !selectedFinding.is_resolved && (
            <Button
              onClick={() => {
                handleResolveFinding(selectedFinding.id);
                setDetailDialogOpen(false);
              }}
              variant="contained"
              color="success"
            >
              Mark as Resolved
            </Button>
          )}
        </DialogActions>
      </Dialog>
    </Box>
  );
}

export default FindingsPage;
