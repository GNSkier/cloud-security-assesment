import React, { useState, useEffect } from 'react';
import { useParams, useNavigate } from 'react-router-dom';
import {
  Box,
  Card,
  CardContent,
  Typography,
  Button,
  Chip,
  Grid,
  Paper,
  Table,
  TableBody,
  TableCell,
  TableContainer,
  TableHead,
  TableRow,
  Alert,
  CircularProgress,
  Divider,
  IconButton,
} from '@mui/material';
import {
  ArrowBack as ArrowBackIcon,
  Refresh as RefreshIcon,
  PlayArrow as PlayIcon,
  Stop as StopIcon,
} from '@mui/icons-material';
import { securityService } from '../services/api';

const ScanDetailsPage = () => {
  const { id } = useParams();
  const navigate = useNavigate();
  const [scan, setScan] = useState(null);
  const [findings, setFindings] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [refreshing, setRefreshing] = useState(false);

  useEffect(() => {
    fetchScanDetails();
  }, [id]);

  const fetchScanDetails = async () => {
    try {
      setLoading(true);
      setError(null);
      
      const [scanData, findingsData] = await Promise.all([
        securityService.getScan(id),
        securityService.getScanFindings(id)
      ]);
      
      setScan(scanData);
      setFindings(findingsData.findings || []);
    } catch (err) {
      console.error('Error fetching scan details:', err);
      setError('Failed to load scan details');
    } finally {
      setLoading(false);
    }
  };

  const handleRefresh = async () => {
    setRefreshing(true);
    await fetchScanDetails();
    setRefreshing(false);
  };

  const handleCancelScan = async () => {
    try {
      await securityService.cancelScan(id);
      await fetchScanDetails();
    } catch (err) {
      console.error('Error canceling scan:', err);
      setError('Failed to cancel scan');
    }
  };

  const getStatusColor = (status) => {
    switch (status) {
      case 'completed':
        return 'success';
      case 'running':
        return 'primary';
      case 'pending':
        return 'warning';
      case 'failed':
        return 'error';
      default:
        return 'default';
    }
  };

  const getSeverityColor = (severity) => {
    switch (severity?.toLowerCase()) {
      case 'critical':
        return 'error';
      case 'high':
        return 'error';
      case 'medium':
        return 'warning';
      case 'low':
        return 'info';
      default:
        return 'default';
    }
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
      <Box>
        <Alert severity="error" sx={{ mb: 2 }} onClose={() => setError(null)}>
          {error}
        </Alert>
        <Button
          variant="contained"
          startIcon={<ArrowBackIcon />}
          onClick={() => navigate('/scans')}
        >
          Back to Scans
        </Button>
      </Box>
    );
  }

  if (!scan) {
    return (
      <Box>
        <Typography variant="h6" color="text.secondary">
          Scan not found
        </Typography>
        <Button
          variant="contained"
          startIcon={<ArrowBackIcon />}
          onClick={() => navigate('/scans')}
          sx={{ mt: 2 }}
        >
          Back to Scans
        </Button>
      </Box>
    );
  }

  return (
    <Box>
      {/* Header */}
      <Box display="flex" justifyContent="space-between" alignItems="center" mb={3}>
        <Box display="flex" alignItems="center" gap={2}>
          <IconButton onClick={() => navigate('/scans')}>
            <ArrowBackIcon />
          </IconButton>
          <Typography variant="h4" component="h1">
            {scan.scan_name}
          </Typography>
          <Chip
            label={scan.status}
            color={getStatusColor(scan.status)}
            size="small"
          />
        </Box>
        <Box display="flex" gap={1}>
          <Button
            variant="outlined"
            startIcon={<RefreshIcon />}
            onClick={handleRefresh}
            disabled={refreshing}
          >
            Refresh
          </Button>
          {scan.status === 'running' && (
            <Button
              variant="contained"
              color="error"
              startIcon={<StopIcon />}
              onClick={handleCancelScan}
            >
              Cancel Scan
            </Button>
          )}
        </Box>
      </Box>

      {/* Scan Information */}
      <Grid container spacing={3} mb={3}>
        <Grid item xs={12} md={6}>
          <Card>
            <CardContent>
              <Typography variant="h6" gutterBottom>
                Scan Information
              </Typography>
              <Box display="flex" flexDirection="column" gap={1}>
                <Box display="flex" justifyContent="space-between">
                  <Typography variant="body2" color="text.secondary">
                    Provider:
                  </Typography>
                  <Chip
                    label={scan.provider.toUpperCase()}
                    color="primary"
                    size="small"
                    variant="outlined"
                  />
                </Box>
                <Box display="flex" justifyContent="space-between">
                  <Typography variant="body2" color="text.secondary">
                    Project ID:
                  </Typography>
                  <Typography variant="body2">{scan.project_id}</Typography>
                </Box>
                <Box display="flex" justifyContent="space-between">
                  <Typography variant="body2" color="text.secondary">
                    Started:
                  </Typography>
                  <Typography variant="body2">
                    {new Date(scan.started_at).toLocaleString()}
                  </Typography>
                </Box>
                {scan.completed_at && (
                  <Box display="flex" justifyContent="space-between">
                    <Typography variant="body2" color="text.secondary">
                      Completed:
                    </Typography>
                    <Typography variant="body2">
                      {new Date(scan.completed_at).toLocaleString()}
                    </Typography>
                  </Box>
                )}
              </Box>
            </CardContent>
          </Card>
        </Grid>
        <Grid item xs={12} md={6}>
          <Card>
            <CardContent>
              <Typography variant="h6" gutterBottom>
                Scan Summary
              </Typography>
              <Box display="flex" flexDirection="column" gap={1}>
                <Box display="flex" justifyContent="space-between">
                  <Typography variant="body2" color="text.secondary">
                    Total Findings:
                  </Typography>
                  <Typography variant="body2" fontWeight="medium">
                    {findings.length}
                  </Typography>
                </Box>
                <Box display="flex" justifyContent="space-between">
                  <Typography variant="body2" color="text.secondary">
                    Critical:
                  </Typography>
                  <Typography variant="body2" color="error">
                    {findings.filter(f => f.severity?.toLowerCase() === 'critical').length}
                  </Typography>
                </Box>
                <Box display="flex" justifyContent="space-between">
                  <Typography variant="body2" color="text.secondary">
                    High:
                  </Typography>
                  <Typography variant="body2" color="error">
                    {findings.filter(f => f.severity?.toLowerCase() === 'high').length}
                  </Typography>
                </Box>
                <Box display="flex" justifyContent="space-between">
                  <Typography variant="body2" color="text.secondary">
                    Medium:
                  </Typography>
                  <Typography variant="body2" color="warning.main">
                    {findings.filter(f => f.severity?.toLowerCase() === 'medium').length}
                  </Typography>
                </Box>
                <Box display="flex" justifyContent="space-between">
                  <Typography variant="body2" color="text.secondary">
                    Low:
                  </Typography>
                  <Typography variant="body2" color="info.main">
                    {findings.filter(f => f.severity?.toLowerCase() === 'low').length}
                  </Typography>
                </Box>
              </Box>
            </CardContent>
          </Card>
        </Grid>
      </Grid>

      {/* Error Message */}
      {scan.error_message && (
        <Alert severity="error" sx={{ mb: 3 }}>
          <Typography variant="subtitle2" gutterBottom>
            Scan Error:
          </Typography>
          <Typography variant="body2">
            {scan.error_message}
          </Typography>
        </Alert>
      )}

      {/* Findings Table */}
      <Card>
        <CardContent>
          <Typography variant="h6" gutterBottom>
            Security Findings
          </Typography>
          {findings.length === 0 ? (
            <Box textAlign="center" py={4}>
              <Typography variant="body1" color="text.secondary">
                {scan.status === 'completed' 
                  ? 'No security findings detected' 
                  : 'Scan in progress... findings will appear here when available'
                }
              </Typography>
            </Box>
          ) : (
            <TableContainer component={Paper} variant="outlined">
              <Table>
                <TableHead>
                  <TableRow>
                    <TableCell>Finding</TableCell>
                    <TableCell>Severity</TableCell>
                    <TableCell>Resource</TableCell>
                    <TableCell>Description</TableCell>
                    <TableCell>Status</TableCell>
                  </TableRow>
                </TableHead>
                <TableBody>
                  {findings.map((finding) => (
                    <TableRow key={finding.id}>
                      <TableCell>
                        <Typography variant="body2" fontWeight="medium">
                          {finding.title || finding.finding_type || 'Security Finding'}
                        </Typography>
                      </TableCell>
                      <TableCell>
                        <Chip
                          label={finding.severity || 'Unknown'}
                          color={getSeverityColor(finding.severity)}
                          size="small"
                        />
                      </TableCell>
                      <TableCell>
                        <Typography variant="body2" noWrap>
                          {finding.resource_name || finding.resource_id || '-'}
                        </Typography>
                      </TableCell>
                      <TableCell>
                        <Typography variant="body2" noWrap>
                          {finding.description || finding.details || '-'}
                        </Typography>
                      </TableCell>
                      <TableCell>
                        <Chip
                          label={finding.status || 'Open'}
                          color={finding.status === 'resolved' ? 'success' : 'default'}
                          size="small"
                          variant="outlined"
                        />
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </TableContainer>
          )}
        </CardContent>
      </Card>
    </Box>
  );
};

export default ScanDetailsPage;
