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
} from '@mui/material';
import {
  Add as AddIcon,
  Refresh as RefreshIcon,
  Cancel as CancelIcon,
  Visibility as VisibilityIcon,
  PlayArrow as PlayIcon,
} from '@mui/icons-material';
import { useNavigate } from 'react-router-dom';
import { securityService } from '../services/api';

function ScansPage() {
  const [scans, setScans] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [createDialogOpen, setCreateDialogOpen] = useState(false);
  const [newScan, setNewScan] = useState({
    scan_name: '',
    provider: '',
    project_id: '',
  });
  const navigate = useNavigate();

  useEffect(() => {
    fetchScans();
  }, []);

  const fetchScans = async () => {
    try {
      setLoading(true);
      const data = await securityService.getScans();
      setScans(data.scans || []);
    } catch (err) {
      setError('Failed to load scans');
      console.error('Scans error:', err);
    } finally {
      setLoading(false);
    }
  };

  const handleCreateScan = async () => {
    try {
      await securityService.createScan(newScan);
      setCreateDialogOpen(false);
      setNewScan({ scan_name: '', provider: '', project_id: '' });
      fetchScans();
    } catch (err) {
      setError('Failed to create scan');
      console.error('Create scan error:', err);
    }
  };

  const handleCancelScan = async (scanId) => {
    try {
      await securityService.cancelScan(scanId);
      fetchScans();
    } catch (err) {
      setError('Failed to cancel scan');
      console.error('Cancel scan error:', err);
    }
  };

  const handleViewScan = (scanId) => {
    navigate(`/scans/${scanId}`);
  };

  const getStatusColor = (status) => {
    switch (status) {
      case 'completed':
        return 'success';
      case 'failed':
        return 'error';
      case 'running':
        return 'warning';
      case 'pending':
        return 'info';
      case 'cancelled':
        return 'default';
      default:
        return 'default';
    }
  };

  const getProviderColor = (provider) => {
    switch (provider.toLowerCase()) {
      case 'gcp':
        return 'primary';
      case 'aws':
        return 'secondary';
      case 'databricks':
        return 'warning';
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

  return (
    <Box>
      <Box display="flex" justifyContent="space-between" alignItems="center" mb={3}>
        <Typography variant="h4" component="h1">
          Security Scans
        </Typography>
        <Box>
          <Button
            variant="outlined"
            startIcon={<RefreshIcon />}
            onClick={fetchScans}
            sx={{ mr: 2 }}
          >
            Refresh
          </Button>
          <Button
            variant="contained"
            startIcon={<AddIcon />}
            onClick={() => setCreateDialogOpen(true)}
          >
            New Scan
          </Button>
        </Box>
      </Box>

      {error && (
        <Alert severity="error" sx={{ mb: 2 }} onClose={() => setError(null)}>
          {error}
        </Alert>
      )}

      <Card>
        <CardContent>
          <TableContainer component={Paper} variant="outlined">
            <Table>
              <TableHead>
                <TableRow>
                  <TableCell>Scan Name</TableCell>
                  <TableCell>Provider</TableCell>
                  <TableCell>Project ID</TableCell>
                  <TableCell>Status</TableCell>
                  <TableCell>Started</TableCell>
                  <TableCell>Completed</TableCell>
                  <TableCell>Actions</TableCell>
                </TableRow>
              </TableHead>
              <TableBody>
                {scans.map((scan) => (
                  <TableRow key={scan.id}>
                    <TableCell>
                      <Typography variant="body2" fontWeight="medium">
                        {scan.scan_name}
                      </Typography>
                    </TableCell>
                    <TableCell>
                      <Chip
                        label={scan.provider.toUpperCase()}
                        color={getProviderColor(scan.provider)}
                        size="small"
                        variant="outlined"
                      />
                    </TableCell>
                    <TableCell>
                      <Typography variant="body2" noWrap>
                        {scan.project_id}
                      </Typography>
                    </TableCell>
                    <TableCell>
                      <Chip
                        label={scan.status}
                        color={getStatusColor(scan.status)}
                        size="small"
                      />
                    </TableCell>
                    <TableCell>
                      {new Date(scan.started_at).toLocaleString()}
                    </TableCell>
                    <TableCell>
                      {scan.completed_at
                        ? new Date(scan.completed_at).toLocaleString()
                        : '-'
                      }
                    </TableCell>
                    <TableCell>
                      <Box display="flex" gap={1}>
                        <Tooltip title="View Details">
                          <IconButton
                            size="small"
                            onClick={() => handleViewScan(scan.id)}
                          >
                            <VisibilityIcon />
                          </IconButton>
                        </Tooltip>
                        {scan.status === 'running' && (
                          <Tooltip title="Cancel Scan">
                            <IconButton
                              size="small"
                              color="error"
                              onClick={() => handleCancelScan(scan.id)}
                            >
                              <CancelIcon />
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

      {/* Create Scan Dialog */}
      <Dialog
        open={createDialogOpen}
        onClose={() => setCreateDialogOpen(false)}
        maxWidth="sm"
        fullWidth
      >
        <DialogTitle>Create New Security Scan</DialogTitle>
        <DialogContent>
          <Grid container spacing={2} sx={{ mt: 1 }}>
            <Grid item xs={12}>
              <TextField
                fullWidth
                label="Scan Name"
                value={newScan.scan_name}
                onChange={(e) =>
                  setNewScan({ ...newScan, scan_name: e.target.value })
                }
                placeholder="e.g., Production Security Scan"
              />
            </Grid>
            <Grid item xs={12}>
              <FormControl fullWidth>
                <InputLabel>Cloud Provider</InputLabel>
                <Select
                  value={newScan.provider}
                  onChange={(e) =>
                    setNewScan({ ...newScan, provider: e.target.value })
                  }
                  label="Cloud Provider"
                >
                  <MenuItem value="gcp">Google Cloud Platform</MenuItem>
                  <MenuItem value="aws">Amazon Web Services</MenuItem>
                  <MenuItem value="databricks">Databricks</MenuItem>
                </Select>
              </FormControl>
            </Grid>
            <Grid item xs={12}>
              <TextField
                fullWidth
                label="Project ID"
                value={newScan.project_id}
                onChange={(e) =>
                  setNewScan({ ...newScan, project_id: e.target.value })
                }
                placeholder="e.g., my-gcp-project or 123456789012"
                helperText="Enter your cloud project ID or account ID"
              />
            </Grid>
          </Grid>
        </DialogContent>
        <DialogActions>
          <Button onClick={() => setCreateDialogOpen(false)}>Cancel</Button>
          <Button
            onClick={handleCreateScan}
            variant="contained"
            disabled={!newScan.scan_name || !newScan.provider || !newScan.project_id}
          >
            Create Scan
          </Button>
        </DialogActions>
      </Dialog>
    </Box>
  );
}

export default ScansPage;
