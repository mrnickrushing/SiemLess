import client from './client';

export type Viz = 'table' | 'bar' | 'line' | 'number' | 'pie';
export interface Panel { id?: string; title: string; query: string; viz: Viz; width: number; lookback: string }
export interface DashboardDef { id: string; name: string; description: string | null; owner: string; shared: boolean; panels: Panel[] }
export interface PanelData { columns?: string[]; rows?: Record<string, unknown>[]; error?: string }
export interface Schedule {
  id: string; name: string; query: string; mode: 'alert' | 'report'; interval_minutes: number; lookback: string;
  comparator: string; threshold: number; severity: string; recipients: string[]; enabled: boolean;
  last_run_at: string | null; last_result_rows: number | null; last_triggered_at: string | null; last_error: string | null;
}

export const listDashboards = async (): Promise<DashboardDef[]> => (await client.get('/dashboards')).data;
export const dashboardData = async (id: string): Promise<Record<string, PanelData>> =>
  (await client.get(`/dashboards/${id}/data`, { timeout: 120000 })).data;
export const createDashboard = async (body: Omit<DashboardDef, 'id' | 'owner'>) => (await client.post('/dashboards', body)).data;
export const saveDashboard = async (id: string, body: Omit<DashboardDef, 'id' | 'owner'>) => (await client.put(`/dashboards/${id}`, body)).data;
export const listSchedules = async (): Promise<Schedule[]> => (await client.get('/scheduled-searches')).data;
export const createSchedule = async (body: Partial<Schedule>) => (await client.post('/scheduled-searches', body)).data;
export const runSchedule = async (id: string) => (await client.post(`/scheduled-searches/${id}/run`)).data;
export const deleteSchedule = async (id: string) => (await client.delete(`/scheduled-searches/${id}`)).data;
