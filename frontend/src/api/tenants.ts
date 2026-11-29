import client from './client';

export interface Tenant {
  id: string;
  name: string;
  users: number;
}

export interface TenantList {
  multi_tenant: boolean;
  provider_tenant: string;
  current: string | null;
  provider: boolean;
  tenants: Tenant[];
}

export const listTenants = async (): Promise<TenantList> => (await client.get('/tenants')).data;
export const createTenant = async (id: string, name: string): Promise<Tenant> =>
  (await client.post('/tenants', { id, name })).data;
