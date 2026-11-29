import React from 'react';
import { useQuery } from '@tanstack/react-query';
import { Building2 } from 'lucide-react';
import { TENANT_KEY } from '../../api/client';
import { listTenants } from '../../api/tenants';

/**
 * Multi-tenant (MSSP) installs only. Provider staff pick which tenant they work
 * in ("All tenants" sees everything; what they create lands in the default
 * tenant). Customer users see their tenant's name.
 */
const TenantBar: React.FC = () => {
  const { data } = useQuery({ queryKey: ['tenants'], queryFn: listTenants, staleTime: 60000, retry: false });
  if (!data?.multi_tenant) return null;
  const selected = window.localStorage.getItem(TENANT_KEY) || '';
  const isProvider = data.provider;

  const choose = (value: string) => {
    if (value) window.localStorage.setItem(TENANT_KEY, value);
    else window.localStorage.removeItem(TENANT_KEY);
    window.location.reload(); // every cached query belongs to the old tenant
  };

  return (
    <div className="flex items-center gap-2 px-4 lg:px-6 py-1.5 border-b border-cyber-border bg-cyber-card text-xs text-cyber-muted">
      <Building2 className="w-3.5 h-3.5" aria-hidden />
      {isProvider ? (
        <label className="flex items-center gap-2">
          Tenant
          <select
            value={selected}
            onChange={(e) => choose(e.target.value)}
            className="cyber-input py-0.5 text-xs"
            aria-label="Tenant"
          >
            <option value="">All tenants</option>
            {data.tenants.map((t) => (
              <option key={t.id} value={t.id}>{t.name}</option>
            ))}
          </select>
        </label>
      ) : (
        <span>Tenant: <span className="text-cyber-text">{data.tenants[0]?.name ?? data.current}</span></span>
      )}
    </div>
  );
};

export default TenantBar;
