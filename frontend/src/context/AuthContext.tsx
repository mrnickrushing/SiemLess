import { createContext, useContext } from 'react';

export type SessionScope = 'full' | 'agent' | 'ingest' | 'readonly';

export interface AuthContextValue {
  username: string | null;
  scope: SessionScope;
  authChecked: boolean;
  setUsername: (u: string | null) => void;
  setScope: (s: SessionScope) => void;
}

export const AuthContext = createContext<AuthContextValue>({
  username: null,
  scope: 'full',
  authChecked: false,
  setUsername: () => {},
  setScope: () => {},
});

/** True for the public demo session: the server refuses every change, so hide the controls. */
export function useReadOnly(): boolean {
  return useContext(AuthContext).scope === 'readonly';
}
