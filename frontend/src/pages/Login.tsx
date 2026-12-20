import { useState, useEffect } from 'react';
import { useNavigate } from 'react-router-dom';
import { ShieldCheck, Eye, EyeOff, LogIn, PlayCircle } from 'lucide-react';
import { login, getSSOProviders, initiateSSOLogin, MfaRequiredError, type SSOProvider } from '../api/auth';
import { checkBackendHealth } from '../api/stats';
import { demoLogin, getDemoStatus, type DemoStatus } from '../api/demo';
import type { SessionScope } from '../context/AuthContext';

interface Props {
  onSuccess?: (username: string, scope: SessionScope) => void;
}

/**
 * Render the login page UI and manage username/password and SSO sign-in flows.
 *
 * The component displays backend health, a username/password form with password visibility toggle,
 * and an optional list of SSO provider buttons when available.
 *
 * @param onSuccess - Optional callback invoked after a successful username/password login with the authenticated username
 * @returns The rendered login page element
 */
export default function Login({ onSuccess }: Props) {
  const navigate = useNavigate();
  const [username, setUsername] = useState('admin');
  const [organization, setOrganization] = useState('');
  const [password, setPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [otp, setOtp] = useState('');
  const [needOtp, setNeedOtp] = useState(false);
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(false);
  const [backendOk, setBackendOk] = useState<boolean | null>(null);
  const [ssoProviders, setSsoProviders] = useState<SSOProvider[]>([]);
  const [demo, setDemo] = useState<DemoStatus>({ enabled: false });
  const [demoLoading, setDemoLoading] = useState(false);

  useEffect(() => {
    checkBackendHealth().then(setBackendOk);
    getSSOProviders().then(setSsoProviders);
    getDemoStatus().then(setDemo);
  }, []);

  const handleDemo = async () => {
    setError('');
    setDemoLoading(true);
    try {
      const user = await demoLogin();
      onSuccess?.(user, 'readonly');
      navigate('/');
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : 'Could not start the demo');
    } finally {
      setDemoLoading(false);
    }
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    setLoading(true);
    try {
      const user = await login(username, password, needOtp ? otp : undefined, organization);
      onSuccess?.(user, 'full');
      navigate('/');
    } catch (err: unknown) {
      if (err instanceof MfaRequiredError) {
        setNeedOtp(true);
        setOtp('');
      }
      setError(err instanceof Error ? err.message : 'Login failed');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="min-h-screen bg-cyber-bg flex items-center justify-center px-4">
      <div className="w-full max-w-md">
        <div className="text-center mb-8">
          <div className="flex items-center justify-center gap-3 mb-3">
            <ShieldCheck className="text-[#2dd4aa]" size={40} />
            <span className="text-3xl font-bold text-white tracking-wide">SiemLess</span>
          </div>
          <p className="text-gray-400 text-sm mb-3">Security Information &amp; Event Management</p>
          {/* Backend status indicator */}
          <div className="flex items-center justify-center gap-1.5">
            <span
              className={`w-2 h-2 rounded-full ${
                backendOk === null
                  ? 'bg-yellow-400 animate-pulse'
                  : backendOk
                  ? 'bg-[#2dd4aa]'
                  : 'bg-red-500'
              }`}
            />
            <span className="text-xs text-gray-500">
              {backendOk === null ? 'Connecting…' : backendOk ? 'Backend reachable' : 'Backend unreachable'}
            </span>
          </div>
        </div>

        {demo.enabled && (
          <div className="mb-5 bg-[#2dd4aa]/10 border border-[#2dd4aa]/40 rounded-xl p-6 shadow-2xl">
            <h2 className="text-white text-lg font-semibold">Explore the live demo</h2>
            <p className="text-gray-300 text-sm mt-1.5 leading-relaxed">
              Watch an intrusion unfold across Okta, AWS CloudTrail and Kubernetes audit logs:
              detections fire, a case groups the alerts and the AI triage agent drafts a summary
              and proposes containment for a human to approve.
            </p>
            <button
              onClick={handleDemo}
              disabled={demoLoading}
              className="mt-4 w-full flex items-center justify-center gap-2 bg-[#2dd4aa] hover:bg-cyber-accent-dim disabled:opacity-50 text-black font-semibold py-2.5 rounded-lg transition-colors text-sm"
            >
              <PlayCircle size={18} />
              {demoLoading ? 'Opening the demo…' : 'Explore the demo'}
            </button>
            <p className="text-gray-500 text-xs mt-2 text-center">
              Read-only · no sign-up · data resets every {demo.replay_interval_minutes ?? 10} minutes
            </p>
          </div>
        )}

        <div className="bg-cyber-card border border-gray-800 rounded-xl p-8 shadow-2xl">
          <h2 className="text-white text-xl font-semibold mb-6">{demo.enabled ? 'Analyst sign in' : 'Sign in'}</h2>

          {error && (
            <div className="mb-4 px-4 py-3 bg-red-900/30 border border-red-700 rounded-lg text-red-400 text-sm">
              {error}
            </div>
          )}

          <form onSubmit={handleSubmit} className="space-y-5">
            <div>
              <label htmlFor="username" className="block text-gray-400 text-sm mb-1.5">Username</label>
              <input
                id="username"
                type="text"
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                required
                autoComplete="username"
                className="w-full bg-cyber-bg border border-gray-700 rounded-lg px-4 py-2.5 text-white text-sm focus:outline-hidden focus:border-[#2dd4aa] transition-colors"
              />
            </div>

            <div>
              <label htmlFor="organization" className="block text-gray-400 text-sm mb-1.5">Organization <span className="text-gray-600">(if needed)</span></label>
              <input
                id="organization"
                type="text"
                value={organization}
                onChange={(e) => setOrganization(e.target.value)}
                autoComplete="organization"
                placeholder="Organization slug"
                className="w-full bg-cyber-bg border border-gray-700 rounded-lg px-4 py-2.5 text-white text-sm focus:outline-hidden focus:border-[#2dd4aa] transition-colors"
              />
              <p className="mt-1 text-xs text-gray-500">Only required when the same username exists in more than one organization.</p>
            </div>

            <div>
              <label htmlFor="password" className="block text-gray-400 text-sm mb-1.5">Password</label>
              <div className="relative">
                <input
                  id="password"
                  type={showPassword ? 'text' : 'password'}
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  required
                  autoComplete="current-password"
                  className="w-full bg-cyber-bg border border-gray-700 rounded-lg px-4 py-2.5 pr-10 text-white text-sm focus:outline-hidden focus:border-[#2dd4aa] transition-colors"
                />
                <button
                  type="button"
                  onClick={() => setShowPassword(!showPassword)}
                  aria-label={showPassword ? 'Hide password' : 'Show password'}
                  className="absolute right-3 top-1/2 -translate-y-1/2 text-gray-500 hover:text-gray-300"
                >
                  {showPassword ? <EyeOff size={16} /> : <Eye size={16} />}
                </button>
              </div>
            </div>

            {needOtp && (
              <div>
                <label htmlFor="otp" className="block text-gray-400 text-sm mb-1.5">Authentication code</label>
                <input
                  id="otp"
                  value={otp}
                  onChange={(e) => setOtp(e.target.value)}
                  required
                  autoFocus
                  inputMode="text"
                  autoComplete="one-time-code"
                  placeholder="123456 or a recovery code"
                  className="w-full bg-cyber-bg border border-gray-700 rounded-lg px-4 py-2.5 text-white text-sm font-mono tracking-widest focus:outline-hidden focus:border-[#2dd4aa] transition-colors"
                />
              </div>
            )}

            <button
              type="submit"
              disabled={loading}
              className="w-full bg-[#2dd4aa] hover:bg-cyber-accent-dim disabled:opacity-50 disabled:cursor-not-allowed text-black font-semibold py-2.5 rounded-lg transition-colors text-sm"
            >
              {loading ? 'Signing in…' : 'Sign in'}
            </button>
          </form>

          {ssoProviders.length > 0 && (
            <div className="mt-6">
              <div className="relative">
                <div className="absolute inset-0 flex items-center">
                  <div className="w-full border-t border-gray-700" />
                </div>
                <div className="relative flex justify-center text-xs">
                  <span className="bg-cyber-card px-2 text-gray-500">Or sign in with</span>
                </div>
              </div>
              <div className="mt-4 space-y-2">
                {ssoProviders.map((provider) => (
                  <button
                    key={provider.provider_name}
                    onClick={() => initiateSSOLogin(provider.provider_name)}
                    className="w-full flex items-center justify-center gap-2 bg-cyber-bg border border-gray-700 hover:border-[#2dd4aa]/50 text-white py-2.5 rounded-lg text-sm font-medium transition-colors"
                  >
                    <LogIn size={16} className="text-[#2dd4aa]" />
                    Sign in with {provider.provider_name}
                  </button>
                ))}
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
