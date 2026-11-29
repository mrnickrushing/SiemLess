import React, { useState, useCallback } from 'react';
import { Menu, Shield, Sun, Moon } from 'lucide-react';
import Sidebar from './Sidebar';
import DemoBanner from './DemoBanner';
import TenantBar from './TenantBar';
import KeyboardShortcutsModal from '../shared/KeyboardShortcutsModal';
import { useKeyboardShortcuts } from '../../hooks/useKeyboardShortcuts';
import { useTheme } from '../../context/ThemeContext';
import { CopilotProvider } from '../../context/CopilotContext';
import CopilotPanel from '../copilot/CopilotPanel';

interface LayoutProps {
  children: React.ReactNode;
}

const Layout: React.FC<LayoutProps> = ({ children }) => {
  const [sidebarOpen, setSidebarOpen] = useState(false);
  const [shortcutsOpen, setShortcutsOpen] = useState(false);
  const { theme, toggleTheme } = useTheme();

  const openHelp = useCallback(() => setShortcutsOpen(true), []);
  const closeHelp = useCallback(() => setShortcutsOpen(false), []);

  useKeyboardShortcuts({
    onHelp: openHelp,
    onEscape: closeHelp,
  });

  return (
    <CopilotProvider>
    <div className="flex min-h-screen bg-cyber-bg">
      {/* Mobile backdrop */}
      {sidebarOpen && (
        <div
          className="fixed inset-0 bg-black/60 z-40 lg:hidden"
          onClick={() => setSidebarOpen(false)}
        />
      )}

      {/* Sidebar — drawer on mobile, static on desktop */}
      <div
        className={`
          fixed inset-y-0 left-0 z-50 transition-transform duration-300 ease-in-out
          lg:relative lg:translate-x-0 lg:z-auto
          ${sidebarOpen ? 'translate-x-0' : '-translate-x-full'}
        `}
      >
        <Sidebar onClose={() => setSidebarOpen(false)} onHelpOpen={openHelp} />
      </div>

      {/* Main content area */}
      <main className="flex-1 min-w-0 overflow-auto flex flex-col">
        {/* Mobile top bar */}
        <div className="lg:hidden sticky top-0 z-30 flex items-center gap-3 px-4 py-3 bg-cyber-card border-b border-cyber-border">
          <button
            onClick={() => setSidebarOpen(true)}
            className="p-1 text-cyber-muted hover:text-cyber-text transition-colors"
            aria-label="Open menu"
          >
            <Menu className="w-5 h-5" />
          </button>
          <div className="w-7 h-7 rounded-lg bg-cyber-accent/10 border border-cyber-accent/30 flex items-center justify-center">
            <Shield className="w-4 h-4 text-cyber-accent" />
          </div>
          <span className="text-sm font-bold text-cyber-text tracking-tight">SiemLess</span>
          <button
            onClick={toggleTheme}
            className="ml-auto p-1.5 rounded-md text-cyber-muted hover:text-cyber-text hover:bg-cyber-border/40 transition-colors"
            aria-label={theme === 'dark' ? 'Switch to light mode' : 'Switch to dark mode'}
          >
            {theme === 'dark' ? <Sun className="w-4 h-4" /> : <Moon className="w-4 h-4" />}
          </button>
        </div>

        <DemoBanner />
        <TenantBar />
        <div className="flex-1 p-4 lg:p-6">
          {children}
        </div>
      </main>

      {/* Keyboard shortcuts modal */}
      <KeyboardShortcutsModal open={shortcutsOpen} onClose={closeHelp} />

      {/* AI copilot: slide-over, Ctrl/Cmd+J */}
      <CopilotPanel />
    </div>
    </CopilotProvider>
  );
};

export default Layout;
