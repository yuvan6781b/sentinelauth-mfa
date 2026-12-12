import { AuthProvider, useAuth } from './context/AuthContext';
import { ThemeProvider } from './context/ThemeContext';
import { AuthPortal } from './components/auth/AuthPortal';
import { SecurityConsole } from './components/dashboard/SecurityConsole';
import { OfflineIndicator } from './components/ui/OfflineIndicator';

function AppShell() {
  const { isAuthenticated } = useAuth();
  return (
    <>
      <OfflineIndicator />
      {isAuthenticated ? <SecurityConsole /> : <AuthPortal />}
    </>
  );
}

export default function App() {
  return (
    <ThemeProvider>
      <AuthProvider>
        <AppShell />
      </AuthProvider>
    </ThemeProvider>
  );
}
