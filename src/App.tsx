import React, { Suspense, lazy, useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertCircle,
  CheckCircle2,
  KeyRound,
  LogOut,
  Menu,
  QrCode,
  ShieldCheck,
  UserCheck,
  X,
} from 'lucide-react';
import type { AuthStatusResponse, CertificateRecord, SessionInfo } from './shared/types';
import { api, ApiError, setMemoryScrapRouteToken, setMemoryToken } from './lib/api';
import { CreateCertificateForm } from './components/CreateCertificateForm';
import { LoginView } from './components/LoginView';
import { PublicVerifyView } from './components/PublicVerifyView';
import { RecentCertificatesPanel } from './components/RecentCertificatesPanel';

const AdminDashboard = lazy(() =>
  import('./components/AdminDashboard').then((m) => ({ default: m.AdminDashboard }))
);
const CertificatePreviewModal = lazy(() =>
  import('./components/CertificatePreviewModal').then((m) => ({
    default: m.CertificatePreviewModal,
  }))
);
const MakerEditCertificateModal = lazy(() =>
  import('./components/MakerEditCertificateModal').then((m) => ({
    default: m.MakerEditCertificateModal,
  }))
);

type AppPage = 'root' | 'verify' | 'login' | 'portal' | 'admin';

interface RouteState {
  page: AppPage;
  certNumber: string;
  token: string;
}

function parseRoute(): RouteState {
  const pathname = window.location.pathname.replace(/\/+$/, '') || '/';
  const params = new URLSearchParams(window.location.search);
  const certNumber = params.get('certificateNumber') || '';
  const token = params.get('token') || '';
  if (pathname === '/verify' || Boolean(certNumber)) {
    return { page: 'verify', certNumber, token };
  }
  if (pathname === '/login') {
    return { page: 'login', certNumber: '', token: '' };
  }
  if (pathname === '/portal') {
    return { page: 'portal', certNumber: '', token: '' };
  }
  if (pathname === '/admin') {
    return { page: 'admin', certNumber: '', token: '' };
  }
  // Root (/) renders the original certificate application front page
  return { page: 'root', certNumber: '', token: '' };
}

const ViewLoadingFallback: React.FC<{ label?: string }> = ({ label = 'Loading workspace...' }) => (
  <div className="w-full min-h-[240px] flex items-center justify-center p-6">
    <div className="text-center">
      <div className="w-9 h-9 rounded-lg bg-[#0B1F3A] text-white font-display font-bold text-xs flex items-center justify-center mx-auto">
        PS
      </div>
      <p className="text-xs text-slate-500 mt-2.5">{label}</p>
    </div>
  </div>
);

export default function App() {
  const [route, setRoute] = useState<RouteState>(parseRoute);
  const [authStatus, setAuthStatus] = useState<AuthStatusResponse | null>(null);
  const [session, setSession] = useState<SessionInfo | null>(null);
  const [scrapRouteAuthorized, setScrapRouteAuthorized] = useState(false);
  const [loadingAuth, setLoadingAuth] = useState(true);
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);

  // Maker workspace state
  const [recentCertificates, setRecentCertificates] = useState<CertificateRecord[]>([]);
  const [loadingRecent, setLoadingRecent] = useState(false);
  const [hasLoadedRecent, setHasLoadedRecent] = useState(false);
  const [makerSyncStatus, setMakerSyncStatus] = useState<'idle' | 'syncing' | 'synced' | 'error'>('idle');
  const [makerLastSyncedAt, setMakerLastSyncedAt] = useState<string | null>(null);
  const [makerSyncError, setMakerSyncError] = useState<string | null>(null);
  const [makerNotice, setMakerNotice] = useState<string | null>(null);
  const [sessionExpiredNotice, setSessionExpiredNotice] = useState<string | null>(null);

  // Modals
  const [previewCert, setPreviewCert] = useState<CertificateRecord | null>(null);
  const [editingCert, setEditingCert] = useState<CertificateRecord | null>(null);
  const [showAdminUnlockModal, setShowAdminUnlockModal] = useState(false);
  const [unlockPassword, setUnlockPassword] = useState('');
  const [unlockError, setUnlockError] = useState<string | null>(null);
  const [unlockBusy, setUnlockBusy] = useState(false);

  const loadAuthStatus = useCallback(async () => {
    setLoadingAuth(true);
    try {
      const status = await api.getAuthStatus();
      setAuthStatus(status);
      setSession(status.session);
      setScrapRouteAuthorized(Boolean(status.session && status.scrapRouteAuthorized));
    } catch {
      setAuthStatus(null);
      setSession(null);
      setScrapRouteAuthorized(false);
    } finally {
      setLoadingAuth(false);
    }
  }, []);

  const inFlightRecentRef = useRef(false);

  const loadRecentForMaker = useCallback(async (opts?: { silent?: boolean }) => {
    if (inFlightRecentRef.current) return;
    inFlightRecentRef.current = true;
    if (!opts?.silent) {
      setLoadingRecent(true);
    }
    setMakerSyncStatus('syncing');
    try {
      const res = await api.getRecentCertificates();
      setRecentCertificates(res.certificates);
      setHasLoadedRecent(true);
      setMakerSyncStatus('synced');
      setMakerLastSyncedAt(new Date().toISOString());
      setMakerSyncError(null);
    } catch (err) {
      // NEVER wipe existing cached records to zero on transient network/DB errors
      setMakerSyncStatus('error');
      const detail = err instanceof ApiError ? ` (${err.message})` : '';
      setMakerSyncError(`SYNC ERROR — EXISTING DATABASE RECORDS HAVE BEEN PRESERVED.${detail}`);
    } finally {
      inFlightRecentRef.current = false;
      if (!opts?.silent) {
        setLoadingRecent(false);
      }
    }
  }, []);

  useEffect(() => {
    void loadAuthStatus();
    const onPopState = () => setRoute(parseRoute());
    window.addEventListener('popstate', onPopState);
    return () => window.removeEventListener('popstate', onPopState);
  }, [loadAuthStatus]);

  useEffect(() => {
    if (session?.role !== 'maker') return;
    void loadRecentForMaker();

    const interval = window.setInterval(() => {
      if (document.visibilityState === 'visible') {
        void loadRecentForMaker({ silent: true });
      }
    }, 30_000);

    const onFocus = () => {
      void loadRecentForMaker({ silent: true });
    };
    window.addEventListener('focus', onFocus);

    return () => {
      window.clearInterval(interval);
      window.removeEventListener('focus', onFocus);
    };
  }, [session, loadRecentForMaker]);

  const navigateToVerify = useCallback((certNumber = '', token = '') => {
    setMobileMenuOpen(false);
    const qs = new URLSearchParams();
    if (certNumber) qs.set('certificateNumber', certNumber);
    if (token) qs.set('token', token);
    const nextUrl = qs.toString() ? `/verify?${qs.toString()}` : '/verify';
    window.history.pushState({}, '', nextUrl);
    setRoute({ page: 'verify', certNumber, token });
  }, []);

  const navigateToLogin = useCallback((replace = false) => {
    setMobileMenuOpen(false);
    if (replace) {
      window.history.replaceState({}, '', '/login');
    } else {
      window.history.pushState({}, '', '/login');
    }
    setRoute({ page: 'login', certNumber: '', token: '' });
  }, []);

  const navigateToPortal = useCallback((replace = false) => {
    setMobileMenuOpen(false);
    if (replace) {
      window.history.replaceState({}, '', '/portal');
    } else {
      window.history.pushState({}, '', '/portal');
    }
    setRoute({ page: 'portal', certNumber: '', token: '' });
  }, []);

  const navigateToAdmin = useCallback((replace = false) => {
    setMobileMenuOpen(false);
    if (replace) {
      window.history.replaceState({}, '', '/admin');
    } else {
      window.history.pushState({}, '', '/admin');
    }
    setRoute({ page: 'admin', certNumber: '', token: '' });
  }, []);

  // Keep authenticated staff routes strictly role-aligned
  useEffect(() => {
    if (loadingAuth || !session) return;
    if (route.page === 'root' || route.page === 'login') {
      if (session.role === 'main_admin') {
        navigateToAdmin(true);
      } else {
        navigateToPortal(true);
      }
    } else if (route.page === 'admin' && session.role !== 'main_admin') {
      setMakerNotice(
        'Main Core Admin access requires separate unlock. You remain in the Certificate Maker portal.'
      );
      navigateToPortal(true);
    } else if (route.page === 'portal' && session.role === 'main_admin') {
      navigateToAdmin(true);
    }
  }, [loadingAuth, session, route.page, navigateToAdmin, navigateToPortal]);

  const handleSessionExpired = useCallback(() => {
    setMobileMenuOpen(false);
    setMemoryToken(null);
    setMemoryScrapRouteToken(null);
    setSession(null);
    setScrapRouteAuthorized(false);
    setRecentCertificates([]);
    setHasLoadedRecent(false);
    setMakerSyncStatus('idle');
    setMakerLastSyncedAt(null);
    setMakerSyncError(null);
    setSessionExpiredNotice('Your session expired or was invalidated. Please sign in again.');
    void loadAuthStatus();
  }, [loadAuthStatus]);

  const handleLogout = useCallback(async () => {
    setMobileMenuOpen(false);
    await api.logout();
    setSession(null);
    setScrapRouteAuthorized(false);
    setRecentCertificates([]);
    setHasLoadedRecent(false);
    setMakerSyncStatus('idle');
    setMakerLastSyncedAt(null);
    setMakerSyncError(null);
    setSessionExpiredNotice(null);
    navigateToLogin();
    await loadAuthStatus();
  }, [loadAuthStatus, navigateToLogin]);

  const handleMakerDelete = useCallback(
    async (cert: CertificateRecord) => {
      await api.deleteCertificateMaker(cert.id);
      setPreviewCert((prev) => (prev?.id === cert.id ? null : prev));
      setEditingCert((prev) => (prev?.id === cert.id ? null : prev));
      setMakerNotice(
        `Certificate ${cert.certificateNumber} has been archived from active records. Its full record remains preserved in Supabase PostgreSQL for Main Core Admin restoration and its certificate number remains permanently reserved.`
      );
      await loadRecentForMaker();
    },
    [loadRecentForMaker]
  );

  const handleQuickAdminUnlock = async (e: React.FormEvent) => {
    e.preventDefault();
    setUnlockError(null);
    setUnlockBusy(true);
    try {
      const adminSession = await api.unlockMainAdmin(unlockPassword);
      setMemoryScrapRouteToken(null);
      setScrapRouteAuthorized(false);
      setSession(adminSession);
      setShowAdminUnlockModal(false);
      setMobileMenuOpen(false);
      setUnlockPassword('');
      navigateToAdmin();
    } catch (err) {
      setUnlockError(err instanceof ApiError ? err.message : 'Main Core Admin unlock failed.');
    } finally {
      setUnlockBusy(false);
    }
  };

  const pdfBranding = useMemo(
    () => ({
      customDomain: authStatus?.publicDomain,
      authorizedSignatory: authStatus?.authorizedSignatory,
      signatoryDesignation: authStatus?.signatoryDesignation,
    }),
    [
      authStatus?.publicDomain,
      authStatus?.authorizedSignatory,
      authStatus?.signatoryDesignation,
    ]
  );

  const handleOpenPreview = useCallback((cert: CertificateRecord) => setPreviewCert(cert), []);
  const handleOpenEdit = useCallback((cert: CertificateRecord) => setEditingCert(cert), []);
  const handleOpenCertVerify = useCallback(
    (cert: CertificateRecord) => navigateToVerify(cert.certificateNumber, cert.qrToken),
    [navigateToVerify]
  );
  const handleMakerCreated = useCallback(() => {
    setMakerNotice(null);
    void loadRecentForMaker();
  }, [loadRecentForMaker]);
  const handleRetryRecentSync = useCallback(() => {
    void loadRecentForMaker();
  }, [loadRecentForMaker]);

  // Public Certificate Verification (/verify): ALWAYS renders Verify Certificate ONLY.
  // Never exposes Login Portal, Maker Login, Admin Login, dashboard, or database details.
  if (route.page === 'verify') {
    return (
      <PublicVerifyView
        initialCertNumber={route.certNumber}
        initialToken={route.token}
      />
    );
  }

  if (loadingAuth) {
    return (
      <div className="min-h-screen w-full max-w-full bg-slate-50 flex items-center justify-center p-6">
        <div className="text-center">
          <div className="w-10 h-10 rounded-lg bg-[#0B1F3A] text-white font-display font-bold text-sm flex items-center justify-center mx-auto">
            PS
          </div>
          <p className="text-sm text-slate-600 mt-3">Loading Parivahan Scrappers...</p>
        </div>
      </div>
    );
  }

  if (!authStatus) {
    return (
      <div className="min-h-screen w-full max-w-full bg-slate-50 flex items-center justify-center p-6">
        <div className="max-w-sm w-full bg-white border border-slate-200 rounded-xl p-6 text-center shadow-xs space-y-3">
          <div className="w-10 h-10 rounded-lg bg-[#0B1F3A] text-white font-display font-bold text-sm flex items-center justify-center mx-auto">
            PS
          </div>
          <h2 className="font-display text-base font-bold text-[#0B1F3A]">
            Unable to Reach Staff Portal
          </h2>
          <p className="text-xs text-slate-600 leading-relaxed">
            Could not verify authentication status. Please check your connection and retry.
          </p>
          <button
            type="button"
            onClick={() => void loadAuthStatus()}
            className="w-full py-2.5 px-4 rounded-lg bg-[#0B1F3A] hover:bg-[#132f57] text-white text-sm font-semibold cursor-pointer"
          >
            Retry Connection
          </button>
        </div>
      </div>
    );
  }

  // Original Certificate Application Front Page & Staff Login Gate (/, /login, /portal, /admin)
  if (!session) {
    const initialTab = route.page === 'admin' ? 'admin' : 'maker';
    return (
      <LoginView
        key={initialTab}
        authStatus={authStatus}
        initialTab={initialTab}
        initialNotice={sessionExpiredNotice}
        onAuthenticated={(newSession) => {
          setSessionExpiredNotice(null);
          setMemoryScrapRouteToken(null);
          setScrapRouteAuthorized(false);
          setSession(newSession);
          if (newSession.role === 'main_admin') {
            navigateToAdmin();
          } else {
            navigateToPortal();
          }
        }}
        onBootstrapComplete={loadAuthStatus}
        onOpenPublicVerify={() => navigateToVerify()}
      />
    );
  }

  return (
    <div className="min-h-screen w-full max-w-full bg-slate-50 flex flex-col">
      {/* Authenticated Top Bar — Full desktop 3-zone header on md+, clean collapsible mobile menu on <md */}
      <header className="w-full max-w-full bg-[#0B1F3A] text-white border-b border-white/10 sticky top-0 z-30">
        <div className="max-w-7xl mx-auto px-3.5 sm:px-6 py-3 sm:py-3.5 flex items-center justify-between gap-3">
          {/* Zone 1: Brand Wordmark */}
          <div className="flex items-center gap-2.5 sm:gap-3 min-w-0">
            <div className="w-8 h-8 rounded-lg bg-[#059669] text-white flex items-center justify-center font-display font-bold text-xs shrink-0">
              PS
            </div>
            <div className="min-w-0">
              <span className="block font-display font-bold text-sm sm:text-lg tracking-tight truncate">
                Parivahan Scrappers
              </span>
              <span className="md:hidden block text-[11px] text-emerald-300/90 leading-none mt-0.5 truncate">
                {session.role === 'main_admin' ? 'Main Core Admin' : 'Certificate Maker'}
              </span>
            </div>
          </div>

          {/* Zone 2: Active Role Context (Desktop md+) */}
          <div className="hidden md:flex items-center gap-5 text-xs text-slate-300 min-w-0">
            <span className="inline-flex items-center gap-1.5 font-semibold text-white whitespace-nowrap">
              {session.role === 'main_admin' ? (
                <ShieldCheck className="w-4 h-4 text-emerald-400" />
              ) : (
                <UserCheck className="w-4 h-4 text-emerald-400" />
              )}
              {session.role === 'main_admin' ? 'Main Core Admin' : 'Certificate Maker'}
            </span>
            <span className="text-slate-500">·</span>
            <span className="truncate max-w-[180px]">{session.username}</span>
            <span className="text-slate-500">·</span>
            <button
              type="button"
              onClick={() => navigateToVerify()}
              className="inline-flex items-center gap-1.5 hover:text-white transition-colors whitespace-nowrap cursor-pointer"
            >
              <QrCode className="w-3.5 h-3.5 text-emerald-400" />
              Public Verification
            </button>
          </div>

          {/* Zone 3: Desktop Primary Actions (md+) */}
          <div className="hidden md:flex items-center gap-2.5 shrink-0">
            {session.role === 'maker' && (
              <button
                type="button"
                onClick={() => {
                  setUnlockError(null);
                  setShowAdminUnlockModal(true);
                }}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-white/10 hover:bg-white/15 border border-white/15 text-xs font-semibold text-white transition-colors whitespace-nowrap shrink-0 cursor-pointer"
              >
                <KeyRound className="w-3.5 h-3.5 text-emerald-300" />
                Main Core Admin
              </button>
            )}
            <button
              type="button"
              onClick={() => void handleLogout()}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-white/10 hover:bg-red-600/80 text-xs font-semibold text-white transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              <LogOut className="w-3.5 h-3.5" />
              Sign Out
            </button>
          </div>

          {/* Mobile Menu Toggle (< md) */}
          <div className="flex md:hidden items-center gap-1.5 shrink-0">
            <button
              type="button"
              onClick={() => setMobileMenuOpen((prev) => !prev)}
              aria-expanded={mobileMenuOpen}
              aria-label={mobileMenuOpen ? 'Close navigation menu' : 'Open navigation menu'}
              className="inline-flex items-center justify-center gap-1.5 min-h-[40px] min-w-[40px] px-2.5 py-2 rounded-lg bg-white/10 hover:bg-white/15 border border-white/15 text-xs font-semibold text-white transition-colors cursor-pointer"
            >
              {mobileMenuOpen ? <X className="w-4 h-4" /> : <Menu className="w-4 h-4" />}
              <span>{mobileMenuOpen ? 'Close' : 'Menu'}</span>
            </button>
          </div>
        </div>

        {/* Collapsible Mobile Navigation Drawer (< md) */}
        {mobileMenuOpen && (
          <div className="md:hidden border-t border-white/10 bg-[#091930] px-4 py-3.5 space-y-3">
            <div className="flex items-center justify-between gap-2 text-xs text-slate-300 pb-2.5 border-b border-white/10">
              <span className="inline-flex items-center gap-1.5 font-semibold text-white min-w-0 truncate">
                {session.role === 'main_admin' ? (
                  <ShieldCheck className="w-4 h-4 text-emerald-400 shrink-0" />
                ) : (
                  <UserCheck className="w-4 h-4 text-emerald-400 shrink-0" />
                )}
                <span className="truncate">
                  {session.role === 'main_admin' ? 'Main Core Admin' : 'Certificate Maker'}
                </span>
              </span>
              <span className="font-mono text-[11px] text-slate-300 truncate max-w-[140px]">
                {session.username}
              </span>
            </div>

            <div className="grid grid-cols-1 gap-2">
              <button
                type="button"
                onClick={() => navigateToVerify()}
                className="w-full flex items-center justify-center gap-2 px-3.5 py-2.5 rounded-lg bg-white/10 hover:bg-white/15 border border-white/10 text-xs font-semibold text-white transition-colors cursor-pointer"
              >
                <QrCode className="w-4 h-4 text-emerald-400 shrink-0" />
                Public QR Verification
              </button>

              {session.role === 'maker' && (
                <button
                  type="button"
                  onClick={() => {
                    setMobileMenuOpen(false);
                    setUnlockError(null);
                    setShowAdminUnlockModal(true);
                  }}
                  className="w-full flex items-center justify-center gap-2 px-3.5 py-2.5 rounded-lg bg-emerald-600/20 hover:bg-emerald-600/30 border border-emerald-400/30 text-xs font-semibold text-white transition-colors cursor-pointer"
                >
                  <KeyRound className="w-4 h-4 text-emerald-300 shrink-0" />
                  Unlock Main Core Admin
                </button>
              )}

              <button
                type="button"
                onClick={() => void handleLogout()}
                className="w-full flex items-center justify-center gap-2 px-3.5 py-2.5 rounded-lg bg-red-600/20 hover:bg-red-600/40 border border-red-400/30 text-xs font-semibold text-red-100 transition-colors cursor-pointer"
              >
                <LogOut className="w-4 h-4 shrink-0" />
                Sign Out
              </button>
            </div>
          </div>
        )}
      </header>

      {/* Main Role-Segregated Workspace */}
      <main className="flex-1 w-full max-w-full min-w-0">
        {session.role === 'maker' ? (
          <div className="max-w-6xl w-full mx-auto px-3 sm:px-6 py-5 sm:py-8 space-y-6 sm:space-y-8">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 min-w-0">
              <div className="min-w-0">
                <h1 className="font-display text-xl sm:text-2xl font-bold text-[#0B1F3A] wrap-safe">
                  Certificate Maker Workspace
                </h1>
                <p className="text-xs sm:text-sm text-slate-600 mt-0.5 leading-relaxed">
                  Role: Certificate Maker · Authorized for new certificate issuance and managing the
                  latest five records.
                </p>
              </div>
            </div>

            {makerNotice && (
              <div className="p-3.5 rounded-lg bg-emerald-50 border border-emerald-200 text-emerald-900 text-xs sm:text-sm flex items-start justify-between gap-3">
                <div className="flex items-start gap-2 min-w-0">
                  <CheckCircle2 className="w-4 h-4 text-[#059669] shrink-0 mt-0.5" />
                  <span className="wrap-safe">{makerNotice}</span>
                </div>
                <button
                  type="button"
                  onClick={() => setMakerNotice(null)}
                  className="p-1.5 rounded-md text-emerald-700 hover:bg-emerald-100 cursor-pointer shrink-0"
                  aria-label="Dismiss notice"
                >
                  <X className="w-4 h-4" />
                </button>
              </div>
            )}

            <CreateCertificateForm
              onCertificateCreated={handleMakerCreated}
              onPreviewCertificate={handleOpenPreview}
              onSessionExpired={handleSessionExpired}
              initialScrapRouteAuthorized={scrapRouteAuthorized}
              onScrapRouteAuthChange={setScrapRouteAuthorized}
              scrapRoutePinConfigured={authStatus.scrapRoutePinConfigured}
              scrapRoutePinStatus={authStatus.scrapRoutePinStatus}
              pdfBranding={pdfBranding}
            />

            <RecentCertificatesPanel
              certificates={recentCertificates}
              loading={loadingRecent}
              hasLoadedOnce={hasLoadedRecent}
              syncStatus={makerSyncStatus}
              lastSyncedAt={makerLastSyncedAt}
              syncError={makerSyncError}
              onRetrySync={handleRetryRecentSync}
              onPreview={handleOpenPreview}
              onEdit={handleOpenEdit}
              onDelete={handleMakerDelete}
              onOpenVerify={handleOpenCertVerify}
              pdfBranding={pdfBranding}
            />
          </div>
        ) : (
          <Suspense fallback={<ViewLoadingFallback label="Loading Main Core Admin Console..." />}>
            <AdminDashboard
              session={session}
              onSessionUpdated={setSession}
              onPreviewCertificate={handleOpenPreview}
              onOpenPublicVerify={handleOpenCertVerify}
              initialScrapRouteAuthorized={scrapRouteAuthorized}
              onScrapRouteAuthChange={setScrapRouteAuthorized}
              scrapRoutePinConfigured={authStatus.scrapRoutePinConfigured}
              scrapRoutePinStatus={authStatus.scrapRoutePinStatus}
              pdfBranding={pdfBranding}
            />
          </Suspense>
        )}
      </main>

      {/* Institutional Certificate Preview Modal (Lazy-loaded on demand) */}
      {previewCert && (
        <Suspense fallback={null}>
          <CertificatePreviewModal
            certificate={previewCert}
            onClose={() => setPreviewCert(null)}
            onOpenPublicVerify={(cert) => {
              setPreviewCert(null);
              navigateToVerify(cert.certificateNumber, cert.qrToken);
            }}
            pdfBranding={pdfBranding}
          />
        </Suspense>
      )}

      {/* Streamlined Maker Certificate Edit Modal (Lazy-loaded on demand) */}
      {editingCert && (
        <Suspense fallback={null}>
          <MakerEditCertificateModal
            key={editingCert.id}
            certificate={editingCert}
            onClose={() => setEditingCert(null)}
            onSaved={(updated) => {
              setEditingCert(null);
              setPreviewCert(updated);
              setMakerNotice(
                `Certificate ${updated.certificateNumber} updated to v${updated.version}. SHA-256 integrity hash, QR verification token, preview, and PDF have been refreshed.`
              );
              void loadRecentForMaker();
            }}
          />
        </Suspense>
      )}

      {/* Separate Main Core Admin Unlock Modal (accessible from Maker view) */}
      {showAdminUnlockModal && (
        <div
          className="fixed inset-0 z-50 bg-slate-900/60 flex items-center justify-center p-3 sm:p-4 overflow-y-auto"
          role="dialog"
          aria-modal="true"
        >
          <div className="bg-white rounded-xl border border-slate-200 w-full max-w-md max-h-[92vh] overflow-y-auto shadow-xl">
            <div className="px-4 sm:px-6 py-3.5 sm:py-4 bg-[#0B1F3A] text-white flex items-center justify-between gap-2">
              <div className="flex items-center gap-2 min-w-0">
                <ShieldCheck className="w-5 h-5 text-emerald-400 shrink-0" />
                <h3 className="font-display font-bold text-sm sm:text-base truncate">
                  Main Core Admin Unlock
                </h3>
              </div>
              <button
                type="button"
                onClick={() => setShowAdminUnlockModal(false)}
                aria-label="Close Main Core Admin unlock modal"
                className="p-1.5 rounded-md text-slate-300 hover:bg-white/10 cursor-pointer shrink-0"
              >
                <X className="w-4 h-4" />
              </button>
            </div>
            <form onSubmit={handleQuickAdminUnlock} className="p-4 sm:p-6 space-y-4">
              <p className="text-xs text-slate-600 leading-relaxed">
                Enter the separate Main Core Admin password to access the full certificate registry,
                statistics, protected edit/cancel/delete controls, audit logs, backups, and settings.
              </p>
              {unlockError && (
                <div className="p-3 rounded-lg bg-red-50 border border-red-200 text-red-800 text-xs flex items-start gap-2">
                  <AlertCircle className="w-4 h-4 shrink-0 text-red-600 mt-0.5" />
                  <span className="wrap-safe">{unlockError}</span>
                </div>
              )}
              <div>
                <label className="block text-xs font-medium text-slate-700 mb-1.5">
                  Main Core Admin Password
                </label>
                <input
                  type="password"
                  required
                  autoFocus
                  autoCapitalize="none"
                  autoCorrect="off"
                  spellCheck={false}
                  value={unlockPassword}
                  onChange={(e) => setUnlockPassword(e.target.value)}
                  placeholder="Enter Main Core Admin password"
                  className="w-full px-3.5 py-2.5 rounded-lg border border-slate-300 text-sm focus:outline-none focus:ring-2 focus:ring-[#059669]"
                />
              </div>
              <div className="flex flex-col-reverse sm:flex-row sm:justify-end gap-2 pt-2">
                <button
                  type="button"
                  onClick={() => setShowAdminUnlockModal(false)}
                  className="w-full sm:w-auto px-4 py-2.5 sm:py-2 rounded-lg border border-slate-300 text-sm font-medium text-slate-700 cursor-pointer"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={unlockBusy}
                  className="w-full sm:w-auto px-5 py-2.5 sm:py-2 rounded-lg bg-[#059669] hover:bg-[#047857] text-white text-sm font-semibold cursor-pointer disabled:opacity-50"
                >
                  {unlockBusy ? 'Verifying...' : 'Unlock Console'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}

