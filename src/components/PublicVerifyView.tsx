import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertTriangle,
  ArrowLeft,
  Check,
  ExternalLink,
  KeyRound,
  QrCode,
  Search,
  ShieldAlert,
  ShieldCheck,
  X,
} from 'lucide-react';
import type { PublicVerificationResult } from '../shared/types';
import { api } from '../lib/api';
import { generateQrDataUrl } from '../lib/pdfGenerator';

interface PublicVerifyViewProps {
  initialCertNumber?: string;
  initialToken?: string;
  onBackToPortal: () => void;
}

export const PublicVerifyView: React.FC<PublicVerifyViewProps> = ({
  initialCertNumber = '',
  initialToken = '',
  onBackToPortal,
}) => {
  const [certInput, setCertInput] = useState(initialCertNumber);
  const [tokenInput] = useState(initialToken);
  const [loading, setLoading] = useState(false);
  const [result, setResult] = useState<PublicVerificationResult | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [qrDataUrl, setQrDataUrl] = useState<string>('');
  const [showFullHash, setShowFullHash] = useState(false);
  const requestSeqRef = useRef(0);
  const abortControllerRef = useRef<AbortController | null>(null);

  const runVerification = async (certNumber: string, token?: string) => {
    const trimmed = certNumber.trim();
    if (!trimmed) return;
    const requestId = ++requestSeqRef.current;
    abortControllerRef.current?.abort();
    const controller = new AbortController();
    abortControllerRef.current = controller;

    // Immediately clear previous customer's result & QR before starting a new lookup
    setLoading(true);
    setError(null);
    setResult(null);
    setQrDataUrl('');
    setShowFullHash(false);
    try {
      const data = await api.verifyPublicCertificate(trimmed, token, {
        signal: controller.signal,
      });
      if (requestId !== requestSeqRef.current || controller.signal.aborted) return;
      if (
        data.found &&
        data.certificateNumber &&
        data.certificateNumber.trim().toUpperCase() !== trimmed.toUpperCase()
      ) {
        setError('Verification response mismatch detected. Previous result cleared — please retry.');
        setResult(null);
        setQrDataUrl('');
        return;
      }
      setResult(data);
    } catch (err) {
      if (requestId !== requestSeqRef.current || controller.signal.aborted) return;
      if (err instanceof Error && err.name === 'AbortError') return;
      setResult(null);
      setQrDataUrl('');
      setError('Unable to reach the verification service. Please try again.');
    } finally {
      if (requestId === requestSeqRef.current) {
        setLoading(false);
      }
    }
  };

  useEffect(() => {
    if (initialCertNumber.trim()) {
      void runVerification(initialCertNumber, initialToken);
    }
    return () => {
      abortControllerRef.current?.abort();
    };
  }, [initialCertNumber, initialToken]);

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    void runVerification(
      certInput,
      certInput.trim().toUpperCase() === initialCertNumber.trim().toUpperCase()
        ? tokenInput
        : undefined
    );
  };

  // Strictly verified ONLY when backend confirms record exists, status is ACTIVE,
  // SHA-256 canonical digest matches, database is reachable, and token (if supplied) matches.
  const isStrictlyVerified = Boolean(
    result &&
      result.found &&
      result.verified &&
      result.integrityMatch &&
      result.status === 'ACTIVE' &&
      result.tokenMatch !== false &&
      !result.unavailable
  );

  const canonicalVerifyUrl = useMemo(() => {
    if (!result?.found || !result.certificateNumber) return '';
    const origin = typeof window !== 'undefined' ? window.location.origin : '';
    const qs = new URLSearchParams({ certificateNumber: result.certificateNumber });
    if (
      tokenInput &&
      result.tokenMatch === true &&
      result.certificateNumber.toUpperCase() === initialCertNumber.trim().toUpperCase()
    ) {
      qs.set('token', tokenInput);
    }
    return `${origin}/verify?${qs.toString()}`;
  }, [result, tokenInput, initialCertNumber]);

  useEffect(() => {
    let active = true;
    if (!isStrictlyVerified || !canonicalVerifyUrl) {
      setQrDataUrl('');
      return;
    }
    void generateQrDataUrl(canonicalVerifyUrl).then((url) => {
      if (active) setQrDataUrl(url);
    });
    return () => {
      active = false;
    };
  }, [isStrictlyVerified, canonicalVerifyUrl]);

  const shortHash = result?.canonicalHash ? `${result.canonicalHash.slice(0, 16)}...` : '';
  const isScrapRouteResult = Boolean(
    result &&
      (result.brand === 'scrap_route' ||
        result.certificateNumber?.toUpperCase().startsWith('SR/'))
  );
  const issuingBrandName =
    result?.brandDisplayName || (isScrapRouteResult ? 'SCRAP ROUTE' : 'Parivahan Scrappers');
  const issuingBrandPossessive = isScrapRouteResult
    ? "Scrap Route's"
    : "Parivahan Scrappers'";

  return (
    <div className="min-h-screen w-full max-w-full overflow-x-clip bg-slate-50 flex flex-col">
      {/* Top Bar */}
      <header className="bg-white border-b border-slate-200 px-3.5 sm:px-6 py-3 sm:py-4 w-full">
        <div className="max-w-5xl mx-auto flex items-center justify-between gap-2.5 sm:gap-8 min-w-0">
          <div className="flex items-center gap-2.5 sm:gap-3 min-w-0">
            <div
              className={`w-8 h-8 sm:w-9 sm:h-9 rounded-lg text-white flex items-center justify-center font-display font-bold text-xs sm:text-sm shrink-0 ${
                isScrapRouteResult ? 'bg-[#065F46]' : 'bg-[#0B1F3A]'
              }`}
            >
              {isScrapRouteResult ? 'SR' : 'PS'}
            </div>
            <span className="font-display font-bold text-base sm:text-lg text-[#0B1F3A] truncate">
              {isScrapRouteResult ? 'SCRAP ROUTE' : 'Parivahan Scrappers'}
            </span>
          </div>

          <span className="hidden md:inline text-sm text-slate-600 whitespace-nowrap shrink-0">
            Public Certificate Verification Portal
          </span>

          <button
            type="button"
            onClick={onBackToPortal}
            className="inline-flex items-center gap-1.5 sm:gap-2 px-3 sm:px-3.5 py-2 rounded-lg text-xs sm:text-sm font-semibold text-[#0B1F3A] border border-slate-300 bg-white hover:bg-slate-50 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
          >
            <ArrowLeft className="w-4 h-4 shrink-0" />
            <span className="sm:hidden">Sign In</span>
            <span className="hidden sm:inline">Portal Sign In</span>
          </button>
        </div>
      </header>

      <main className="flex-1 max-w-4xl w-full min-w-0 mx-auto px-3 sm:px-6 py-5 sm:py-10 space-y-5 sm:space-y-6">
        {/* Search Lookup Card */}
        <section className="bg-white border border-slate-200 rounded-2xl p-4 sm:p-8 shadow-xs min-w-0">
          <div className="flex items-start gap-3 sm:gap-3.5 min-w-0">
            <div className="w-9 h-9 sm:w-10 sm:h-10 rounded-xl bg-emerald-50 border border-emerald-200 flex items-center justify-center shrink-0">
              <QrCode className="w-5 h-5 text-[#059669]" />
            </div>
            <div className="min-w-0">
              <h1 className="font-display text-lg sm:text-2xl font-bold text-[#0B1F3A] tracking-tight wrap-safe">
                Public Certificate Verification
              </h1>
              <p className="text-xs sm:text-sm text-slate-600 mt-1 leading-relaxed">
                Verify authenticity and SHA-256 cryptographic integrity of any issued vehicle
                scrapping certificate without signing in.
              </p>
            </div>
          </div>

          <form onSubmit={handleSubmit} className="mt-5 sm:mt-6 flex flex-col sm:flex-row gap-3">
            <div className="relative flex-1 min-w-0">
              <Search className="w-4 h-4 text-slate-400 absolute left-3.5 top-1/2 -translate-y-1/2 pointer-events-none" />
              <input
                type="text"
                required
                value={certInput}
                onChange={(e) => setCertInput(e.target.value.toUpperCase())}
                placeholder="Enter Certificate No. (e.g. PS/26/R4829103)"
                className="w-full pl-10 pr-3.5 py-2.5 rounded-xl border border-slate-300 font-mono text-sm focus:outline-none focus:ring-2 focus:ring-[#059669] focus:border-[#059669]"
              />
            </div>
            <button
              type="submit"
              disabled={loading}
              className="w-full sm:w-auto px-6 py-2.5 rounded-xl bg-[#0B1F3A] hover:bg-[#132f57] text-white font-semibold text-sm transition-colors disabled:opacity-50 whitespace-nowrap shrink-0 cursor-pointer"
            >
              {loading ? 'Verifying...' : 'Verify Certificate'}
            </button>
          </form>

          {error && (
            <div className="mt-5 p-4 rounded-xl bg-red-50 border border-red-200 text-red-800 text-sm flex items-center gap-2.5">
              <AlertTriangle className="w-4 h-4 shrink-0 text-red-600" />
              <span>{error}</span>
            </div>
          )}
        </section>

        {/* Verification Outcome Display */}
        <div aria-live="polite" className="space-y-6">
        {result && (
          <div className="space-y-6">
            {result.unavailable ? (
              /* ==============================================================
                 VERIFICATION TEMPORARILY UNAVAILABLE PANEL (DB/Network Outage)
                 NEVER shows VERIFIED or cached data when the database is unreachable
                 ============================================================== */
              <section
                aria-label="Verification Temporarily Unavailable"
                className="bg-white border border-amber-300 rounded-2xl shadow-sm overflow-hidden"
              >
                <div className="bg-gradient-to-b from-amber-50 via-amber-50/50 to-white px-4 sm:px-10 py-7 sm:py-9 text-center border-b border-amber-200">
                  <div className="mx-auto w-16 h-16 sm:w-20 sm:h-20 rounded-full bg-amber-500 ring-8 ring-amber-100 shadow-md flex items-center justify-center">
                    <AlertTriangle className="w-8 h-8 sm:w-10 sm:h-10 text-white" />
                  </div>

                  <p className="mt-5 text-xs font-semibold tracking-wider text-amber-900">
                    Database Connection Unavailable
                  </p>

                  <h2 className="mt-3.5 font-serif text-xl sm:text-3xl font-bold text-amber-950 tracking-tight wrap-safe">
                    VERIFICATION TEMPORARILY UNAVAILABLE
                  </h2>

                  <p className="mt-2.5 text-sm sm:text-base text-amber-900 max-w-xl mx-auto leading-relaxed wrap-safe">
                    {result.message}
                  </p>

                  {result.certificateNumber && (
                    <div className="mt-5 inline-flex flex-wrap items-center justify-center gap-2 px-3.5 py-2 rounded-xl bg-white border border-amber-200 text-xs sm:text-sm max-w-full">
                      <span className="text-slate-500 font-medium">Requested Number</span>
                      <span className="font-mono font-bold text-amber-950 break-all">
                        {result.certificateNumber}
                      </span>
                    </div>
                  )}

                  <div className="mt-6">
                    <button
                      type="button"
                      onClick={() => void runVerification(certInput || result.certificateNumber || '', tokenInput)}
                      disabled={loading}
                      className="px-5 py-2.5 rounded-xl bg-[#0B1F3A] hover:bg-[#132f57] text-white font-semibold text-sm transition-colors disabled:opacity-50 cursor-pointer"
                    >
                      {loading ? 'Retrying...' : 'Retry Live Database Verification'}
                    </button>
                  </div>
                </div>
              </section>
            ) : isStrictlyVerified ? (
              /* ==============================================================
                 VERIFIED SUCCESS PANEL (Rendered ONLY when backend confirms
                 existence + ACTIVE status + SHA-256 integrity match)
                 ============================================================== */
              <section
                aria-label="Verified Certificate Result"
                className="bg-white border border-emerald-200/90 rounded-2xl shadow-sm overflow-hidden"
              >
                {/* Hero Green-and-White Verification Header */}
                <div className="bg-gradient-to-b from-[#EBFDF3] via-[#F4FEF8] to-white px-4 sm:px-10 pt-7 sm:pt-9 pb-7 sm:pb-8 text-center border-b border-emerald-100">
                  {/* Large Prominent Green Circular Tick */}
                  <div className="mx-auto w-16 h-16 sm:w-24 sm:h-24 rounded-full bg-[#009A5E] ring-8 ring-emerald-100 shadow-md flex items-center justify-center">
                    <Check className="w-9 h-9 sm:w-12 sm:h-12 text-white" strokeWidth={3} />
                  </div>

                  {/* Clear Green Status Label */}
                  <div className="mt-5 inline-flex items-center gap-1.5 text-[#046C4E] text-xs font-semibold tracking-wider max-w-full">
                    <ShieldCheck className="w-4 h-4 text-[#009A5E] shrink-0" />
                    <span>
                      {result.tokenMatch === true
                        ? 'QR Token Authenticated'
                        : 'Manual Number Match'}
                    </span>
                  </div>

                  {/* Primary Verified Heading */}
                  <h2 className="mt-3.5 font-serif text-xl sm:text-4xl font-bold text-[#0B1F3A] tracking-tight wrap-safe">
                    ✓ {result.tokenMatch === true ? 'VERIFIED CERTIFICATE' : 'CERTIFICATE RECORD FOUND'}
                  </h2>

                  {/* Authoritative Subtitle (No Government/RTO claim) */}
                  <p className="mt-2.5 text-sm sm:text-base text-[#065F46] max-w-xl mx-auto leading-relaxed">
                    {result.tokenMatch === true
                      ? `Certificate and QR token successfully verified against ${issuingBrandPossessive} authorized database.`
                      : `Matched by certificate number against ${issuingBrandPossessive} database. Scan the printed QR code to confirm token authenticity.`}
                  </p>

                  {/* Certificate Number & Issuing Brand Highlight */}
                  <div className="mt-5 flex flex-wrap items-center justify-center gap-2.5">
                    <div className="inline-flex flex-wrap items-center justify-center gap-2 px-3.5 sm:px-4 py-2 rounded-xl bg-white border border-emerald-200/90 shadow-2xs text-xs sm:text-sm max-w-full">
                      <span className="text-slate-500 font-medium">Certificate No.</span>
                      <span className="font-mono font-bold text-[#0B1F3A] tracking-wide tabular-nums break-all">
                        {result.certificateNumber}
                      </span>
                    </div>
                    <div className="inline-flex flex-wrap items-center justify-center gap-2 px-3.5 sm:px-4 py-2 rounded-xl bg-white border border-emerald-200/90 shadow-2xs text-xs sm:text-sm max-w-full">
                      <span className="text-slate-500 font-medium">Issued By</span>
                      <span className="font-bold text-[#065F46] tracking-wide">
                        {issuingBrandName}
                      </span>
                    </div>
                  </div>

                  {/* Clickable QR Verification Card */}
                  {canonicalVerifyUrl && (
                    <div className="mt-7 flex justify-center">
                      <a
                        href={canonicalVerifyUrl}
                        target="_blank"
                        rel="noopener noreferrer"
                        className="group inline-flex flex-col items-center gap-3 px-6 py-5 rounded-2xl bg-white border-2 border-dashed border-emerald-300 hover:border-[#009A5E] hover:shadow-md transition-all cursor-pointer"
                      >
                        <div className="w-36 h-36 sm:w-40 sm:h-40 rounded-lg bg-white p-1.5 flex items-center justify-center">
                          {qrDataUrl ? (
                            <img
                              src={qrDataUrl}
                              alt={`Verification QR Code for ${result.certificateNumber}`}
                              className="w-full h-full object-contain"
                            />
                          ) : (
                            <div className="w-full h-full rounded bg-slate-100 animate-pulse" />
                          )}
                        </div>
                        <span className="inline-flex items-center gap-1.5 text-xs sm:text-sm font-semibold text-[#0B1F3A] group-hover:text-[#009A5E] transition-colors">
                          <ExternalLink className="w-4 h-4 text-[#009A5E]" />
                          Click QR to Open Certificate
                        </span>
                      </a>
                    </div>
                  )}
                </div>

                {/* SHA-256 Data Integrity Verification Strip */}
                <div className="px-4 sm:px-8 pt-5 sm:pt-6 pb-2 bg-white">
                  <div className="rounded-xl bg-[#EEFCF4] border border-emerald-200 px-3.5 sm:px-5 py-3.5 sm:py-4 flex flex-col sm:flex-row sm:items-center justify-between gap-3 min-w-0">
                    <div className="flex items-start gap-3 min-w-0">
                      <div className="w-9 h-9 rounded-lg bg-white border border-emerald-200 flex items-center justify-center shrink-0 mt-0.5">
                        <KeyRound className="w-4 h-4 text-[#009A5E]" />
                      </div>
                      <div className="min-w-0">
                        <p className="text-xs sm:text-sm font-bold text-[#064E3B] tracking-wide wrap-safe">
                          ✓ DATA INTEGRITY VERIFIED (SHA-256)
                        </p>
                        <p className="text-xs text-[#047857] mt-0.5 leading-relaxed">
                          Cryptographic hash matched against canonical database record. Record has
                          not been altered.
                        </p>
                      </div>
                    </div>

                    <button
                      type="button"
                      onClick={() => setShowFullHash((v) => !v)}
                      title="Click to toggle full SHA-256 digest"
                      className="self-start sm:self-center max-w-full truncate px-3 py-1.5 rounded-lg bg-white border border-emerald-200 hover:border-emerald-400 font-mono text-xs font-medium text-[#065F46] transition-colors shrink-0 cursor-pointer"
                    >
                      HASH: {shortHash}
                    </button>
                  </div>

                  {showFullHash && result.canonicalHash && (
                    <div className="mt-2.5 px-3.5 sm:px-4 py-3 rounded-lg bg-slate-50 border border-slate-200 text-[11px] font-mono text-slate-700 break-all">
                      <span className="font-semibold text-slate-500 mr-2">Full SHA-256:</span>
                      {result.canonicalHash}
                    </div>
                  )}
                </div>

                {/* Verified Certificate Summary Grid */}
                <div className="px-4 sm:px-8 py-5 sm:py-6 bg-white">
                  <h3 className="text-sm font-bold text-[#0B1F3A] pb-3 border-b border-slate-100">
                    Verified Certificate Details
                  </h3>
                  <dl className="mt-4 grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-x-8 gap-y-4 sm:gap-y-5 text-sm [&>div]:min-w-0 [&>div]:wrap-safe">
                    <div>
                      <dt className="text-xs font-medium text-slate-500">Issuing Brand</dt>
                      <dd className="font-semibold text-[#0B1F3A] mt-0.5">{issuingBrandName}</dd>
                    </div>
                    <div>
                      <dt className="text-xs font-medium text-slate-500">Certificate Number</dt>
                      <dd className="font-mono font-semibold text-[#0B1F3A] mt-0.5 tabular-nums">
                        {result.certificateNumber}
                      </dd>
                    </div>
                    <div>
                      <dt className="text-xs font-medium text-slate-500">Scrapping Reg. Number</dt>
                      <dd className="font-mono font-semibold text-[#0B1F3A] mt-0.5 tabular-nums">
                        {result.scrappingRegNumber}
                      </dd>
                    </div>
                    <div>
                      <dt className="text-xs font-medium text-slate-500">Record Status</dt>
                      <dd className="font-semibold text-[#059669] mt-0.5">
                        {result.status} · Version {result.version ?? 1}
                      </dd>
                      {(result.version ?? 1) > 1 && (
                        <p className="text-[11px] text-slate-500 mt-0.5">
                          Revised Record — Original Version Preserved in Audit History
                          {typeof result.versionHistoryCount === 'number'
                            ? ` (${result.versionHistoryCount} revision(s))`
                            : ''}
                        </p>
                      )}
                    </div>
                    <div>
                      <dt className="text-xs font-medium text-slate-500">Registered Owner Name</dt>
                      <dd className="font-semibold text-slate-900 mt-0.5">{result.ownerName}</dd>
                    </div>
                    <div>
                      <dt className="text-xs font-medium text-slate-500">
                        Vehicle Registration (RC) No.
                      </dt>
                      <dd className="font-mono font-semibold text-slate-900 mt-0.5">
                        {result.vehicleRegNumber}
                      </dd>
                    </div>
                    <div>
                      <dt className="text-xs font-medium text-slate-500">Make &amp; Model</dt>
                      <dd className="font-medium text-slate-900 mt-0.5">
                        {result.make} {result.model} ({result.manufactureYear})
                      </dd>
                    </div>
                    <div>
                      <dt className="text-xs font-medium text-slate-500">Date of Issue</dt>
                      <dd className="font-mono text-slate-900 mt-0.5 tabular-nums">
                        {result.issueDate}
                      </dd>
                    </div>
                    <div>
                      <dt className="text-xs font-medium text-slate-500">Date of Handover</dt>
                      <dd className="font-mono text-slate-900 mt-0.5 tabular-nums">
                        {result.handoverDate}
                      </dd>
                    </div>
                    <div>
                      <dt className="text-xs font-medium text-slate-500">
                        Chassis Number (Masked)
                      </dt>
                      <dd className="font-mono font-medium text-slate-900 mt-0.5">
                        {result.maskedChassisNumber}
                      </dd>
                    </div>
                    <div>
                      <dt className="text-xs font-medium text-slate-500">
                        Engine Number (Masked)
                      </dt>
                      <dd className="font-mono font-medium text-slate-900 mt-0.5">
                        {result.maskedEngineNumber}
                      </dd>
                    </div>
                    <div>
                      <dt className="text-xs font-medium text-slate-500">QR Token Check</dt>
                      <dd className="font-medium text-slate-700 mt-0.5">
                        {result.tokenMatch === true
                          ? 'Signed QR Token Valid'
                          : 'Verified by Certificate Number'}
                      </dd>
                    </div>
                    {result.originalIssuedAt && (
                      <div>
                        <dt className="text-xs font-medium text-slate-500">Original Recorded At</dt>
                        <dd className="font-mono text-xs text-slate-700 mt-1 tabular-nums">
                          {new Date(result.originalIssuedAt).toLocaleString()}
                        </dd>
                      </div>
                    )}
                    {(result.version ?? 1) > 1 && result.lastModifiedAt && (
                      <div>
                        <dt className="text-xs font-medium text-slate-500">Last Verified Update</dt>
                        <dd className="font-mono text-xs text-slate-700 mt-1 tabular-nums">
                          {new Date(result.lastModifiedAt).toLocaleString()}
                        </dd>
                      </div>
                    )}
                  </dl>

                  <p className="mt-6 pt-4 border-t border-slate-100 text-xs text-slate-500 leading-relaxed">
                    Privacy Protected: Full chassis numbers, engine numbers, residential addresses,
                    and personal ID proof details are masked on public verification. Verification
                    reflects {issuingBrandPossessive} internal scrapping registry only.
                  </p>
                </div>
              </section>
            ) : result.found && result.status === 'SOFT_DELETED' ? (
              /* ==============================================================
                 ARCHIVED CERTIFICATE PANEL
                 Archived certificates remain permanently searchable and
                 verifiable with ARCHIVED status clearly identified.
                 ============================================================== */
              <section
                aria-label="Archived Certificate Result"
                className="bg-white border border-amber-300 rounded-2xl shadow-sm overflow-hidden"
              >
                <div className="bg-gradient-to-b from-amber-50 via-amber-50/40 to-white px-4 sm:px-10 py-7 sm:py-9 text-center border-b border-amber-200">
                  <div className="mx-auto w-16 h-16 sm:w-20 sm:h-20 rounded-full bg-amber-600 ring-8 ring-amber-100 shadow-md flex items-center justify-center">
                    <ShieldAlert className="w-8 h-8 sm:w-10 sm:h-10 text-white" />
                  </div>

                  <p className="mt-5 text-xs font-semibold tracking-wider text-amber-900">
                    Archived Record · Not Active
                  </p>

                  <h2 className="mt-3.5 font-serif text-xl sm:text-3xl font-bold text-slate-900 tracking-tight wrap-safe">
                    ARCHIVED CERTIFICATE
                  </h2>

                  <p className="mt-2.5 text-sm sm:text-base text-amber-900 max-w-xl mx-auto leading-relaxed wrap-safe">
                    {result.message}
                  </p>

                  <div className="mt-5 flex flex-wrap items-center justify-center gap-2.5">
                    <div className="inline-flex flex-wrap items-center justify-center gap-2 px-3.5 py-2 rounded-xl bg-white border border-amber-200 text-xs sm:text-sm max-w-full">
                      <span className="text-slate-500 font-medium">Certificate No.</span>
                      <span className="font-mono font-bold text-[#0B1F3A] break-all">
                        {result.certificateNumber}
                      </span>
                    </div>
                    <div className="inline-flex flex-wrap items-center justify-center gap-2 px-3.5 py-2 rounded-xl bg-white border border-amber-200 text-xs sm:text-sm max-w-full">
                      <span className="text-slate-500 font-medium">Issued By</span>
                      <span className="font-bold text-slate-800">{issuingBrandName}</span>
                    </div>
                  </div>
                </div>

                <div className="px-4 sm:px-8 py-5 sm:py-6 bg-white space-y-5">
                  <dl className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-x-8 gap-y-4 text-sm [&>div]:min-w-0 [&>div]:wrap-safe">
                    <div>
                      <dt className="text-xs font-medium text-slate-500">Status</dt>
                      <dd className="font-bold text-amber-800 mt-0.5">
                        ARCHIVED · Version {result.version ?? 1}
                      </dd>
                    </div>
                    <div>
                      <dt className="text-xs font-medium text-slate-500">Registered Owner</dt>
                      <dd className="font-semibold text-slate-900 mt-0.5">{result.ownerName}</dd>
                    </div>
                    <div>
                      <dt className="text-xs font-medium text-slate-500">Vehicle Reg. (RC) No.</dt>
                      <dd className="font-mono font-semibold text-slate-900 mt-0.5">
                        {result.vehicleRegNumber}
                      </dd>
                    </div>
                    <div>
                      <dt className="text-xs font-medium text-slate-500">Make &amp; Model</dt>
                      <dd className="font-medium text-slate-900 mt-0.5">
                        {result.make} {result.model} ({result.manufactureYear})
                      </dd>
                    </div>
                    <div>
                      <dt className="text-xs font-medium text-slate-500">Date of Issue</dt>
                      <dd className="font-mono text-slate-900 mt-0.5">{result.issueDate}</dd>
                    </div>
                    <div>
                      <dt className="text-xs font-medium text-slate-500">Chassis / Engine (Masked)</dt>
                      <dd className="font-mono text-xs text-slate-700 mt-1">
                        {result.maskedChassisNumber} / {result.maskedEngineNumber}
                      </dd>
                    </div>
                    {result.archivedAt && (
                      <div>
                        <dt className="text-xs font-medium text-slate-500">Archived At</dt>
                        <dd className="font-mono text-xs text-slate-700 mt-1">
                          {new Date(result.archivedAt).toLocaleString()}
                        </dd>
                      </div>
                    )}
                  </dl>

                  <div className="rounded-xl bg-amber-50/70 border border-amber-200 p-4 text-xs text-amber-950 flex flex-col sm:flex-row sm:items-center justify-between gap-2">
                    <span className="font-semibold">
                      SHA-256 Integrity Check:{' '}
                      {result.integrityMatch ? 'Hash Matched' : 'Hash Mismatch Detected'}
                    </span>
                    <span className="font-mono">
                      Registry Status: ARCHIVED · Permanent Number Retained
                    </span>
                  </div>
                </div>
              </section>
            ) : (
              /* ==============================================================
                 NOT FOUND / INVALID / UNVERIFIED / CANCELLED RED ALERT PANEL
                 (Never shows green tick or verified status)
                 ============================================================== */
              <section
                aria-label="Invalid or Unverified Certificate Result"
                className="bg-white border border-red-200 rounded-2xl shadow-sm overflow-hidden"
              >
                <div className="bg-gradient-to-b from-red-50 via-red-50/50 to-white px-4 sm:px-10 py-7 sm:py-9 text-center border-b border-red-100">
                  <div className="mx-auto w-16 h-16 sm:w-20 sm:h-20 rounded-full bg-red-600 ring-8 ring-red-100 shadow-md flex items-center justify-center">
                    {result.found && result.status === 'CANCELLED' ? (
                      <ShieldAlert className="w-8 h-8 sm:w-10 sm:h-10 text-white" />
                    ) : (
                      <X className="w-9 h-9 sm:w-11 sm:h-11 text-white" strokeWidth={3} />
                    )}
                  </div>

                  <p className="mt-5 text-xs font-semibold tracking-wider text-red-800">
                    {result.found && result.status === 'CANCELLED'
                      ? 'Certificate Cancelled'
                      : result.found
                        ? 'Integrity or Token Mismatch'
                        : 'Record Not Found'}
                  </p>

                  <h2 className="mt-3.5 font-serif text-xl sm:text-3xl font-bold text-red-950 tracking-tight wrap-safe">
                    {result.found && result.status === 'CANCELLED'
                      ? 'CERTIFICATE OFFICIALLY CANCELLED'
                      : result.found
                        ? 'VERIFICATION FAILED — INTEGRITY MISMATCH'
                        : 'CERTIFICATE NOT FOUND'}
                  </h2>

                  <p className="mt-2.5 text-sm sm:text-base text-red-800 max-w-xl mx-auto leading-relaxed wrap-safe">
                    {result.message}
                  </p>

                  {result.certificateNumber && (
                    <div className="mt-5 inline-flex flex-wrap items-center justify-center gap-2 px-3.5 py-2 rounded-xl bg-white border border-red-200 text-xs sm:text-sm max-w-full">
                      <span className="text-slate-500 font-medium">Checked Number</span>
                      <span className="font-mono font-bold text-red-900 break-all">
                        {result.certificateNumber}
                      </span>
                    </div>
                  )}
                </div>

                {result.found && (
                  <div className="px-4 sm:px-8 py-5 sm:py-6 space-y-4">
                    {result.status === 'CANCELLED' && result.cancelReason && (
                      <div className="p-4 rounded-xl bg-red-50 border border-red-200 text-sm text-red-900">
                        <span className="font-semibold">Cancellation Reason: </span>
                        <span>{result.cancelReason}</span>
                      </div>
                    )}

                    <div className="rounded-xl bg-red-50/70 border border-red-200 p-4 text-xs text-red-900 flex flex-col sm:flex-row sm:items-center justify-between gap-2">
                      <span className="font-semibold">
                        SHA-256 Integrity Check:{' '}
                        {result.integrityMatch ? 'Hash Matched' : 'Hash Mismatch Detected'}
                      </span>
                      <span className="font-mono">
                        Status: {result.status} · Token:{' '}
                        {result.tokenMatch === false
                          ? 'Mismatch'
                          : result.tokenMatch === true
                            ? 'Matched'
                            : 'Not Supplied'}
                      </span>
                    </div>
                  </div>
                )}
              </section>
            )}
          </div>
        )}
        </div>
      </main>
    </div>
  );
};
