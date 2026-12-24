import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertTriangle,
  Camera,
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
}

type BarcodeDetectorLike = {
  detect: (source: HTMLVideoElement) => Promise<Array<{ rawValue?: string }>>;
};

export const PublicVerifyView: React.FC<PublicVerifyViewProps> = ({
  initialCertNumber = '',
  initialToken = '',
}) => {
  const [certInput, setCertInput] = useState(initialCertNumber);
  const [tokenInput, setTokenInput] = useState(initialToken);
  const [loading, setLoading] = useState(false);
  const [result, setResult] = useState<PublicVerificationResult | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [qrDataUrl, setQrDataUrl] = useState<string>('');
  const [showFullHash, setShowFullHash] = useState(false);

  // Lightweight native QR scanner (only shown when browser supports BarcodeDetector + camera)
  const [scannerSupported, setScannerSupported] = useState(false);
  const [scanning, setScanning] = useState(false);
  const [scanError, setScanError] = useState<string | null>(null);
  const videoRef = useRef<HTMLVideoElement | null>(null);
  const streamRef = useRef<MediaStream | null>(null);
  const scanFrameRef = useRef<number | null>(null);

  const requestSeqRef = useRef(0);
  const abortControllerRef = useRef<AbortController | null>(null);

  useEffect(() => {
    setCertInput(initialCertNumber);
    setTokenInput(initialToken);
  }, [initialCertNumber, initialToken]);

  useEffect(() => {
    const hasCamera =
      typeof navigator !== 'undefined' &&
      Boolean(navigator.mediaDevices && typeof navigator.mediaDevices.getUserMedia === 'function');
    const hasBarcodeDetector =
      typeof window !== 'undefined' && 'BarcodeDetector' in window;
    setScannerSupported(hasCamera && hasBarcodeDetector);
  }, []);

  const stopScanner = useCallback(() => {
    if (scanFrameRef.current !== null) {
      window.cancelAnimationFrame(scanFrameRef.current);
      scanFrameRef.current = null;
    }
    if (streamRef.current) {
      streamRef.current.getTracks().forEach((track) => track.stop());
      streamRef.current = null;
    }
    setScanning(false);
  }, []);

  useEffect(() => {
    return () => {
      stopScanner();
      abortControllerRef.current?.abort();
    };
  }, [stopScanner]);

  const runVerification = useCallback(async (certNumber: string, token?: string) => {
    const trimmed = certNumber.trim().toUpperCase();
    if (!trimmed) return;
    const requestId = ++requestSeqRef.current;
    abortControllerRef.current?.abort();
    const controller = new AbortController();
    abortControllerRef.current = controller;

    // Immediately clear previous result & QR before starting a new lookup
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
        data.certificateNumber.trim().toUpperCase() !== trimmed
      ) {
        setError('Verification response mismatch detected. Please retry.');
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
      setError('Unable to reach the verification service. Please check your connection and try again.');
    } finally {
      if (requestId === requestSeqRef.current) {
        setLoading(false);
      }
    }
  }, []);

  useEffect(() => {
    if (initialCertNumber.trim()) {
      void runVerification(initialCertNumber, initialToken);
    }
  }, [initialCertNumber, initialToken, runVerification]);

  const handleParsedQrValue = useCallback(
    (rawValue: string) => {
      const cleaned = rawValue.trim();
      if (!cleaned) return;
      try {
        const parsed = new URL(cleaned);
        const certParam = parsed.searchParams.get('certificateNumber') || '';
        const tokenParam = parsed.searchParams.get('token') || '';
        if (certParam.trim()) {
          const normalized = certParam.trim().toUpperCase();
          setCertInput(normalized);
          setTokenInput(tokenParam.trim());
          stopScanner();
          void runVerification(normalized, tokenParam.trim() || undefined);
          return;
        }
      } catch {
        // Not a URL — treat raw text as a certificate number
      }
      const upper = cleaned.toUpperCase();
      setCertInput(upper);
      setTokenInput('');
      stopScanner();
      void runVerification(upper);
    },
    [runVerification, stopScanner]
  );

  const startScanner = async () => {
    setScanError(null);
    try {
      const stream = await navigator.mediaDevices.getUserMedia({
        video: { facingMode: 'environment' },
        audio: false,
      });
      streamRef.current = stream;
      setScanning(true);

      const BarcodeDetectorCtor = (
        window as unknown as {
          BarcodeDetector: new (opts: { formats: string[] }) => BarcodeDetectorLike;
        }
      ).BarcodeDetector;
      const detector = new BarcodeDetectorCtor({ formats: ['qr_code'] });

      const scanLoop = async () => {
        if (!videoRef.current || !streamRef.current) return;
        if (videoRef.current.readyState >= 2) {
          try {
            const codes = await detector.detect(videoRef.current);
            const match = codes.find((code) => Boolean(code.rawValue));
            if (match?.rawValue) {
              handleParsedQrValue(match.rawValue);
              return;
            }
          } catch {
            // Ignore transient frame detection errors
          }
        }
        scanFrameRef.current = window.requestAnimationFrame(() => {
          void scanLoop();
        });
      };

      window.setTimeout(() => {
        if (videoRef.current && streamRef.current) {
          videoRef.current.srcObject = streamRef.current;
          void videoRef.current.play().catch(() => undefined);
          scanFrameRef.current = window.requestAnimationFrame(() => {
            void scanLoop();
          });
        }
      }, 60);
    } catch {
      stopScanner();
      setScanError(
        'Camera access was unavailable. Enter the certificate number below or scan the printed QR code using your phone camera.'
      );
    }
  };

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (loading) return;
    void runVerification(
      certInput,
      certInput.trim().toUpperCase() === initialCertNumber.trim().toUpperCase()
        ? tokenInput || undefined
        : undefined
    );
  };

  // Strictly Valid ONLY when backend confirms record exists, status is ACTIVE,
  // SHA-256 canonical digest matches, verification service is reachable, and token (if supplied) matches.
  const isStrictlyValid = Boolean(
    result &&
      result.found &&
      result.verified &&
      result.integrityMatch &&
      result.status === 'ACTIVE' &&
      result.tokenMatch !== false &&
      !result.unavailable
  );

  const isRevoked = Boolean(
    result &&
      result.found &&
      (result.status === 'CANCELLED' || result.status === 'SOFT_DELETED')
  );

  const isInvalid = Boolean(
    result &&
      result.found &&
      !isRevoked &&
      !isStrictlyValid
  );

  const canonicalVerifyUrl = useMemo(() => {
    if (!result?.found || !result.certificateNumber) return '';
    const origin = typeof window !== 'undefined' ? window.location.origin : '';
    const qs = new URLSearchParams({ certificateNumber: result.certificateNumber });
    if (tokenInput && result.tokenMatch === true) {
      qs.set('token', tokenInput);
    }
    return `${origin}/verify?${qs.toString()}`;
  }, [result, tokenInput]);

  useEffect(() => {
    let active = true;
    if (!isStrictlyValid || !canonicalVerifyUrl) {
      setQrDataUrl('');
      return;
    }
    void generateQrDataUrl(canonicalVerifyUrl).then((url) => {
      if (active) setQrDataUrl(url);
    });
    return () => {
      active = false;
    };
  }, [isStrictlyValid, canonicalVerifyUrl]);

  const shortHash = result?.canonicalHash ? `${result.canonicalHash.slice(0, 16)}...` : '';
  const isScrapRootResult = Boolean(
    result &&
      (result.brand === 'scrap_route' ||
        result.certificateNumber?.toUpperCase().startsWith('SR/'))
  );
  const issuingBrandName =
    result?.brandDisplayName || (isScrapRootResult ? 'SCRAP ROOT' : 'Parivahan Scrappers');
  const issuingBrandPossessive = isScrapRootResult
    ? "Scrap Root's"
    : "Parivahan Scrappers'";

  return (
    <div className="min-h-screen w-full max-w-full overflow-x-clip bg-slate-50 flex flex-col">
      {/* Minimal Public Header — Verify Certificate Only (No Login Portal / Admin / Maker Links) */}
      <header className="bg-white border-b border-slate-200 px-4 sm:px-6 py-3.5 sm:py-4 w-full">
        <div className="max-w-4xl mx-auto flex items-center justify-between gap-3 min-w-0">
          <div className="flex items-center gap-2.5 sm:gap-3 min-w-0">
            <div
              className={`w-8 h-8 sm:w-9 sm:h-9 rounded-lg text-white flex items-center justify-center font-display font-bold text-xs sm:text-sm shrink-0 ${
                isScrapRootResult ? 'bg-[#065F46]' : 'bg-[#0B1F3A]'
              }`}
            >
              {isScrapRootResult ? 'SR' : 'PS'}
            </div>
            <div className="min-w-0">
              <span className="block font-display font-bold text-base sm:text-lg text-[#0B1F3A] truncate leading-tight">
                {isScrapRootResult ? 'SCRAP ROOT' : 'Parivahan Scrappers'}
              </span>
              <span className="block text-[11px] text-slate-500 truncate">
                A Unit of SCRAP ROOT
              </span>
            </div>
          </div>

          <span className="inline-flex items-center gap-1.5 text-xs sm:text-sm font-semibold text-[#059669] whitespace-nowrap shrink-0">
            <ShieldCheck className="w-4 h-4 shrink-0" />
            <span>Verify Certificate</span>
          </span>
        </div>
      </header>

      <main className="flex-1 max-w-4xl w-full min-w-0 mx-auto px-3.5 sm:px-6 py-6 sm:py-10 space-y-5 sm:space-y-6">
        {/* Search Lookup Card */}
        <section className="bg-white border border-slate-200 rounded-2xl p-4 sm:p-8 shadow-xs min-w-0">
          <div className="flex items-start gap-3 sm:gap-3.5 min-w-0">
            <div className="w-10 h-10 rounded-xl bg-emerald-50 border border-emerald-200 flex items-center justify-center shrink-0">
              <QrCode className="w-5 h-5 text-[#059669]" />
            </div>
            <div className="min-w-0">
              <h1 className="font-display text-lg sm:text-2xl font-bold text-[#0B1F3A] tracking-tight wrap-safe">
                Verify Certificate
              </h1>
              <p className="text-xs sm:text-sm text-slate-600 mt-1 leading-relaxed">
                Enter a certificate number or scan the printed QR code to verify whether a vehicle
                scrapping certificate is valid.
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
                aria-label="Certificate Number"
                className="w-full pl-10 pr-3.5 py-2.5 rounded-xl border border-slate-300 font-mono text-sm focus:outline-none focus:ring-2 focus:ring-[#059669] focus:border-[#059669]"
              />
            </div>
            <div className="flex gap-2 shrink-0">
              {scannerSupported && (
                <button
                  type="button"
                  onClick={() => (scanning ? stopScanner() : void startScanner())}
                  className="inline-flex items-center justify-center gap-1.5 px-4 py-2.5 rounded-xl border border-slate-300 bg-white hover:bg-slate-50 text-slate-800 font-semibold text-sm transition-colors whitespace-nowrap cursor-pointer"
                >
                  <Camera className="w-4 h-4 shrink-0" />
                  <span>{scanning ? 'Stop' : 'Scan QR'}</span>
                </button>
              )}
              <button
                type="submit"
                disabled={loading || !certInput.trim()}
                className="flex-1 sm:flex-initial px-6 py-2.5 rounded-xl bg-[#0B1F3A] hover:bg-[#132f57] text-white font-semibold text-sm transition-colors disabled:opacity-50 whitespace-nowrap shrink-0 cursor-pointer"
              >
                {loading ? 'Verifying...' : 'Verify Certificate'}
              </button>
            </div>
          </form>

          {scanning && (
            <div className="mt-4 rounded-xl border border-slate-200 bg-slate-900 overflow-hidden relative">
              <video
                ref={videoRef}
                playsInline
                muted
                className="w-full max-h-[280px] object-cover"
              />
              <button
                type="button"
                onClick={stopScanner}
                className="absolute top-3 right-3 px-3 py-1.5 rounded-lg bg-white/90 hover:bg-white text-xs font-semibold text-slate-900 cursor-pointer"
              >
                Close Scanner
              </button>
              <p className="text-center text-xs text-slate-200 py-2 bg-slate-950/80">
                Point your camera at the QR code on the certificate.
              </p>
            </div>
          )}

          {scanError && (
            <div className="mt-4 p-3 rounded-xl bg-amber-50 border border-amber-200 text-amber-900 text-xs flex items-center gap-2">
              <AlertTriangle className="w-4 h-4 shrink-0 text-amber-600" />
              <span>{scanError}</span>
            </div>
          )}

          {!scannerSupported && !result && !loading && (
            <p className="mt-3 text-xs text-slate-500">
              Tip: You can also scan the printed QR code directly with your phone camera to open
              instant verification.
            </p>
          )}

          {error && (
            <div
              role="alert"
              className="mt-5 p-4 rounded-xl bg-red-50 border border-red-200 text-red-800 text-sm flex flex-col sm:flex-row sm:items-center justify-between gap-3"
            >
              <div className="flex items-center gap-2.5">
                <AlertTriangle className="w-4 h-4 shrink-0 text-red-600" />
                <span>{error}</span>
              </div>
              <button
                type="button"
                onClick={() => void runVerification(certInput, tokenInput || undefined)}
                className="self-start sm:self-center px-3.5 py-1.5 rounded-lg bg-white border border-red-300 hover:bg-red-100 text-xs font-semibold text-red-900 cursor-pointer shrink-0"
              >
                Retry
              </button>
            </div>
          )}
        </section>

        {/* Verification Outcome Display */}
        <div aria-live="polite" className="space-y-6">
          {loading && !result && (
            <div className="bg-white border border-slate-200 rounded-2xl p-8 text-center animate-pulse">
              <div className="mx-auto w-14 h-14 rounded-full bg-slate-200" />
              <div className="h-5 w-48 bg-slate-200 rounded mx-auto mt-4" />
              <div className="h-3.5 w-72 max-w-full bg-slate-100 rounded mx-auto mt-3" />
            </div>
          )}

          {result && (
            <div className="space-y-6">
              {result.unavailable ? (
                /* ==============================================================
                   TEMPORARILY UNAVAILABLE PANEL (No internal DB wording exposed)
                   ============================================================== */
                <section
                  aria-label="Verification Temporarily Unavailable"
                  className="bg-white border border-amber-300 rounded-2xl shadow-sm overflow-hidden"
                >
                  <div className="bg-gradient-to-b from-amber-50 via-amber-50/50 to-white px-4 sm:px-10 py-7 sm:py-9 text-center">
                    <div className="mx-auto w-16 h-16 sm:w-20 sm:h-20 rounded-full bg-amber-500 ring-8 ring-amber-100 shadow-md flex items-center justify-center">
                      <AlertTriangle className="w-8 h-8 sm:w-10 sm:h-10 text-white" />
                    </div>

                    <p className="mt-5 text-xs font-semibold tracking-wider text-amber-900">
                      Verification Temporarily Unavailable
                    </p>

                    <h2 className="mt-3 font-serif text-xl sm:text-3xl font-bold text-amber-950 tracking-tight wrap-safe">
                      UNABLE TO VERIFY RIGHT NOW
                    </h2>

                    <p className="mt-2.5 text-sm sm:text-base text-amber-900 max-w-xl mx-auto leading-relaxed">
                      The verification service is temporarily busy. Please try again in a moment.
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
                        onClick={() =>
                          void runVerification(certInput || result.certificateNumber || '', tokenInput || undefined)
                        }
                        disabled={loading}
                        className="px-5 py-2.5 rounded-xl bg-[#0B1F3A] hover:bg-[#132f57] text-white font-semibold text-sm transition-colors disabled:opacity-50 cursor-pointer"
                      >
                        {loading ? 'Retrying...' : 'Retry Verification'}
                      </button>
                    </div>
                  </div>
                </section>
              ) : isStrictlyValid ? (
                /* ==============================================================
                   VALID RESULT PANEL
                   ============================================================== */
                <section
                  aria-label="Valid Certificate Result"
                  className="bg-white border border-emerald-200/90 rounded-2xl shadow-sm overflow-hidden"
                >
                  <div className="bg-gradient-to-b from-[#EBFDF3] via-[#F4FEF8] to-white px-4 sm:px-10 pt-7 sm:pt-9 pb-7 sm:pb-8 text-center border-b border-emerald-100">
                    <div className="mx-auto w-16 h-16 sm:w-24 sm:h-24 rounded-full bg-[#009A5E] ring-8 ring-emerald-100 shadow-md flex items-center justify-center">
                      <Check className="w-9 h-9 sm:w-12 sm:h-12 text-white" strokeWidth={3} />
                    </div>

                    <div className="mt-5 inline-flex items-center gap-1.5 text-[#046C4E] text-xs font-semibold tracking-wider max-w-full">
                      <ShieldCheck className="w-4 h-4 text-[#009A5E] shrink-0" />
                      <span>
                        {result.tokenMatch === true
                          ? 'Valid · QR Token Authenticated'
                          : 'Valid · Certificate Number Matched'}
                      </span>
                    </div>

                    <h2 className="mt-3 font-serif text-xl sm:text-4xl font-bold text-[#0B1F3A] tracking-tight wrap-safe">
                      ✓ VALID CERTIFICATE
                    </h2>

                    <p className="mt-2.5 text-sm sm:text-base text-[#065F46] max-w-xl mx-auto leading-relaxed">
                      {result.tokenMatch === true
                        ? `This certificate and QR code are valid and verified with ${issuingBrandPossessive} registry.`
                        : `This certificate number matches an active record issued by ${issuingBrandName}. Scan the printed QR code to confirm the QR token.`}
                    </p>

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
                            Open Verification Link
                          </span>
                        </a>
                      </div>
                    )}
                  </div>

                  {/* SHA-256 Integrity Strip */}
                  <div className="px-4 sm:px-8 pt-5 sm:pt-6 pb-2 bg-white">
                    <div className="rounded-xl bg-[#EEFCF4] border border-emerald-200 px-3.5 sm:px-5 py-3.5 sm:py-4 flex flex-col sm:flex-row sm:items-center justify-between gap-3 min-w-0">
                      <div className="flex items-start gap-3 min-w-0">
                        <div className="w-9 h-9 rounded-lg bg-white border border-emerald-200 flex items-center justify-center shrink-0 mt-0.5">
                          <KeyRound className="w-4 h-4 text-[#009A5E]" />
                        </div>
                        <div className="min-w-0">
                          <p className="text-xs sm:text-sm font-bold text-[#064E3B] tracking-wide wrap-safe">
                            ✓ AUTHENTICITY VERIFIED (SHA-256)
                          </p>
                          <p className="text-xs text-[#047857] mt-0.5 leading-relaxed">
                            Digital signature matches the official record. Certificate details have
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

                  {/* Safe Masked Certificate Information Only */}
                  <div className="px-4 sm:px-8 py-5 sm:py-6 bg-white">
                    <h3 className="text-sm font-bold text-[#0B1F3A] pb-3 border-b border-slate-100">
                      Certificate Summary
                    </h3>
                    <dl className="mt-4 grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-x-8 gap-y-4 sm:gap-y-5 text-sm [&>div]:min-w-0 [&>div]:wrap-safe">
                      <div>
                        <dt className="text-xs font-medium text-slate-500">Status</dt>
                        <dd className="font-bold text-[#059669] mt-0.5">Valid</dd>
                      </div>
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
                        <dt className="text-xs font-medium text-slate-500">Registered Owner</dt>
                        <dd className="font-semibold text-slate-900 mt-0.5">{result.ownerName}</dd>
                      </div>
                      <div>
                        <dt className="text-xs font-medium text-slate-500">
                          Vehicle Reg. (RC) No.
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
                    </dl>

                    <p className="mt-6 pt-4 border-t border-slate-100 text-xs text-slate-500 leading-relaxed">
                      Privacy Protected: Full chassis numbers, engine numbers, addresses, and
                      personal ID details are never displayed publicly.
                    </p>
                  </div>
                </section>
              ) : isRevoked ? (
                /* ==============================================================
                   REVOKED RESULT PANEL (CANCELLED OR ARCHIVED / SOFT_DELETED)
                   ============================================================== */
                <section
                  aria-label="Revoked Certificate Result"
                  className="bg-white border border-amber-300 rounded-2xl shadow-sm overflow-hidden"
                >
                  <div className="bg-gradient-to-b from-amber-50 via-amber-50/40 to-white px-4 sm:px-10 py-7 sm:py-9 text-center border-b border-amber-200">
                    <div className="mx-auto w-16 h-16 sm:w-20 sm:h-20 rounded-full bg-amber-600 ring-8 ring-amber-100 shadow-md flex items-center justify-center">
                      <ShieldAlert className="w-8 h-8 sm:w-10 sm:h-10 text-white" />
                    </div>

                    <p className="mt-5 text-xs font-semibold tracking-wider text-amber-900">
                      {result.status === 'CANCELLED' ? 'Revoked · Cancelled' : 'Revoked · Archived'}
                    </p>

                    <h2 className="mt-3 font-serif text-xl sm:text-3xl font-bold text-slate-900 tracking-tight wrap-safe">
                      REVOKED CERTIFICATE
                    </h2>

                    <p className="mt-2.5 text-sm sm:text-base text-amber-900 max-w-xl mx-auto leading-relaxed wrap-safe">
                      {result.status === 'CANCELLED'
                        ? 'This certificate has been officially cancelled and is no longer valid.'
                        : 'This certificate has been archived and is no longer active.'}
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

                  <div className="px-4 sm:px-8 py-5 sm:py-6 bg-white space-y-4">
                    <dl className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-x-8 gap-y-4 text-sm [&>div]:min-w-0 [&>div]:wrap-safe">
                      <div>
                        <dt className="text-xs font-medium text-slate-500">Status</dt>
                        <dd className="font-bold text-amber-800 mt-0.5">
                          Revoked ({result.status === 'CANCELLED' ? 'Cancelled' : 'Archived'})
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
                        <dt className="text-xs font-medium text-slate-500">
                          Chassis / Engine (Masked)
                        </dt>
                        <dd className="font-mono text-xs text-slate-700 mt-1">
                          {result.maskedChassisNumber} / {result.maskedEngineNumber}
                        </dd>
                      </div>
                    </dl>
                  </div>
                </section>
              ) : isInvalid ? (
                /* ==============================================================
                   INVALID RESULT PANEL (Hash mismatch or QR token mismatch)
                   ============================================================== */
                <section
                  aria-label="Invalid Certificate Result"
                  className="bg-white border border-red-200 rounded-2xl shadow-sm overflow-hidden"
                >
                  <div className="bg-gradient-to-b from-red-50 via-red-50/50 to-white px-4 sm:px-10 py-7 sm:py-9 text-center">
                    <div className="mx-auto w-16 h-16 sm:w-20 sm:h-20 rounded-full bg-red-600 ring-8 ring-red-100 shadow-md flex items-center justify-center">
                      <X className="w-9 h-9 sm:w-11 sm:h-11 text-white" strokeWidth={3} />
                    </div>

                    <p className="mt-5 text-xs font-semibold tracking-wider text-red-800">
                      Invalid Certificate
                    </p>

                    <h2 className="mt-3 font-serif text-xl sm:text-3xl font-bold text-red-950 tracking-tight wrap-safe">
                      INVALID CERTIFICATE
                    </h2>

                    <p className="mt-2.5 text-sm sm:text-base text-red-800 max-w-xl mx-auto leading-relaxed wrap-safe">
                      {!result.integrityMatch
                        ? 'This certificate failed its cryptographic integrity check and cannot be verified as authentic.'
                        : 'The scanned QR token does not match the official record for this certificate.'}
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
                </section>
              ) : (
                /* ==============================================================
                   NOT FOUND RESULT PANEL
                   ============================================================== */
                <section
                  aria-label="Certificate Not Found Result"
                  className="bg-white border border-red-200 rounded-2xl shadow-sm overflow-hidden"
                >
                  <div className="bg-gradient-to-b from-red-50 via-red-50/50 to-white px-4 sm:px-10 py-7 sm:py-9 text-center">
                    <div className="mx-auto w-16 h-16 sm:w-20 sm:h-20 rounded-full bg-red-600 ring-8 ring-red-100 shadow-md flex items-center justify-center">
                      <X className="w-9 h-9 sm:w-11 sm:h-11 text-white" strokeWidth={3} />
                    </div>

                    <p className="mt-5 text-xs font-semibold tracking-wider text-red-800">
                      Not Found
                    </p>

                    <h2 className="mt-3 font-serif text-xl sm:text-3xl font-bold text-red-950 tracking-tight wrap-safe">
                      CERTIFICATE NOT FOUND
                    </h2>

                    <p className="mt-2.5 text-sm sm:text-base text-red-800 max-w-xl mx-auto leading-relaxed wrap-safe">
                      No certificate matching this number was found. Please check the number and try
                      again.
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
                </section>
              )}
            </div>
          )}
        </div>
      </main>

      <footer className="border-t border-slate-200 bg-white py-4 px-4 text-center text-xs text-slate-500">
        Parivahan Scrappers · A Unit of SCRAP ROOT · Official Public Certificate Verification
      </footer>
    </div>
  );
};
