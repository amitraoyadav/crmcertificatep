import React, { useCallback, useEffect, useRef, useState } from 'react';
import {
  AlertCircle,
  AlertTriangle,
  CheckCircle2,
  Download,
  ExternalLink,
  Eye,
  EyeOff,
  FilePlus2,
  KeyRound,
  Lock,
  RefreshCw,
  RotateCcw,
  ShieldCheck,
  X,
} from 'lucide-react';
import type {
  CandidateNumbers,
  CertificateBrand,
  CertificateRecord,
  CreateCertificateInput,
  DuplicateRegistrationMatch,
  IdProofType,
} from '../shared/types';
import {
  COMMON_MANUFACTURERS,
  OTHER_MANUFACTURER_VALUE,
  formatChassisOrEngine,
} from '../shared/vehicleData';
import { api, ApiError } from '../lib/api';
import {
  downloadCertificatePdf,
  getCertificateBrand,
  openAndDownloadCertificatePdf,
  type PdfBrandingOptions,
} from '../lib/pdfGenerator';

interface CreateCertificateFormProps {
  onCertificateCreated: (cert: CertificateRecord) => void;
  onPreviewCertificate: (cert: CertificateRecord) => void;
  onSessionExpired?: () => void;
  initialScrapRouteAuthorized?: boolean;
  onScrapRouteAuthChange?: (authorized: boolean) => void;
  scrapRoutePinConfigured?: boolean;
  scrapRoutePinStatus?: 'configured' | 'missing' | 'invalid_format';
  pdfBranding?: PdfBrandingOptions;
}

const ID_PROOF_OPTIONS: Array<{ value: IdProofType; label: string }> = [
  { value: '', label: '-- Not Provided (Optional) --' },
  { value: 'Aadhaar Card', label: 'Aadhaar Card' },
  { value: 'PAN Card', label: 'PAN Card' },
  { value: 'Driving License', label: 'Driving License' },
  { value: 'Passport', label: 'Passport' },
  { value: 'Voter ID', label: 'Voter ID' },
];

function todayIso(): string {
  return new Date().toISOString().slice(0, 10);
}

function createInitialForm(): CreateCertificateInput {
  const today = todayIso();
  return {
    issueDate: today,
    handoverDate: today,
    ownerName: '',
    ownerAddress: '',
    idProofType: '',
    idProofNumber: '',
    vehicleRegNumber: '',
    make: '',
    model: '',
    manufactureYear: 2012,
    vehicleType: '',
    vehicleCondition: '',
    city: '',
    chassisNumber: '',
    engineNumber: '',
    unhideChassisEngine: false,
    remarks: '',
  };
}

function createIdempotencyKey(): string {
  if (typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function') {
    return `cert_req_${crypto.randomUUID()}`;
  }
  if (typeof crypto !== 'undefined' && typeof crypto.getRandomValues === 'function') {
    const bytes = new Uint8Array(16);
    crypto.getRandomValues(bytes);
    const hex = Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
    return `cert_req_${hex}`;
  }
  return `cert_req_${Date.now().toString(36)}_fallback`;
}

export const CreateCertificateForm: React.FC<CreateCertificateFormProps> = React.memo(({
  onCertificateCreated,
  onPreviewCertificate,
  onSessionExpired,
  initialScrapRouteAuthorized = false,
  onScrapRouteAuthChange,
  scrapRoutePinConfigured = true,
  scrapRoutePinStatus,
  pdfBranding,
}) => {
  const [selectedBrand, setSelectedBrand] = useState<CertificateBrand>('parivahan');
  const [scrapRouteAuthorized, setScrapRouteAuthorized] = useState<boolean>(
    initialScrapRouteAuthorized
  );
  const [pinInput, setPinInput] = useState('');
  const [verifyingPin, setVerifyingPin] = useState(false);
  const [pinError, setPinError] = useState<string | null>(null);
  const [pinErrorCode, setPinErrorCode] = useState<string | null>(null);
  const [pinSuccess, setPinSuccess] = useState<string | null>(null);
  const [lockingScrapRoute, setLockingScrapRoute] = useState(false);

  const [form, setForm] = useState<CreateCertificateInput>(createInitialForm);
  const [selectedMakeOption, setSelectedMakeOption] = useState<string>('');
  const [customMake, setCustomMake] = useState<string>('');
  const [candidates, setCandidates] = useState<CandidateNumbers | null>(null);
  const [loadingCandidates, setLoadingCandidates] = useState(false);
  const [candidateError, setCandidateError] = useState<string | null>(null);
  const [sessionExpired, setSessionExpired] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [downloadingLastPdf, setDownloadingLastPdf] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [duplicateMatch, setDuplicateMatch] = useState<DuplicateRegistrationMatch | null>(null);
  const [checkingReg, setCheckingReg] = useState(false);
  const [showOverridePanel, setShowOverridePanel] = useState(false);
  const [overrideOwnerPassword, setOverrideOwnerPassword] = useState('');
  const [overrideReason, setOverrideReason] = useState('');
  const [overrideAckCertNo, setOverrideAckCertNo] = useState('');
  const [lastIssued, setLastIssued] = useState<{
    certificate: CertificateRecord;
    persistenceMs: number;
    idempotentReplay: boolean;
    pdfFileName?: string;
    pdfBlobUrl?: string;
    popupBlocked?: boolean;
    pdfFailed?: boolean;
  } | null>(null);

  // Persistent idempotency key for the active form submission so retries/double-clicks never duplicate
  const idempotencyKeyRef = useRef<string>(createIdempotencyKey());
  const inFlightRef = useRef<boolean>(false);
  const lastBlobUrlRef = useRef<string | null>(null);
  const candidateReqSeqRef = useRef<number>(0);
  const regCheckSeqRef = useRef<number>(0);

  useEffect(() => {
    setScrapRouteAuthorized(initialScrapRouteAuthorized);
  }, [initialScrapRouteAuthorized]);

  useEffect(() => {
    return () => {
      if (lastBlobUrlRef.current) {
        URL.revokeObjectURL(lastBlobUrlRef.current);
      }
    };
  }, []);

  const isScrapRouteLocked = selectedBrand === 'scrap_route' && !scrapRouteAuthorized;

  const loadCandidates = useCallback(
    async (
      issueDate?: string,
      brand: CertificateBrand = selectedBrand,
      exclude?: { certNumber?: string; regNumber?: string },
      options?: { isManualRefresh?: boolean }
    ) => {
      const reqId = ++candidateReqSeqRef.current;
      if (brand === 'scrap_route' && !scrapRouteAuthorized) {
        setCandidates(null);
        setCandidateError(null);
        return;
      }
      setLoadingCandidates(true);
      setCandidateError(null);
      try {
        const next = await api.getCandidateNumbers(issueDate, brand, exclude);
        if (reqId !== candidateReqSeqRef.current) return;
        setCandidates(next);
        setSessionExpired(false);
      } catch (err) {
        if (reqId !== candidateReqSeqRef.current) return;
        // Never keep an old excluded pair on screen after a failed manual refresh
        if (options?.isManualRefresh) {
          setCandidates(null);
        }
        if (err instanceof ApiError && err.status === 401) {
          setSessionExpired(true);
          setCandidateError('Session expired. Please sign in again.');
        } else if (
          err instanceof ApiError &&
          err.status === 403 &&
          err.code === 'SCRAP_ROUTE_PIN_REQUIRED'
        ) {
          setScrapRouteAuthorized(false);
          onScrapRouteAuthChange?.(false);
          setPinSuccess(null);
          setCandidates(null);
          setPinError('Scrap Root PIN authorization expired. Please verify your PIN again.');
        } else {
          setCandidateError(
            err instanceof ApiError
              ? err.message
              : 'Unable to generate unique numbers. Click Retry.'
          );
        }
      } finally {
        if (reqId === candidateReqSeqRef.current) {
          setLoadingCandidates(false);
        }
      }
    },
    [selectedBrand, scrapRouteAuthorized, onScrapRouteAuthChange]
  );

  useEffect(() => {
    if (isScrapRouteLocked) {
      setCandidates(null);
      setCandidateError(null);
      return;
    }
    void loadCandidates(form.issueDate, selectedBrand);
  }, [loadCandidates, form.issueDate, selectedBrand, isScrapRouteLocked]);

  const handleSelectBrand = (brand: CertificateBrand) => {
    if (brand === selectedBrand) return;
    setSelectedBrand(brand);
    setError(null);
    setPinError(null);
    setPinErrorCode(null);
    setCandidateError(null);
    setCandidates(null);
    idempotencyKeyRef.current = createIdempotencyKey();
  };

  const handleVerifyScrapRoutePin = async (e: React.FormEvent) => {
    e.preventDefault();
    if (verifyingPin) return;
    const trimmedPin = pinInput.trim();
    if (!trimmedPin) {
      setPinError('Please enter the Scrap Root PIN.');
      setPinErrorCode('SCRAP_ROUTE_PIN_EMPTY');
      return;
    }
    setPinError(null);
    setPinErrorCode(null);
    setPinSuccess(null);
    setVerifyingPin(true);
    try {
      const res = await api.verifyScrapRoutePin(trimmedPin);
      if (res.authorized) {
        setScrapRouteAuthorized(true);
        onScrapRouteAuthChange?.(true);
        setPinInput('');
        setPinError(null);
        setPinErrorCode(null);
        setPinSuccess(
          res.message ||
            'Scrap Root PIN verified. Scrap Root certificate issuance is now unlocked for this session.'
        );
      } else {
        setPinError('Scrap Root PIN verification did not succeed. Please try again.');
        setPinErrorCode('SCRAP_ROUTE_PIN_INVALID');
      }
    } catch (err) {
      if (
        err instanceof ApiError &&
        err.status === 401 &&
        (err.code === 'SESSION_COOKIE_MISSING' ||
          err.code === 'SESSION_VALIDATION_FAILED' ||
          err.code === 'SESSION_VERSION_MISMATCH')
      ) {
        setSessionExpired(true);
        setPinError('Your Maker session has expired. Please sign in again.');
        setPinErrorCode(err.code);
      } else if (err instanceof ApiError) {
        setPinError(err.message);
        setPinErrorCode(err.code ?? null);
      } else {
        setPinError('Unable to verify Scrap Root PIN. Please try again.');
        setPinErrorCode('NETWORK_ERROR');
      }
    } finally {
      setVerifyingPin(false);
    }
  };

  const handleLockScrapRoute = async () => {
    if (lockingScrapRoute) return;
    setLockingScrapRoute(true);
    try {
      await api.lockScrapRoute();
    } catch {
      // ignore network error and lock client UI regardless
    } finally {
      setScrapRouteAuthorized(false);
      onScrapRouteAuthChange?.(false);
      setCandidates(null);
      setPinInput('');
      setPinError(null);
      setPinSuccess(null);
      setLockingScrapRoute(false);
    }
  };

  const updateField = <K extends keyof CreateCertificateInput>(
    key: K,
    value: CreateCertificateInput[K]
  ) => {
    setForm((prev) => ({ ...prev, [key]: value }));
    if (key === 'vehicleRegNumber') {
      setDuplicateMatch(null);
      setShowOverridePanel(false);
      setOverrideOwnerPassword('');
      setOverrideReason('');
      setOverrideAckCertNo('');
    }
  };

  const handleResetForm = useCallback(() => {
    const fresh = createInitialForm();
    idempotencyKeyRef.current = createIdempotencyKey();
    setForm(fresh);
    setSelectedMakeOption('');
    setCustomMake('');
    setDuplicateMatch(null);
    setShowOverridePanel(false);
    setOverrideOwnerPassword('');
    setOverrideReason('');
    setOverrideAckCertNo('');
    setError(null);
    void loadCandidates(fresh.issueDate, selectedBrand);
  }, [loadCandidates, selectedBrand]);

  const handleCheckVehicleRegistration = useCallback(async (rawReg: string) => {
    const reqId = ++regCheckSeqRef.current;
    const trimmed = rawReg.trim();
    if (trimmed.length < 4) {
      setDuplicateMatch(null);
      setCheckingReg(false);
      return;
    }
    setCheckingReg(true);
    try {
      const res = await api.checkVehicleRegistration(trimmed);
      if (reqId !== regCheckSeqRef.current) return;
      if (res.duplicate && res.match) {
        setDuplicateMatch(res.match);
      } else {
        setDuplicateMatch(null);
        setShowOverridePanel(false);
      }
    } catch {
      // Server-side atomic transaction still enforces duplicate protection on submit
    } finally {
      if (reqId === regCheckSeqRef.current) {
        setCheckingReg(false);
      }
    }
  }, []);

  const handleMakeDropdownChange = (val: string) => {
    setSelectedMakeOption(val);
    if (val === OTHER_MANUFACTURER_VALUE) {
      updateField('make', customMake);
    } else {
      setCustomMake('');
      updateField('make', val);
    }
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (inFlightRef.current || submitting) return;

    setError(null);
    inFlightRef.current = true;
    setSubmitting(true);

    try {
      const effectiveMake =
        selectedMakeOption === OTHER_MANUFACTURER_VALUE
          ? customMake.trim()
          : selectedMakeOption.trim();

      if (
        !effectiveMake ||
        effectiveMake.length < 2 ||
        effectiveMake === OTHER_MANUFACTURER_VALUE ||
        (selectedMakeOption === OTHER_MANUFACTURER_VALUE &&
          effectiveMake.toLowerCase() === 'other')
      ) {
        setError('Please enter a valid manufacturer name (at least 2 characters).');
        return;
      }

      const cleanedAddress = (form.ownerAddress ?? '').trim();
      const cleanedIdNumber = (form.idProofNumber ?? '').trim();
      const cleanedIdType: IdProofType = cleanedIdNumber ? (form.idProofType ?? '') : '';

      // Enforce duplicate registration safeguard before automatic issuance
      let duplicateOverridePayload: CreateCertificateInput['duplicateOverride'] | undefined;
      if (duplicateMatch) {
        if (!showOverridePanel) {
          setError(
            `Duplicate vehicle registration ${duplicateMatch.displayRegNumber} is already linked to certificate ${duplicateMatch.existingCertificateNumber}. Automatic issuance is blocked. Use the Owner-Authorized Exception workflow below only if a verified exception is required.`
          );
          return;
        }
        if (!overrideOwnerPassword.trim()) {
          setError('Main Core Admin password is required to authorize a duplicate vehicle registration exception.');
          return;
        }
        if (overrideReason.trim().length < 8) {
          setError('Please enter a detailed written reason (at least 8 characters) for the duplicate registration exception.');
          return;
        }
        if (
          overrideAckCertNo.trim().toUpperCase() !==
          duplicateMatch.existingCertificateNumber.trim().toUpperCase()
        ) {
          setError(
            `Please type the exact existing certificate number (${duplicateMatch.existingCertificateNumber}) to acknowledge the existing record.`
          );
          return;
        }
        duplicateOverridePayload = {
          ownerPassword: overrideOwnerPassword,
          reason: overrideReason.trim(),
          acknowledgedCertificateNumber: overrideAckCertNo.trim(),
        };
      }

      const matchedCandidates =
        candidates && candidates.brand === selectedBrand ? candidates : null;

      const result = await api.createCertificate(
        {
          ...form,
          brand: selectedBrand,
          ownerAddress: cleanedAddress,
          idProofType: cleanedIdType,
          idProofNumber: cleanedIdNumber,
          make: effectiveMake,
          certificateNumber: matchedCandidates?.certificateNumber,
          scrappingRegNumber: matchedCandidates?.scrappingRegNumber,
          duplicateOverride: duplicateOverridePayload,
        },
        idempotencyKeyRef.current
      );

      // Authoritative persistence & Supabase PostgreSQL read-back confirmed!
      onCertificateCreated(result.certificate);

      // Automatically generate, open in a new tab, and download the official PDF strictly from saved database record
      let pdfMeta: {
        pdfFileName?: string;
        pdfBlobUrl?: string;
        popupBlocked?: boolean;
        pdfFailed?: boolean;
      } = {};
      try {
        if (lastBlobUrlRef.current) {
          URL.revokeObjectURL(lastBlobUrlRef.current);
          lastBlobUrlRef.current = null;
        }
        const generated = await openAndDownloadCertificatePdf(result.certificate, pdfBranding);
        lastBlobUrlRef.current = generated.blobUrl;
        pdfMeta = {
          pdfFileName: generated.fileName,
          pdfBlobUrl: generated.blobUrl,
          popupBlocked: !generated.openedInNewTab,
          pdfFailed: false,
        };
      } catch (pdfErr) {
        const reason = pdfErr instanceof Error ? pdfErr.message : 'pdf_generation_failed';
        void api.reportPdfFailure(result.certificate.id, reason).catch(() => undefined);
        pdfMeta = { popupBlocked: true, pdfFailed: true };
      }

      setLastIssued({
        ...result,
        ...pdfMeta,
      });

      // Completely wipe form state and rotate idempotency key ONLY after confirmed persistence
      idempotencyKeyRef.current = createIdempotencyKey();
      const resetForm = createInitialForm();
      setForm(resetForm);
      setSelectedMakeOption('');
      setCustomMake('');
      setDuplicateMatch(null);
      setShowOverridePanel(false);
      setOverrideOwnerPassword('');
      setOverrideReason('');
      setOverrideAckCertNo('');
      void loadCandidates(resetForm.issueDate, selectedBrand);
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) {
        setSessionExpired(true);
        setError('Your session has expired or is no longer valid. Please sign in again to issue certificates.');
      } else if (
        err instanceof ApiError &&
        err.status === 409 &&
        err.code === 'DUPLICATE_VEHICLE_REGISTRATION'
      ) {
        const existing = err.details?.existingCertificate as DuplicateRegistrationMatch | undefined;
        if (existing) {
          setDuplicateMatch(existing);
        }
        setOverrideOwnerPassword('');
        setError(err.message);
      } else if (
        err instanceof ApiError &&
        err.status === 403 &&
        err.code === 'SCRAP_ROUTE_PIN_REQUIRED'
      ) {
        setScrapRouteAuthorized(false);
        onScrapRouteAuthChange?.(false);
        setPinSuccess(null);
        setCandidates(null);
        setPinError('Scrap Root PIN verification is required before issuing Scrap Root certificates.');
      } else {
        setOverrideOwnerPassword('');
        setError(
          err instanceof ApiError
            ? err.message
            : 'Certificate issuance failed. Retrying will safely reuse the same idempotency key.'
        );
      }
    } finally {
      inFlightRef.current = false;
      setSubmitting(false);
    }
  };

  const isUnhidden = form.unhideChassisEngine === true;
  const isScrapRoute = selectedBrand === 'scrap_route';
  const lastIssuedBrand = lastIssued ? getCertificateBrand(lastIssued.certificate) : 'parivahan';

  return (
    <div className="bg-white border border-slate-200 rounded-xl p-4 sm:p-8 w-full min-w-0">
      {/* Two-Brand Certificate Type Selector */}
      <div className="mb-6">
        <div className="flex flex-wrap items-center justify-between gap-2 mb-2.5">
          <span className="text-xs font-bold uppercase tracking-wider text-slate-500">
            Select Certificate Brand
          </span>
          {isScrapRoute && scrapRouteAuthorized && (
            <button
              type="button"
              onClick={() => void handleLockScrapRoute()}
              disabled={lockingScrapRoute}
              className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md border border-slate-300 bg-white hover:bg-slate-50 text-xs font-semibold text-slate-700 cursor-pointer disabled:opacity-50"
            >
              <Lock className="w-3.5 h-3.5 text-slate-500" />
              {lockingScrapRoute ? 'Locking...' : 'Lock Scrap Root'}
            </button>
          )}
        </div>
        <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 min-w-0">
          <button
            type="button"
            onClick={() => handleSelectBrand('parivahan')}
            className={`text-left p-3.5 sm:p-4 rounded-xl border-2 transition-all cursor-pointer min-w-0 ${
              !isScrapRoute
                ? 'border-[#0B1F3A] bg-slate-50/80 shadow-xs'
                : 'border-slate-200 bg-white hover:border-slate-300'
            }`}
          >
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="font-display font-bold text-sm text-[#0B1F3A]">
                Parivahan Scrappers Certificate
              </span>
              <span className="text-[10px] font-bold uppercase tracking-wider px-2 py-0.5 rounded bg-blue-50 text-[#0B1F3A] border border-blue-200 shrink-0">
                Default
              </span>
            </div>
            <p className="text-xs text-slate-600 mt-1">
              Standard issuance · Numbers <span className="font-mono font-semibold">PS/YY/R...</span> · No PIN required
            </p>
          </button>

          <button
            type="button"
            onClick={() => handleSelectBrand('scrap_route')}
            className={`text-left p-3.5 sm:p-4 rounded-xl border-2 transition-all cursor-pointer min-w-0 ${
              isScrapRoute
                ? 'border-[#065F46] bg-emerald-50/60 shadow-xs'
                : 'border-slate-200 bg-white hover:border-slate-300'
            }`}
          >
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="font-display font-bold text-sm text-[#065F46]">
                Scrap Root Certificate
              </span>
              {scrapRouteAuthorized ? (
                <span className="inline-flex items-center gap-1 text-[10px] font-bold uppercase tracking-wider px-2 py-0.5 rounded bg-emerald-100 text-emerald-900 border border-emerald-200 shrink-0">
                  <ShieldCheck className="w-3 h-3" />
                  Unlocked
                </span>
              ) : (
                <span className="inline-flex items-center gap-1 text-[10px] font-bold uppercase tracking-wider px-2 py-0.5 rounded bg-amber-50 text-amber-900 border border-amber-200 shrink-0">
                  <Lock className="w-3 h-3" />
                  PIN Protected
                </span>
              )}
            </div>
            <p className="text-xs text-slate-600 mt-1">
              Dedicated Scrap Root branding · Numbers{' '}
              <span className="font-mono font-semibold">SR/YY/R...</span> · Private PIN required
            </p>
          </button>
        </div>
      </div>

      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4 pb-6 border-b border-slate-200 min-w-0">
        <div className="min-w-0">
          <h2 className="font-display text-lg sm:text-xl font-bold text-[#0B1F3A] wrap-safe">
            {isScrapRoute
              ? 'Make New Scrap Root Certificate'
              : 'Make New Parivahan Scrappers Certificate'}
          </h2>
          <p className="text-xs sm:text-sm text-slate-600 mt-1">
            {isScrapRoute
              ? 'Separate Scrap Root numbering pool and standalone Scrap Root PDF template.'
              : 'Numbers are generated cryptographically and reserved atomically upon issuance.'}
          </p>
        </div>

        {/* Cryptographic Candidate Preview + Non-Consuming Refresh */}
        {!isScrapRouteLocked && (
          <div className="flex items-center justify-between sm:justify-start gap-3 bg-slate-50 border border-slate-200 rounded-lg px-3.5 sm:px-4 py-2.5 w-full sm:w-auto min-w-0">
            <div className="text-xs min-w-0">
              <div className="text-slate-500">
                {isScrapRoute ? 'Next Scrap Root Numbers' : 'Next Available Numbers'}
              </div>
              <div className="font-mono font-semibold text-[#0B1F3A] mt-0.5 tabular-nums flex flex-wrap items-center gap-x-2 gap-y-0.5 wrap-safe">
                {loadingCandidates && !candidates ? (
                  <span>Generating...</span>
                ) : candidateError && !candidates ? (
                  <span className="font-sans font-medium text-red-700">{candidateError}</span>
                ) : candidates ? (
                  <>
                    <span>{candidates.certificateNumber}</span>
                    <span className="text-slate-300 hidden xs:inline">/</span>
                    <span className="text-[#059669]">{candidates.scrappingRegNumber}</span>
                  </>
                ) : (
                  <span className="font-sans font-medium text-amber-800">Numbers unavailable</span>
                )}
              </div>
              {candidateError && candidates && (
                <p className="text-[11px] font-sans text-red-700 mt-0.5 wrap-safe">{candidateError}</p>
              )}
            </div>
            {candidateError ? (
              <button
                type="button"
                onClick={() =>
                  void loadCandidates(
                    form.issueDate,
                    selectedBrand,
                    candidates
                      ? {
                          certNumber: candidates.certificateNumber,
                          regNumber: candidates.scrappingRegNumber,
                        }
                      : undefined,
                    { isManualRefresh: true }
                  )
                }
                disabled={loadingCandidates || submitting}
                className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-md border border-red-300 bg-white hover:bg-red-50 text-xs font-semibold text-red-700 transition-colors disabled:opacity-50 cursor-pointer whitespace-nowrap shrink-0"
              >
                <RefreshCw className={`w-3.5 h-3.5 ${loadingCandidates ? 'animate-spin' : ''}`} />
                Retry
              </button>
            ) : (
              <button
                type="button"
                onClick={() =>
                  void loadCandidates(
                    form.issueDate,
                    selectedBrand,
                    candidates
                      ? {
                          certNumber: candidates.certificateNumber,
                          regNumber: candidates.scrappingRegNumber,
                        }
                      : undefined,
                    { isManualRefresh: true }
                  )
                }
                disabled={loadingCandidates || submitting}
                title="Generate a fresh unique random certificate and registration number pair"
                aria-label="Generate fresh unique certificate and registration numbers"
                className="p-2 rounded-md border border-slate-300 bg-white hover:bg-slate-100 text-slate-700 transition-colors disabled:opacity-50 cursor-pointer shrink-0"
              >
                <RefreshCw className={`w-4 h-4 ${loadingCandidates ? 'animate-spin' : ''}`} />
              </button>
            )}
          </div>
        )}
      </div>

      {/* Scrap Root PIN Verified Confirmation Banner */}
      {isScrapRoute && scrapRouteAuthorized && pinSuccess && (
        <div
          role="status"
          className="mt-6 p-3.5 rounded-lg bg-emerald-50 border border-emerald-200 text-emerald-950 text-sm flex items-center justify-between gap-3"
        >
          <div className="flex items-center gap-2.5">
            <ShieldCheck className="w-4 h-4 text-[#059669] shrink-0" />
            <span className="font-medium">{pinSuccess}</span>
          </div>
          <button
            type="button"
            onClick={() => setPinSuccess(null)}
            className="p-1 rounded-md text-emerald-700 hover:bg-emerald-100 cursor-pointer shrink-0"
            aria-label="Dismiss Scrap Root unlock confirmation"
          >
            <X className="w-4 h-4" />
          </button>
        </div>
      )}

      {/* Confirmed Issuance Banner with Automatic PDF Status & Fallbacks */}
      {lastIssued && (
        <div className="mt-6 p-3.5 sm:p-4 rounded-lg bg-emerald-50 border border-emerald-200 flex flex-col sm:flex-row sm:items-center justify-between gap-4 min-w-0">
          <div className="flex items-start gap-3 min-w-0">
            <CheckCircle2 className="w-5 h-5 text-[#059669] shrink-0 mt-0.5" />
            <div className="text-sm min-w-0 wrap-safe">
              <p className="font-semibold text-emerald-950">
                {lastIssued.pdfFailed
                  ? 'Certificate Saved — Click Download PDF to Retry PDF Export'
                  : `${lastIssuedBrand === 'scrap_route' ? 'Scrap Root' : 'Parivahan Scrappers'} Certificate Issued & PDF Generated (${lastIssued.pdfFileName ?? 'Official PDF'})`}
              </p>
              <p className="text-emerald-900 mt-0.5 font-mono text-xs tabular-nums wrap-safe">
                {lastIssued.certificate.certificateNumber} · {lastIssued.certificate.scrappingRegNumber} ·{' '}
                {lastIssued.certificate.ownerName} ({lastIssued.certificate.vehicleRegNumber}) · Committed in{' '}
                {lastIssued.persistenceMs}ms
              </p>
              {lastIssued.pdfFailed ? (
                <p className="text-xs text-amber-800 mt-1">
                  The certificate is safely stored in Supabase PostgreSQL, but automatic PDF export encountered an error. Use{' '}
                  <strong>Download PDF</strong> or <strong>Preview &amp; QR</strong> below.
                </p>
              ) : lastIssued.popupBlocked ? (
                <p className="text-xs text-amber-800 mt-1">
                  Your browser blocked automatic new-tab opening. Use <strong>Open PDF</strong> or{' '}
                  <strong>Download PDF</strong> below.
                </p>
              ) : null}
            </div>
          </div>
          <div className="flex flex-wrap items-center gap-2 shrink-0">
            {lastIssued.pdfBlobUrl && (
              <a
                href={lastIssued.pdfBlobUrl}
                target="_blank"
                rel="noopener noreferrer"
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-semibold bg-[#0B1F3A] hover:bg-[#132f57] text-white transition-colors whitespace-nowrap"
              >
                <ExternalLink className="w-3.5 h-3.5" />
                Open PDF
              </a>
            )}
            <button
              type="button"
              disabled={downloadingLastPdf}
              onClick={() => {
                if (downloadingLastPdf || !lastIssued) return;
                setDownloadingLastPdf(true);
                setError(null);
                void (async () => {
                  try {
                    const res = await api.getCertificateById(lastIssued.certificate.id);
                    const fresh = res?.certificate;
                    if (
                      !fresh ||
                      fresh.id !== lastIssued.certificate.id ||
                      fresh.certificateNumber.trim().toUpperCase() !==
                        lastIssued.certificate.certificateNumber.trim().toUpperCase()
                    ) {
                      throw new Error(
                        'Authoritative record mismatch detected. PDF download was stopped to protect accuracy.'
                      );
                    }
                    await downloadCertificatePdf(fresh, pdfBranding);
                  } catch (err) {
                    setError(
                      err instanceof Error
                        ? err.message
                        : 'Unable to fetch the authoritative certificate record for PDF download. Please retry.'
                    );
                  } finally {
                    setDownloadingLastPdf(false);
                  }
                })();
              }}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-semibold bg-[#059669] hover:bg-[#047857] text-white transition-colors cursor-pointer whitespace-nowrap disabled:opacity-60"
            >
              <Download className="w-3.5 h-3.5" />
              {downloadingLastPdf ? 'Verifying...' : 'Download PDF'}
            </button>
            <button
              type="button"
              onClick={() => onPreviewCertificate(lastIssued.certificate)}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-semibold bg-white border border-emerald-300 text-emerald-900 hover:bg-emerald-100 transition-colors cursor-pointer whitespace-nowrap"
            >
              <Eye className="w-3.5 h-3.5" />
              Preview &amp; QR
            </button>
          </div>
        </div>
      )}

      {(error || sessionExpired) && (
        <div
          role="alert"
          className="mt-6 p-4 rounded-lg bg-red-50 border border-red-200 text-red-800 text-sm flex flex-col sm:flex-row sm:items-center justify-between gap-3"
        >
          <div className="flex items-start gap-2.5">
            <AlertCircle className="w-4 h-4 shrink-0 mt-0.5 text-red-600" />
            <span>
              {error ??
                'Your Maker session has expired or is invalid. Please sign in again to continue.'}
            </span>
          </div>
          {sessionExpired && onSessionExpired && (
            <button
              type="button"
              onClick={onSessionExpired}
              className="inline-flex items-center justify-center px-3.5 py-1.5 rounded-lg bg-red-700 hover:bg-red-800 text-white text-xs font-semibold transition-colors cursor-pointer whitespace-nowrap shrink-0"
            >
              Sign In Again
            </button>
          )}
        </div>
      )}

      {isScrapRouteLocked ? (
        <div className="mt-6 max-w-lg mx-auto rounded-xl border border-emerald-200 bg-emerald-50/40 p-4 sm:p-6 min-w-0">
          <div className="flex items-start gap-3 min-w-0">
            <div className="w-10 h-10 rounded-lg bg-[#065F46] text-white flex items-center justify-center shrink-0">
              <KeyRound className="w-5 h-5" />
            </div>
            <div className="min-w-0">
              <h3 className="font-display font-bold text-base text-[#0B1F3A] wrap-safe">
                Scrap Root Private PIN Required
              </h3>
              <p className="text-xs text-slate-600 mt-1 leading-relaxed">
                Enter the private Scrap Root PIN to unlock Scrap Root certificate issuance
                (<span className="font-mono">SR/YY/R...</span>). Verification is checked securely on
                the server without signing you out.
              </p>
            </div>
          </div>

          {(scrapRoutePinStatus === 'missing' || (!scrapRoutePinStatus && !scrapRoutePinConfigured)) && (
            <div className="mt-4 p-3 rounded-lg bg-amber-50 border border-amber-200 text-amber-900 text-xs leading-relaxed wrap-safe">
              <strong>Server Environment Variable Missing:</strong>{' '}
              <code className="font-mono">SCRAP_ROUTE_PIN</code> is not configured on this deployment.
              Add <code className="font-mono">SCRAP_ROUTE_PIN</code> in your{' '}
              <strong>server environment variables</strong> and trigger a fresh redeploy. (This is a
              server configuration issue, not an incorrect PIN.)
            </div>
          )}

          {scrapRoutePinStatus === 'invalid_format' && (
            <div className="mt-4 p-3 rounded-lg bg-amber-50 border border-amber-200 text-amber-900 text-xs leading-relaxed wrap-safe">
              <strong>Server Configuration Format Error:</strong>{' '}
              <code className="font-mono">SCRAP_ROUTE_PIN</code> is set to an invalid hash format.
              Update it in your server environment variables to a plain PIN or valid salted{' '}
              <code className="font-mono">scrypt$salt$key</code> hash and redeploy.
            </div>
          )}

          {pinError && (
            <div
              role="alert"
              className={`mt-4 p-3 rounded-lg border text-xs flex items-start gap-2 wrap-safe ${
                pinErrorCode === 'SCRAP_ROUTE_PIN_UNCONFIGURED' ||
                pinErrorCode === 'SCRAP_ROUTE_PIN_INVALID_CONFIG'
                  ? 'bg-amber-50 border-amber-300 text-amber-900'
                  : 'bg-red-50 border-red-200 text-red-800'
              }`}
            >
              <AlertCircle
                className={`w-4 h-4 shrink-0 mt-0.5 ${
                  pinErrorCode === 'SCRAP_ROUTE_PIN_UNCONFIGURED' ||
                  pinErrorCode === 'SCRAP_ROUTE_PIN_INVALID_CONFIG'
                    ? 'text-amber-600'
                    : 'text-red-600'
                }`}
              />
              <div className="min-w-0">
                <div className="font-semibold mb-0.5">
                  {pinErrorCode === 'SCRAP_ROUTE_PIN_UNCONFIGURED'
                    ? 'Missing Server Configuration (HTTP 503)'
                    : pinErrorCode === 'SCRAP_ROUTE_PIN_INVALID_CONFIG'
                      ? 'Invalid Server PIN Configuration (HTTP 500)'
                      : pinErrorCode === 'SCRAP_ROUTE_PIN_INVALID'
                        ? 'Incorrect Scrap Root PIN (HTTP 401)'
                        : pinErrorCode === 'SCRAP_ROUTE_PIN_RATE_LIMITED'
                          ? 'PIN Verification Temporarily Paused (HTTP 429)'
                          : 'Verification Error'}
                </div>
                <span>{pinError}</span>
              </div>
            </div>
          )}

          <form onSubmit={handleVerifyScrapRoutePin} className="mt-4 space-y-3">
            <div>
              <label className="block text-xs font-medium text-slate-700 mb-1.5">
                Scrap Root Private PIN
              </label>
              <input
                type="password"
                required
                autoFocus
                autoComplete="off"
                autoCapitalize="none"
                autoCorrect="off"
                spellCheck={false}
                value={pinInput}
                onChange={(e) => setPinInput(e.target.value)}
                placeholder="Enter private Scrap Root PIN"
                className="w-full px-3.5 py-2.5 rounded-lg border border-slate-300 bg-white text-sm font-mono focus:outline-none focus:ring-2 focus:ring-[#065F46] focus:border-[#065F46]"
              />
            </div>

            <div className="flex flex-col-reverse sm:flex-row sm:items-center sm:justify-between gap-2 pt-1">
              <button
                type="button"
                onClick={() => handleSelectBrand('parivahan')}
                className="w-full sm:w-auto px-3.5 py-2.5 sm:py-2 rounded-lg border border-slate-300 bg-white hover:bg-slate-50 text-xs font-semibold text-slate-700 cursor-pointer"
              >
                Back to Parivahan Scrappers
              </button>
              <button
                type="submit"
                disabled={verifyingPin || !pinInput.trim()}
                className="w-full sm:w-auto inline-flex items-center justify-center gap-1.5 px-4 py-2.5 sm:py-2 rounded-lg bg-[#065F46] hover:bg-[#064E3B] text-white text-xs font-semibold transition-colors disabled:opacity-50 cursor-pointer"
              >
                <ShieldCheck className="w-4 h-4 shrink-0" />
                {verifyingPin ? 'Verifying PIN...' : 'Unlock Scrap Root Mode'}
              </button>
            </div>
          </form>
        </div>
      ) : (
      <form onSubmit={handleSubmit} className="mt-6 space-y-8">
        {/* Section 1: Issuance & Handover Dates */}
        <div>
          <h3 className="text-sm font-bold text-[#0B1F3A] mb-4">
            01. Certificate Issuance Dates
          </h3>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
            <div>
              <label className="block text-xs font-medium text-slate-700 mb-1.5">
                Issue Date <span className="text-red-600">*</span>
              </label>
              <input
                type="date"
                required
                value={form.issueDate}
                onChange={(e) => updateField('issueDate', e.target.value)}
                className="w-full px-3 py-2 rounded-lg border border-slate-300 text-sm font-mono focus:outline-none focus:ring-2 focus:ring-[#059669]"
              />
            </div>
            <div>
              <label className="block text-xs font-medium text-slate-700 mb-1.5">
                Vehicle Handover Date <span className="text-red-600">*</span>
              </label>
              <input
                type="date"
                required
                value={form.handoverDate}
                onChange={(e) => updateField('handoverDate', e.target.value)}
                className="w-full px-3 py-2 rounded-lg border border-slate-300 text-sm font-mono focus:outline-none focus:ring-2 focus:ring-[#059669]"
              />
            </div>
          </div>
        </div>

        {/* Section 2: Owner Particulars */}
        <div className="pt-6 border-t border-slate-200">
          <h3 className="text-sm font-bold text-[#0B1F3A] mb-4">
            02. Registered Vehicle Owner Particulars
          </h3>
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-4">
            <div>
              <label className="block text-xs font-medium text-slate-700 mb-1.5">
                Owner Full Name <span className="text-red-600">*</span>
              </label>
              <input
                type="text"
                required
                minLength={2}
                value={form.ownerName}
                onChange={(e) => updateField('ownerName', e.target.value)}
                placeholder="As per RC / ID proof"
                className="w-full px-3 py-2 rounded-lg border border-slate-300 text-sm focus:outline-none focus:ring-2 focus:ring-[#059669]"
              />
            </div>

            <div>
              <label className="block text-xs font-medium text-slate-700 mb-1.5">
                ID Proof Type <span className="text-slate-400 font-normal">(Optional)</span>
              </label>
              <select
                value={form.idProofType ?? ''}
                onChange={(e) => updateField('idProofType', e.target.value as IdProofType)}
                className="w-full px-3 py-2 rounded-lg border border-slate-300 text-sm bg-white focus:outline-none focus:ring-2 focus:ring-[#059669]"
              >
                {ID_PROOF_OPTIONS.map((opt) => (
                  <option key={opt.value || 'none'} value={opt.value}>
                    {opt.label}
                  </option>
                ))}
              </select>
            </div>

            <div>
              <label className="block text-xs font-medium text-slate-700 mb-1.5">
                ID Proof Number <span className="text-slate-400 font-normal">(Optional)</span>
              </label>
              <input
                type="text"
                value={form.idProofNumber ?? ''}
                onChange={(e) => updateField('idProofNumber', e.target.value.toUpperCase())}
                placeholder="Optional — never shown publicly"
                className="w-full px-3 py-2 rounded-lg border border-slate-300 text-sm font-mono focus:outline-none focus:ring-2 focus:ring-[#059669]"
              />
            </div>

            <div className="sm:col-span-2 lg:col-span-3">
              <label className="block text-xs font-medium text-slate-700 mb-1.5">
                Residential Address <span className="text-slate-400 font-normal">(Optional)</span>
              </label>
              <input
                type="text"
                value={form.ownerAddress ?? ''}
                onChange={(e) => updateField('ownerAddress', e.target.value)}
                placeholder="Optional — House/Flat No., Street, City, State, PIN"
                className="w-full px-3 py-2 rounded-lg border border-slate-300 text-sm focus:outline-none focus:ring-2 focus:ring-[#059669]"
              />
            </div>
          </div>
        </div>

        {/* Section 3: Vehicle Particulars */}
        <div className="pt-6 border-t border-slate-200">
          <h3 className="text-sm font-bold text-[#0B1F3A] mb-4">
            03. Vehicle Technical Particulars
          </h3>
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-4">
            <div>
              <label className="block text-xs font-medium text-slate-700 mb-1.5">
                RC Number (Vehicle Number) <span className="text-red-600">*</span>
              </label>
              <input
                type="text"
                required
                minLength={4}
                value={form.vehicleRegNumber}
                onChange={(e) => updateField('vehicleRegNumber', e.target.value.toUpperCase())}
                onBlur={(e) => void handleCheckVehicleRegistration(e.target.value)}
                placeholder="e.g. DL01AB1234"
                className={`w-full px-3 py-2 rounded-lg border text-sm font-mono uppercase focus:outline-none focus:ring-2 ${
                  duplicateMatch
                    ? 'border-amber-500 bg-amber-50/40 focus:ring-amber-500'
                    : 'border-slate-300 focus:ring-[#059669]'
                }`}
              />
              {checkingReg && (
                <p className="mt-1 text-[11px] text-slate-500">
                  Checking permanent registration registry...
                </p>
              )}
              {duplicateMatch && !checkingReg && (
                <p className="mt-1 text-[11px] font-semibold text-amber-800">
                  Already issued on {duplicateMatch.existingCertificateNumber} (
                  {duplicateMatch.existingStatus === 'SOFT_DELETED'
                    ? 'ARCHIVED'
                    : duplicateMatch.existingStatus}
                  )
                </p>
              )}
            </div>

            <div>
              <label className="block text-xs font-medium text-slate-700 mb-1.5">
                Make / Manufacturer <span className="text-red-600">*</span>
              </label>
              <select
                required
                value={selectedMakeOption}
                onChange={(e) => handleMakeDropdownChange(e.target.value)}
                className="w-full px-3 py-2 rounded-lg border border-slate-300 text-sm bg-white focus:outline-none focus:ring-2 focus:ring-[#059669]"
              >
                <option value="">-- Select Manufacturer --</option>
                {COMMON_MANUFACTURERS.map((brand) => (
                  <option key={brand} value={brand}>
                    {brand}
                  </option>
                ))}
                <option value={OTHER_MANUFACTURER_VALUE}>Other</option>
              </select>
              {selectedMakeOption === OTHER_MANUFACTURER_VALUE && (
                <div className="mt-2">
                  <label
                    htmlFor="create-custom-manufacturer"
                    className="block text-xs font-medium text-slate-700 mb-1"
                  >
                    Enter Manufacturer Name <span className="text-red-600">*</span>
                  </label>
                  <input
                    id="create-custom-manufacturer"
                    name="customManufacturerName"
                    type="text"
                    required
                    minLength={2}
                    value={customMake}
                    onChange={(e) => {
                      setCustomMake(e.target.value);
                      updateField('make', e.target.value);
                    }}
                    placeholder="Enter Manufacturer Name"
                    className="w-full px-3 py-2 rounded-lg border border-slate-300 text-sm focus:outline-none focus:ring-2 focus:ring-[#059669]"
                  />
                </div>
              )}
            </div>

            <div>
              <label className="block text-xs font-medium text-slate-700 mb-1.5">
                Model / Variant <span className="text-red-600">*</span>
              </label>
              <input
                type="text"
                required
                value={form.model}
                onChange={(e) => updateField('model', e.target.value)}
                placeholder="e.g. Activa 6G / Splendor / Swift"
                className="w-full px-3 py-2 rounded-lg border border-slate-300 text-sm focus:outline-none focus:ring-2 focus:ring-[#059669]"
              />
            </div>

            <div>
              <label className="block text-xs font-medium text-slate-700 mb-1.5">
                Year of Manufacture <span className="text-red-600">*</span>
              </label>
              <input
                type="number"
                required
                min={1950}
                max={new Date().getFullYear() + 1}
                value={form.manufactureYear}
                onChange={(e) => updateField('manufactureYear', Number(e.target.value))}
                className="w-full px-3 py-2 rounded-lg border border-slate-300 text-sm font-mono focus:outline-none focus:ring-2 focus:ring-[#059669]"
              />
            </div>

            <div>
              <label className="block text-xs font-medium text-slate-700 mb-1.5">
                Chassis Number (VIN) <span className="text-red-600">*</span>
              </label>
              <input
                type="text"
                required
                minLength={6}
                value={form.chassisNumber}
                onChange={(e) => updateField('chassisNumber', e.target.value.toUpperCase())}
                placeholder="Enter full Chassis Number"
                className="w-full px-3 py-2 rounded-lg border border-slate-300 text-sm font-mono uppercase focus:outline-none focus:ring-2 focus:ring-[#059669]"
              />
              {form.chassisNumber.trim().length > 0 && (
                <p className="mt-1 text-[11px] font-mono text-slate-500">
                  Certificate prints:{' '}
                  <span className="font-semibold text-[#0B1F3A]">
                    {formatChassisOrEngine(form.chassisNumber, isUnhidden)}
                  </span>
                </p>
              )}
            </div>

            <div>
              <label className="block text-xs font-medium text-slate-700 mb-1.5">
                Engine Number <span className="text-red-600">*</span>
              </label>
              <input
                type="text"
                required
                minLength={5}
                value={form.engineNumber}
                onChange={(e) => updateField('engineNumber', e.target.value.toUpperCase())}
                placeholder="Enter full Engine Number"
                className="w-full px-3 py-2 rounded-lg border border-slate-300 text-sm font-mono uppercase focus:outline-none focus:ring-2 focus:ring-[#059669]"
              />
              {form.engineNumber.trim().length > 0 && (
                <p className="mt-1 text-[11px] font-mono text-slate-500">
                  Certificate prints:{' '}
                  <span className="font-semibold text-[#0B1F3A]">
                    {formatChassisOrEngine(form.engineNumber, isUnhidden)}
                  </span>
                </p>
              )}
            </div>

            <div>
              <label className="block text-xs font-medium text-slate-700 mb-1.5">
                Vehicle Type <span className="text-slate-400">(Optional)</span>
              </label>
              <input
                type="text"
                value={form.vehicleType ?? ''}
                onChange={(e) => updateField('vehicleType', e.target.value)}
                placeholder="e.g., Car, Two-Wheeler, LMV"
                maxLength={60}
                className="w-full px-3 py-2 rounded-lg border border-slate-300 text-sm focus:outline-none focus:ring-2 focus:ring-[#059669]"
              />
            </div>

            <div>
              <label className="block text-xs font-medium text-slate-700 mb-1.5">
                Vehicle Condition <span className="text-slate-400">(Optional)</span>
              </label>
              <input
                type="text"
                value={form.vehicleCondition ?? ''}
                onChange={(e) => updateField('vehicleCondition', e.target.value)}
                placeholder="e.g., ELV / Scrap, Damaged"
                maxLength={80}
                className="w-full px-3 py-2 rounded-lg border border-slate-300 text-sm focus:outline-none focus:ring-2 focus:ring-[#059669]"
              />
            </div>

            <div>
              <label className="block text-xs font-medium text-slate-700 mb-1.5">
                City <span className="text-slate-400">(Optional)</span>
              </label>
              <input
                type="text"
                value={form.city ?? ''}
                onChange={(e) => updateField('city', e.target.value)}
                placeholder="e.g., New Delhi, Jaipur"
                maxLength={100}
                className="w-full px-3 py-2 rounded-lg border border-slate-300 text-sm focus:outline-none focus:ring-2 focus:ring-[#059669]"
              />
            </div>

            {/* Chassis & Engine Unhide Toggle */}
            <div className="sm:col-span-2 lg:col-span-3">
              <label className="flex items-start gap-3 p-3.5 rounded-lg border border-slate-200 bg-slate-50 cursor-pointer hover:bg-slate-100/70 transition-colors">
                <input
                  type="checkbox"
                  checked={isUnhidden}
                  onChange={(e) => updateField('unhideChassisEngine', e.target.checked)}
                  className="mt-0.5 h-4 w-4 rounded border-slate-300 text-[#059669] focus:ring-[#059669] cursor-pointer"
                />
                <div className="text-xs">
                  <div className="font-semibold text-[#0B1F3A] flex items-center gap-1.5">
                    {isUnhidden ? (
                      <Eye className="w-3.5 h-3.5 text-[#059669]" />
                    ) : (
                      <EyeOff className="w-3.5 h-3.5 text-slate-500" />
                    )}
                    <span>Unhide full Chassis &amp; Engine Number on Certificate &amp; PDF</span>
                  </div>
                  <p className="text-slate-600 mt-0.5">
                    Leave unticked to hide both ends as{' '}
                    <span className="font-mono font-semibold">XXXX...XX</span> (default). Tick this
                    box if you need the full unmasked Chassis &amp; Engine numbers printed.
                  </p>
                </div>
              </label>
            </div>

            <div className="sm:col-span-2 lg:col-span-3">
              <label className="block text-xs font-medium text-slate-700 mb-1.5">
                Remarks / Inspection Notes <span className="text-slate-400 font-normal">(Optional)</span>
              </label>
              <input
                type="text"
                value={form.remarks ?? ''}
                onChange={(e) => updateField('remarks', e.target.value)}
                placeholder="e.g. Physical chassis plate cut and verified, RC surrendered"
                className="w-full px-3 py-2 rounded-lg border border-slate-300 text-sm focus:outline-none focus:ring-2 focus:ring-[#059669]"
              />
            </div>
          </div>
        </div>

        {/* Duplicate Vehicle Registration Protection & Owner-Authorized Exception Panel */}
        {duplicateMatch && (
          <div
            role="alert"
            className="rounded-xl border-2 border-amber-300 bg-amber-50/70 p-5 space-y-4"
          >
            <div className="flex items-start gap-3">
              <AlertTriangle className="w-5 h-5 text-amber-700 shrink-0 mt-0.5" />
              <div className="space-y-1.5 text-xs text-amber-950 flex-1">
                <div className="font-display font-bold text-sm text-amber-950">
                  Duplicate Vehicle Registration Number Detected — Automatic Issuance Stopped
                </div>
                <p className="leading-relaxed">
                  Registration number{' '}
                  <span className="font-mono font-bold">{duplicateMatch.displayRegNumber}</span>{' '}
                  (normalized key <span className="font-mono">{duplicateMatch.normalizedRegNumber}</span>) is
                  permanently linked to an existing certificate in Supabase PostgreSQL. A single vehicle
                  registration number cannot automatically receive multiple scrapping certificates.
                </p>
                <div className="grid grid-cols-1 sm:grid-cols-3 gap-2 p-3 rounded-lg bg-white border border-amber-200 mt-2">
                  <div>
                    <div className="text-[11px] text-slate-500">Existing Certificate</div>
                    <div className="font-mono font-bold text-[#0B1F3A]">
                      {duplicateMatch.existingCertificateNumber}
                    </div>
                  </div>
                  <div>
                    <div className="text-[11px] text-slate-500">Brand &amp; Status</div>
                    <div className="font-semibold text-slate-800">
                      {duplicateMatch.existingBrand === 'scrap_route'
                        ? 'Scrap Root'
                        : 'Parivahan Scrappers'}{' '}
                      ·{' '}
                      {duplicateMatch.existingStatus === 'SOFT_DELETED'
                        ? 'ARCHIVED'
                        : duplicateMatch.existingStatus}
                    </div>
                  </div>
                  <div>
                    <div className="text-[11px] text-slate-500">Issued Date</div>
                    <div className="font-mono text-slate-800">{duplicateMatch.existingIssueDate}</div>
                  </div>
                  <div className="sm:col-span-2">
                    <div className="text-[11px] text-slate-500">Original Owner</div>
                    <div className="font-semibold text-slate-900">
                      {duplicateMatch.existingOwnerName}
                    </div>
                  </div>
                  <div>
                    <div className="text-[11px] text-slate-500">Vehicle</div>
                    <div className="text-slate-800">{duplicateMatch.existingVehicleSummary}</div>
                  </div>
                </div>
              </div>
            </div>

            <div className="flex flex-wrap items-center justify-between gap-2 pt-2 border-t border-amber-200">
              <p className="text-[11px] text-amber-900">
                Verify the RC number above, or request an Owner-Authorized Exception (Main Core
                Admin password + written reason required; original record is never overwritten).
              </p>
              <button
                type="button"
                onClick={() => setShowOverridePanel((prev) => !prev)}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-amber-400 bg-white hover:bg-amber-100 text-xs font-semibold text-amber-950 cursor-pointer"
              >
                <KeyRound className="w-3.5 h-3.5" />
                {showOverridePanel
                  ? 'Cancel Owner Exception'
                  : 'Owner-Authorized Exception Workflow'}
              </button>
            </div>

            {showOverridePanel && (
              <div className="p-4 rounded-lg bg-white border border-amber-300 space-y-3">
                <div className="text-xs font-bold text-[#0B1F3A]">
                  Owner-Authorized Duplicate Registration Exception
                </div>
                <p className="text-[11px] text-slate-600 leading-relaxed">
                  Approving this exception creates a brand-new separate certificate with a new
                  certificate number, preserves{' '}
                  <span className="font-mono font-semibold">
                    {duplicateMatch.existingCertificateNumber}
                  </span>{' '}
                  untouched, and records a permanent audit entry.
                </p>
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                  <div>
                    <label className="block text-xs font-medium text-slate-700 mb-1">
                      Main Core Admin Password <span className="text-red-600">*</span>
                    </label>
                    <input
                      type="password"
                      autoComplete="off"
                      value={overrideOwnerPassword}
                      onChange={(e) => setOverrideOwnerPassword(e.target.value)}
                      placeholder="Enter Main Core Admin password"
                      className="w-full px-3 py-2 rounded-lg border border-slate-300 text-sm focus:outline-none focus:ring-2 focus:ring-amber-500"
                    />
                  </div>
                  <div>
                    <label className="block text-xs font-medium text-slate-700 mb-1">
                      Acknowledge Existing Cert No.{' '}
                      <span className="font-mono font-semibold text-[#0B1F3A]">
                        ({duplicateMatch.existingCertificateNumber})
                      </span>{' '}
                      <span className="text-red-600">*</span>
                    </label>
                    <input
                      type="text"
                      value={overrideAckCertNo}
                      onChange={(e) => setOverrideAckCertNo(e.target.value.toUpperCase())}
                      placeholder={duplicateMatch.existingCertificateNumber}
                      className="w-full px-3 py-2 rounded-lg border border-slate-300 text-sm font-mono uppercase focus:outline-none focus:ring-2 focus:ring-amber-500"
                    />
                  </div>
                  <div className="sm:col-span-2">
                    <label className="block text-xs font-medium text-slate-700 mb-1">
                      Written Exception Reason (min. 8 characters){' '}
                      <span className="text-red-600">*</span>
                    </label>
                    <input
                      type="text"
                      value={overrideReason}
                      onChange={(e) => setOverrideReason(e.target.value)}
                      placeholder="e.g. Prior certificate cancelled due to RC transfer; issuing verified replacement record"
                      className="w-full px-3 py-2 rounded-lg border border-slate-300 text-sm focus:outline-none focus:ring-2 focus:ring-amber-500"
                    />
                  </div>
                </div>
              </div>
            )}
          </div>
        )}

        {/* Form Actions */}
        <div className="pt-6 border-t border-slate-200 flex flex-col sm:flex-row sm:items-center justify-between gap-4 min-w-0">
          <p className="text-xs text-slate-500 leading-relaxed min-w-0">
            Issuance computes a canonical SHA-256 digest, verifies registration uniqueness
            atomically, confirms PostgreSQL read-back, and prevents duplicate commits via
            idempotency protection.
          </p>
          <div className="flex flex-col-reverse sm:flex-row items-stretch sm:items-center gap-2.5 w-full sm:w-auto sm:justify-end shrink-0">
            <button
              type="button"
              onClick={handleResetForm}
              disabled={submitting}
              className="w-full sm:w-auto inline-flex items-center justify-center gap-1.5 px-4 py-2.5 rounded-lg border border-slate-300 bg-white hover:bg-slate-50 text-slate-700 font-semibold text-xs sm:text-sm transition-colors disabled:opacity-50 sm:whitespace-nowrap cursor-pointer"
            >
              <RotateCcw className="w-3.5 h-3.5 shrink-0" />
              Clear Form
            </button>
            <button
              type="submit"
              disabled={submitting || (Boolean(duplicateMatch) && !showOverridePanel)}
              className={`w-full sm:w-auto inline-flex items-center justify-center gap-2 px-5 sm:px-6 py-2.5 rounded-lg text-white font-semibold text-sm transition-colors disabled:opacity-50 sm:whitespace-nowrap shrink-0 cursor-pointer ${
                duplicateMatch && showOverridePanel
                  ? 'bg-amber-700 hover:bg-amber-800'
                  : isScrapRoute
                    ? 'bg-[#065F46] hover:bg-[#064E3B]'
                    : 'bg-[#059669] hover:bg-[#047857]'
              }`}
            >
              <FilePlus2 className="w-4 h-4 shrink-0" />
              <span>
                {submitting
                  ? 'Committing & Verifying...'
                  : duplicateMatch && showOverridePanel
                    ? 'Issue via Owner Exception'
                    : isScrapRoute
                      ? 'Issue Scrap Root Certificate'
                      : 'Issue Parivahan Certificate'}
              </span>
            </button>
          </div>
        </div>
      </form>
      )}
    </div>
  );
});

CreateCertificateForm.displayName = 'CreateCertificateForm';
