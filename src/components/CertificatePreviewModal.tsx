import React, { useEffect, useRef, useState } from 'react';
import { Check, Copy, Download, ExternalLink, Eye, EyeOff, Maximize2, Minimize2, X } from 'lucide-react';
import type { CertificateRecord } from '../shared/types';
import { api } from '../lib/api';
import { formatChassisOrEngine } from '../shared/vehicleData';
import {
  COMPANY_ADDRESS_LINE,
  COMPANY_BOTTOM_SUBTITLE,
  COMPANY_HEADER_NAME,
  COMPANY_PHONE_LINE,
  COMPANY_WEBSITE_LINE,
  SCRAP_ROUTE_HEADER_NAME,
  SCRAP_ROUTE_UNIT_SUBTITLE,
  buildVerificationUrl,
  downloadCertificatePdf,
  formatDisplayDate,
  generateQrDataUrl,
  getCertificateBrand,
  type PdfBrandingOptions,
  type PdfVerificationStatus,
} from '../lib/pdfGenerator';

interface CertificatePreviewModalProps {
  certificate: CertificateRecord | null;
  onClose: () => void;
  onOpenPublicVerify: (cert: CertificateRecord) => void;
  pdfBranding?: PdfBrandingOptions;
}

export const CertificatePreviewModal: React.FC<CertificatePreviewModalProps> = ({
  certificate,
  onClose,
  onOpenPublicVerify,
  pdfBranding,
}) => {
  const [qrDataUrl, setQrDataUrl] = useState<string>('');
  const [copied, setCopied] = useState(false);
  const [unhideChassisEngine, setUnhideChassisEngine] = useState(false);
  const [downloadingPdf, setDownloadingPdf] = useState(false);
  const [pdfError, setPdfError] = useState<string | null>(null);
  const [confirmedVerificationStatus, setConfirmedVerificationStatus] = useState<
    PdfVerificationStatus | undefined
  >(undefined);
  const [fitToScreen, setFitToScreen] = useState(true);
  const [containerWidth, setContainerWidth] = useState<number>(820);
  const [sheetNaturalHeight, setSheetNaturalHeight] = useState<number>(0);
  const previewContainerRef = useRef<HTMLDivElement | null>(null);
  const a4SheetRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    if (!certificate) return;
    const containerEl = previewContainerRef.current;
    const sheetEl = a4SheetRef.current;
    if (!containerEl) return;

    const measure = () => {
      const style = window.getComputedStyle(containerEl);
      const padX =
        (parseFloat(style.paddingLeft) || 0) + (parseFloat(style.paddingRight) || 0);
      const avail = Math.max(240, Math.floor(containerEl.clientWidth - padX));
      setContainerWidth(avail);
      if (sheetEl) {
        setSheetNaturalHeight(sheetEl.offsetHeight);
      }
    };

    measure();
    if (typeof ResizeObserver === 'undefined') {
      window.addEventListener('resize', measure);
      return () => window.removeEventListener('resize', measure);
    }

    const ro = new ResizeObserver(() => measure());
    ro.observe(containerEl);
    if (sheetEl) ro.observe(sheetEl);
    return () => ro.disconnect();
  }, [certificate, qrDataUrl, unhideChassisEngine, confirmedVerificationStatus]);

  useEffect(() => {
    if (!certificate) return;
    // Clear previous certificate's QR/errors immediately so switching records never flashes stale data
    setQrDataUrl('');
    setPdfError(null);
    setCopied(false);
    setUnhideChassisEngine(certificate.unhideChassisEngine === true);
    setConfirmedVerificationStatus(undefined);
    let active = true;
    const url = buildVerificationUrl(certificate, pdfBranding?.customDomain);
    void generateQrDataUrl(url).then((dataUrl) => {
      if (active) setQrDataUrl(dataUrl);
    });

    if (getCertificateBrand(certificate) === 'scrap_route') {
      void api
        .verifyPublicCertificate(certificate.certificateNumber, certificate.qrToken)
        .then((result) => {
          if (!active) return;
          if (result.verified === true && result.integrityMatch === true) {
            setConfirmedVerificationStatus({
              confirmed: true,
              statusLabel: result.status === 'ACTIVE' ? 'VERIFIED ACTIVE' : 'VERIFIED ONLINE',
            });
          } else {
            setConfirmedVerificationStatus(undefined);
          }
        })
        .catch(() => {
          if (active) setConfirmedVerificationStatus(undefined);
        });
    }

    return () => {
      active = false;
    };
  }, [certificate, pdfBranding?.customDomain]);

  if (!certificate) return null;

  const verifyUrl = buildVerificationUrl(certificate, pdfBranding?.customDomain);

  const handleDownloadAuthoritativePdf = async () => {
    if (downloadingPdf) return;
    setDownloadingPdf(true);
    setPdfError(null);
    try {
      const fresh = await api.getCertificateById(certificate.id);
      const authoritativeRecord = fresh?.certificate;
      if (
        !authoritativeRecord ||
        authoritativeRecord.id !== certificate.id ||
        authoritativeRecord.certificateNumber.trim().toUpperCase() !==
          certificate.certificateNumber.trim().toUpperCase()
      ) {
        throw new Error(
          'Authoritative database record mismatch detected. PDF generation was stopped to protect accuracy.'
        );
      }
      await downloadCertificatePdf(authoritativeRecord, {
        ...pdfBranding,
        unhideChassisEngine,
        ...(getCertificateBrand(authoritativeRecord) === 'scrap_route' &&
        confirmedVerificationStatus?.confirmed &&
        authoritativeRecord.version === certificate.version &&
        authoritativeRecord.canonicalHash === certificate.canonicalHash
          ? { verificationStatus: confirmedVerificationStatus }
          : {}),
      });
    } catch (err) {
      setPdfError(
        err instanceof Error
          ? err.message
          : 'Unable to confirm authoritative database record for PDF download. Please retry.'
      );
    } finally {
      setDownloadingPdf(false);
    }
  };

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(verifyUrl);
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    } catch {
      // ignore clipboard denial in restricted iframe
    }
  };

  const brand = getCertificateBrand(certificate);
  const isScrapRoute = brand === 'scrap_route';
  const brandHeaderName = isScrapRoute ? SCRAP_ROUTE_HEADER_NAME : COMPANY_HEADER_NAME;
  const brandProseName = isScrapRoute ? 'Scrap Route' : 'Parivahan Scrappers';

  const borderTone = 'border-[#0D2847]';
  const primaryTextTone = 'text-[#0D2847]';
  const sectionBgTone = isScrapRoute
    ? 'bg-[#DCE8F5]/70 border-[#B4CBE5] text-[#143E6D]'
    : 'bg-[#DCE8F5] border-[#B4CBE5] text-[#143E6D]';
  const tableCellBg = isScrapRoute ? 'bg-transparent' : 'bg-white';
  const tableBorderTone = 'border-[#B4CBE5]';
  const termBadgeBg = 'bg-[#0D2847]';

  const sheetBaseWidth = 780;
  const computedScale =
    fitToScreen && containerWidth < sheetBaseWidth
      ? Math.max(0.32, Math.min(1, containerWidth / sheetBaseWidth))
      : 1;
  const isScaled = computedScale < 0.999;

  const displayChassis = formatChassisOrEngine(certificate.chassisNumber, unhideChassisEngine);
  const displayEngine = formatChassisOrEngine(certificate.engineNumber, unhideChassisEngine);
  const trimmedAddress = (certificate.ownerAddress ?? '').trim();
  const trimmedIdNumber = (certificate.idProofNumber ?? '').trim();
  const idProofDisplay = trimmedIdNumber
    ? `${certificate.idProofType ? `${certificate.idProofType}: ` : ''}${trimmedIdNumber}`
    : '';

  return (
    <div
      className="fixed inset-0 z-50 bg-slate-900/60 flex items-center justify-center p-4 overflow-y-auto"
      role="dialog"
      aria-modal="true"
    >
      <div className="bg-white rounded-xl border border-slate-200 w-full max-w-4xl max-h-[92vh] flex flex-col overflow-hidden shadow-xl">
        {/* Modal Header */}
        <div className="px-6 py-4 border-b border-slate-200 flex flex-wrap items-center justify-between gap-4 bg-slate-50">
          <div>
            <div className="flex items-center gap-2">
              <h3 className="font-display font-bold text-base text-[#0D2847]">
                Certificate Preview — {certificate.certificateNumber}
              </h3>
              <span
                className={`inline-flex items-center px-2 py-0.5 rounded text-[10px] font-bold uppercase tracking-wider ${
                  isScrapRoute
                    ? 'bg-emerald-100 text-emerald-900 border border-emerald-200'
                    : 'bg-blue-100 text-[#0D2847] border border-blue-200'
                }`}
              >
                {brandHeaderName}
              </span>
            </div>
            <p className="text-xs text-slate-500 font-mono">
              {certificate.scrappingRegNumber} · Version {certificate.version} · {certificate.status}
              {certificate.pdfStoragePath ? ` · Ref: ${certificate.pdfStoragePath}` : ''}
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <label className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-slate-300 bg-white text-xs font-semibold text-slate-700 cursor-pointer whitespace-nowrap select-none">
              <input
                type="checkbox"
                checked={unhideChassisEngine}
                onChange={(e) => setUnhideChassisEngine(e.target.checked)}
                className="h-3.5 w-3.5 rounded border-slate-300 text-[#059669] focus:ring-[#059669] cursor-pointer"
              />
              {unhideChassisEngine ? (
                <Eye className="w-3.5 h-3.5 text-[#059669]" />
              ) : (
                <EyeOff className="w-3.5 w-3.5 text-slate-500" />
              )}
              <span>Unhide Chassis/Engine</span>
            </label>
            <button
              type="button"
              onClick={handleCopy}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-slate-300 bg-white hover:bg-slate-100 text-xs font-semibold text-slate-700 cursor-pointer whitespace-nowrap"
            >
              {copied ? <Check className="w-3.5 h-3.5 text-[#059669]" /> : <Copy className="w-3.5 h-3.5" />}
              {copied ? 'Copied Link' : 'Copy QR URL'}
            </button>
            <button
              type="button"
              onClick={() => onOpenPublicVerify(certificate)}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-slate-300 bg-white hover:bg-slate-100 text-xs font-semibold text-slate-700 cursor-pointer whitespace-nowrap"
            >
              <ExternalLink className="w-3.5 h-3.5" />
              Public Verify
            </button>
            <button
              type="button"
              onClick={() => void handleDownloadAuthoritativePdf()}
              disabled={downloadingPdf}
              className="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-lg bg-[#059669] hover:bg-[#047857] text-xs font-semibold text-white cursor-pointer whitespace-nowrap disabled:opacity-50"
            >
              <Download className="w-3.5 h-3.5" />
              {downloadingPdf ? 'Loading Record...' : 'Download Official PDF'}
            </button>
            {containerWidth < sheetBaseWidth && (
              <button
                type="button"
                onClick={() => setFitToScreen((prev) => !prev)}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-slate-300 bg-white hover:bg-slate-100 text-xs font-semibold text-slate-700 cursor-pointer whitespace-nowrap"
              >
                {fitToScreen ? (
                  <Maximize2 className="w-3.5 h-3.5" />
                ) : (
                  <Minimize2 className="w-3.5 h-3.5" />
                )}
                {fitToScreen ? 'Actual Size' : 'Fit to Screen'}
              </button>
            )}
            <button
              type="button"
              onClick={onClose}
              aria-label="Close preview"
              className="p-1.5 rounded-lg text-slate-500 hover:bg-slate-200 cursor-pointer"
            >
              <X className="w-5 h-5" />
            </button>
          </div>
        </div>

        {pdfError && (
          <div
            role="alert"
            className="px-4 sm:px-6 py-2.5 bg-red-50 border-b border-red-200 text-xs font-medium text-red-800"
          >
            {pdfError}
          </div>
        )}

        {/* Exact Official A4 Certificate Visual Preview */}
        <div
          ref={previewContainerRef}
          className={`p-3 sm:p-6 overflow-y-auto bg-slate-200/70 ${
            fitToScreen ? 'overflow-x-hidden' : 'overflow-x-auto'
          }`}
        >
          <div
            className="mx-auto"
            style={
              isScaled
                ? {
                    width: `${Math.round(sheetBaseWidth * computedScale)}px`,
                    height:
                      sheetNaturalHeight > 0
                        ? `${Math.ceil(sheetNaturalHeight * computedScale)}px`
                        : 'auto',
                  }
                : { width: `${sheetBaseWidth}px`, maxWidth: fitToScreen ? '100%' : 'none' }
            }
          >
            <div
              ref={a4SheetRef}
              className="bg-white w-[780px] p-3 shadow-md origin-top-left"
              style={isScaled ? { transform: `scale(${computedScale})` } : undefined}
            >
              {/* Double-Line Outer Border */}
              {!isScrapRoute ? (
                <div className="border-[2.5px] border-[#0B2545] p-[4px]">
                  <div className="border border-[#0B2545] px-5 py-4 relative overflow-hidden bg-white">
                    {/* Cancelled Watermark */}
                    {certificate.status === 'CANCELLED' && (
                      <div className="pointer-events-none select-none absolute inset-0 z-20 flex items-center justify-center">
                        <span className="text-5xl font-bold text-red-600/25 -rotate-24 tracking-widest border-4 border-red-600/25 px-6 py-2">
                          CANCELLED
                        </span>
                      </div>
                    )}

                    {/* Top Header */}
                    <div className="flex flex-row items-stretch justify-between gap-4 pb-3 border-b-2 border-[#0B2545]">
                      <div>
                        <h4 className="font-serif font-bold text-[31px] leading-none text-[#0B2545] tracking-tight">
                          {COMPANY_HEADER_NAME}
                        </h4>
                        <div className="mt-2.5 space-y-1 text-xs text-[#111827]">
                          <div className="flex items-center gap-2">
                            <span className="inline-block w-3.5 text-center text-[#0B2545]">📍</span>
                            <span>{COMPANY_ADDRESS_LINE}</span>
                          </div>
                          <div className="flex items-center gap-2">
                            <span className="inline-block w-3.5 text-center text-[#0B2545]">📞</span>
                            <span>{COMPANY_PHONE_LINE}</span>
                          </div>
                          <div className="flex items-center gap-2">
                            <span className="inline-block w-3.5 text-center text-[#0B2545]">🌐</span>
                            <span>{COMPANY_WEBSITE_LINE}</span>
                          </div>
                        </div>
                      </div>

                      <div className="border-l border-[#0F2D52] pl-5 flex items-center gap-3 shrink-0 self-center">
                        <svg viewBox="0 0 36 56" className="w-8 h-12 shrink-0" aria-hidden="true">
                          <path d="M18 3 C29 14, 32 34, 18 49 C4 34, 7 14, 18 3 Z" fill="#2E7D32" />
                          <line x1="18" y1="11" x2="18" y2="46" stroke="#FFFFFF" strokeWidth="1.6" />
                          <line x1="18" y1="48" x2="18" y2="54" stroke="#2E7D32" strokeWidth="2.2" />
                        </svg>
                        <div>
                          <div className="font-serif font-bold text-[15px] leading-tight">
                            <div className="text-[#0B2545]">Responsible</div>
                            <div className="text-[#0B2545]">Recycling</div>
                            <div className="text-[#2E7D32]">Greener India</div>
                          </div>
                          <svg viewBox="0 0 100 12" className="w-24 h-2.5 mt-0.5" aria-hidden="true">
                            <path
                              d="M2 10 Q 32 2, 62 5 T 98 3"
                              fill="none"
                              stroke="#2E7D32"
                              strokeWidth="2.4"
                              strokeLinecap="round"
                            />
                          </svg>
                        </div>
                      </div>
                    </div>

                    {/* Metadata Pill Strip */}
                    <div className="mt-3 grid grid-cols-[38%_28%_34%] items-center gap-2">
                      <div className="space-y-1.5">
                        <div className="rounded-lg bg-[#DCE6F2] border border-[#95AFC9] px-3 py-1 text-center font-serif font-bold text-[12.5px] text-[#0B2545]">
                          Certificate No. : {certificate.certificateNumber}
                        </div>
                        <div className="rounded-lg bg-[#DCE6F2] border border-[#95AFC9] px-3 py-1 text-center font-serif font-bold text-[12.5px] text-[#0B2545]">
                          Reg. No. : {certificate.scrappingRegNumber}
                        </div>
                      </div>
                      <div className="flex items-center justify-center gap-2">
                        <div className="flex-1 space-y-0.5">
                          <div className="h-[1.5px] bg-[#0F2D52]" />
                          <div className="h-[1px] bg-[#0F2D52]/70 ml-2" />
                        </div>
                        <span className="text-[#2E7D32] text-2xl leading-none font-bold" aria-hidden="true">
                          ♻
                        </span>
                        <div className="flex-1 space-y-0.5">
                          <div className="h-[1.5px] bg-[#0F2D52]" />
                          <div className="h-[1px] bg-[#0F2D52]/70 mr-2" />
                        </div>
                      </div>
                      <div>
                        <div className="rounded-lg bg-[#DCE6F2] border border-[#95AFC9] px-3 py-1.5 text-center font-serif font-bold text-[12.5px] text-[#0B2545]">
                          Date of Issue : {formatDisplayDate(certificate.issueDate)}
                        </div>
                      </div>
                    </div>

                    {/* Main Title, Subtitle & Green Sustainability Ribbon */}
                    <div className="text-center mt-3.5">
                      <h2 className="font-serif font-bold text-[27px] leading-tight tracking-wide text-[#0B2545]">
                        VEHICLE SCRAPPING CERTIFICATE
                      </h2>
                      <div className="flex items-center justify-center gap-3 mt-1">
                        <div className="h-[1.5px] w-14 bg-[#0F2D52]" />
                        <p className="text-[10px] font-bold tracking-[0.12em] text-[#0F2D52] uppercase">
                          ISSUED IN ACCORDANCE WITH APPLICABLE VEHICLE SCRAPPAGE REGULATIONS
                        </p>
                        <div className="h-[1.5px] w-14 bg-[#0F2D52]" />
                      </div>
                      <div
                        className="inline-block mt-2 bg-[#D7E7CE] px-8 py-1 text-[12px] font-serif font-bold tracking-[0.1em] text-[#152E1C] uppercase"
                        style={{
                          clipPath:
                            'polygon(0 0, 100% 0, calc(100% - 10px) 50%, 100% 100%, 0 100%, 10px 50%)',
                        }}
                      >
                        RESPONSIBLE SCRAPPING FOR A GREENER TOMORROW
                      </div>
                    </div>

                    {/* Introductory Paragraph */}
                    <p className="font-serif text-[12.5px] leading-relaxed text-[#111827] mt-3 text-justify">
                      This is to certify that the motor vehicle mentioned below has been received by{' '}
                      <strong className="font-bold text-[#0B2545]">
                        {COMPANY_HEADER_NAME} ({SCRAP_ROUTE_UNIT_SUBTITLE})
                      </strong>{' '}
                      for dismantling and environmentally sound recycling, in accordance with the
                      provisions of the Vehicle Scrappage Policy and all applicable environmental
                      regulations.
                    </p>

                    {/* Two-Column Owner/Vehicle Tables + Large Right QR Verification Card */}
                    <div className="mt-3.5 grid grid-cols-[65%_35%] gap-3.5 relative">
                      {/* Centered Translucent Circular Watermark Behind Tables */}
                      <svg
                        viewBox="0 0 400 400"
                        aria-hidden="true"
                        className="pointer-events-none select-none absolute left-[46%] top-[54%] -translate-x-1/2 -translate-y-1/2 w-[345px] h-[345px] z-0"
                      >
                        <defs>
                          <path id="pvWmTopArc" d="M 52,200 A 148,148 0 1,1 348,200" />
                          <path id="pvWmBottomArc" d="M 40,200 A 160,160 0 0,0 360,200" />
                        </defs>
                        <circle cx="200" cy="200" r="192" fill="none" stroke="#B8C7D6" strokeWidth="3.2" />
                        <circle cx="200" cy="200" r="184" fill="none" stroke="#B8C7D6" strokeWidth="1.4" />
                        <circle cx="200" cy="200" r="130" fill="none" stroke="#B8C7D6" strokeWidth="2.4" />
                        <text
                          x="200"
                          y="224"
                          textAnchor="middle"
                          fill="#C2D0DD"
                          fontSize="94"
                          fontWeight="700"
                        >
                          ♻
                        </text>
                        <text fill="#ACBDCE" fontSize="24" fontWeight="700" fontFamily="Georgia, serif" letterSpacing="3">
                          <textPath href="#pvWmTopArc" startOffset="50%" textAnchor="middle">
                            {COMPANY_HEADER_NAME}
                          </textPath>
                        </text>
                        <text fill="#ACBDCE" fontSize="12.5" fontWeight="700" fontFamily="sans-serif" letterSpacing="1.6">
                          <textPath href="#pvWmBottomArc" startOffset="50%" textAnchor="middle">
                            RESPONSIBLE RECYCLING • GREENER INDIA
                          </textPath>
                        </text>
                      </svg>

                      {/* Left Column: Section A & Section B */}
                      <div className="relative z-10 flex flex-col justify-between gap-3">
                        {/* Section A: Owner Details */}
                        <div>
                          <div className="relative flex items-end">
                            <div className="absolute inset-x-0 bottom-0 h-[22px] rounded-t bg-[#DCE6F2]/75" />
                            <div
                              className="relative z-10 bg-[#0F2D52] text-white font-serif font-bold text-xs pl-3 pr-7 py-1.5 rounded-tl-md flex items-center gap-1.5"
                              style={{ clipPath: 'polygon(0 0, calc(100% - 14px) 0, 100% 100%, 0 100%)' }}
                            >
                              <span aria-hidden="true">👤</span>
                              <span>A. OWNER DETAILS</span>
                            </div>
                          </div>
                          <div className="border border-[#5D7694] rounded-b-md rounded-tr-md overflow-hidden text-xs">
                            <div className="grid grid-cols-[43%_6%_51%] items-stretch">
                              <div className="bg-[#E8EFF7]/60 px-3 py-1.5 font-bold text-[#111827] border-r border-[#9AB0C7]">
                                Owner Name
                              </div>
                              <div className="py-1.5 text-center font-bold text-[#111827] border-r border-[#9AB0C7]">
                                :
                              </div>
                              <div className="px-3 py-1.5 font-bold text-[#0B2545] uppercase break-words">
                                {certificate.ownerName}
                              </div>
                            </div>
                            {trimmedAddress && (
                              <div className="grid grid-cols-[43%_6%_51%] border-t border-[#9AB0C7]">
                                <div className="bg-[#E8EFF7]/60 px-3 py-1.5 font-bold text-[#111827] border-r border-[#9AB0C7]">
                                  Address
                                </div>
                                <div className="py-1.5 text-center font-bold text-[#111827] border-r border-[#9AB0C7]">
                                  :
                                </div>
                                <div className="px-3 py-1.5 text-[#111827] break-words">
                                  {trimmedAddress}
                                </div>
                              </div>
                            )}
                            {idProofDisplay && (
                              <div className="grid grid-cols-[43%_6%_51%] border-t border-[#9AB0C7]">
                                <div className="bg-[#E8EFF7]/60 px-3 py-1.5 font-bold text-[#111827] border-r border-[#9AB0C7]">
                                  ID Proof Number
                                </div>
                                <div className="py-1.5 text-center font-bold text-[#111827] border-r border-[#9AB0C7]">
                                  :
                                </div>
                                <div className="px-3 py-1.5 text-[#111827] break-words">
                                  {idProofDisplay}
                                </div>
                              </div>
                            )}
                          </div>
                        </div>

                        {/* Section B: Vehicle Details */}
                        <div>
                          <div className="relative flex items-end">
                            <div className="absolute inset-x-0 bottom-0 h-[22px] rounded-t bg-[#DCE6F2]/75" />
                            <div
                              className="relative z-10 bg-[#0F2D52] text-white font-serif font-bold text-xs pl-3 pr-7 py-1.5 rounded-tl-md flex items-center gap-1.5"
                              style={{ clipPath: 'polygon(0 0, calc(100% - 14px) 0, 100% 100%, 0 100%)' }}
                            >
                              <span aria-hidden="true">🏍</span>
                              <span>B. VEHICLE DETAILS</span>
                            </div>
                          </div>
                          <div className="border border-[#5D7694] rounded-b-md rounded-tr-md overflow-hidden text-xs">
                            {[
                              { label: 'Registration No. for Scrapping', value: certificate.scrappingRegNumber, bold: true },
                              { label: 'Vehicle Reg. (RC) No.', value: certificate.vehicleRegNumber, bold: true },
                              { label: 'Chassis No.', value: displayChassis },
                              { label: 'Engine No.', value: displayEngine },
                              { label: 'Maker (Bike Brand)', value: certificate.make },
                              { label: 'Model', value: certificate.model },
                              { label: 'Year of Manufacture', value: String(certificate.manufactureYear) },
                              { label: 'Date of Handover', value: formatDisplayDate(certificate.handoverDate) },
                            ].map((row, idx) => (
                              <div
                                key={row.label}
                                className={`grid grid-cols-[43%_6%_51%] ${idx > 0 ? 'border-t border-[#9AB0C7]' : ''}`}
                              >
                                <div className="bg-[#E8EFF7]/60 px-3 py-1.5 font-bold text-[#111827] border-r border-[#9AB0C7]">
                                  {row.label}
                                </div>
                                <div className="py-1.5 text-center font-bold text-[#111827] border-r border-[#9AB0C7]">
                                  :
                                </div>
                                <div
                                  className={`px-3 py-1.5 break-words ${
                                    row.bold ? 'font-bold text-[#0B2545]' : 'text-[#111827]'
                                  }`}
                                >
                                  {row.value}
                                </div>
                              </div>
                            ))}
                          </div>
                        </div>
                      </div>

                      {/* Right Column: Large Unobstructed QR Verification Card */}
                      <div className="relative z-10 border border-[#5D7694] rounded-lg bg-white p-3 flex flex-col items-center justify-between text-center">
                        <div className="flex-1 flex items-center justify-center py-2">
                          {qrDataUrl ? (
                            <img
                              src={qrDataUrl}
                              alt={`QR Code for ${certificate.certificateNumber}`}
                              className="w-48 h-48 object-contain"
                            />
                          ) : (
                            <div className="w-48 h-48 bg-slate-100" />
                          )}
                        </div>
                        <div className="w-full space-y-2">
                          <div className="w-full rounded-full bg-[#0B2545] text-white font-bold text-[10.5px] tracking-wide py-1.5 px-2">
                            TO VERIFY THE AUTHENTICITY
                          </div>
                          <div className="flex items-center gap-2 px-1">
                            <div className="h-[2px] flex-1 bg-[#2E7D32]" />
                            <span className="font-bold text-[10.5px] text-[#0B2545] tracking-wide whitespace-nowrap">
                              LIFETIME SCAN &amp; VERIFY
                            </span>
                            <div className="h-[2px] flex-1 bg-[#2E7D32]" />
                          </div>
                          <div className="mx-3 rounded-lg bg-[#DCE6F2] py-1.5 px-2 font-bold text-[13px] text-[#0B2545]">
                            {certificate.certificateNumber}
                          </div>
                        </div>
                      </div>
                    </div>

                    {/* Section C: Terms & Certifications */}
                    <div className="mt-3.5 relative z-10">
                      <div className="relative flex items-end">
                        <div className="absolute inset-x-0 bottom-0 h-[22px] rounded-t bg-[#DCE6F2]/75" />
                        <div
                          className="relative z-10 bg-[#0F2D52] text-white font-serif font-bold text-xs pl-3 pr-8 py-1.5 rounded-tl-md flex items-center gap-1.5"
                          style={{ clipPath: 'polygon(0 0, calc(100% - 14px) 0, 100% 100%, 0 100%)' }}
                        >
                          <span aria-hidden="true">📄</span>
                          <span>C. TERMS &amp; CERTIFICATIONS</span>
                        </div>
                      </div>
                      <div className="border border-[#5D7694] rounded-b-md rounded-tr-md bg-[#F6F9FD] px-3.5 py-2.5">
                        <ol className="space-y-1.5 text-[11px] text-[#111827]">
                          {[
                            'Parivahan Scrappers undertakes to dismantle the vehicle and process all recoverable metal, plastic, and fluid components through authorized channels compliant with environmental and recycling standards.',
                            'Once accepted for scrapping, the vehicle, its chassis, engine, or registered component parts shall not be restored, resold, re-registered, or returned to road use in any jurisdiction.',
                            'This certificate, with the scrapping video record, constitutes complete documentary proof of the vehicle disposal furnished to the customer.',
                            "This certificate is issued as proof of handover and processing intent; statutory de-registration remains the customer's responsibility with the transport authority.",
                          ].map((statement, idx) => (
                            <li key={idx} className="flex items-start gap-2.5">
                              <span className="inline-flex items-center justify-center w-6 h-4 rounded bg-[#0B2545] text-white font-sans font-bold text-[10px] shrink-0 mt-0.5">
                                {idx + 1}
                              </span>
                              <span className="leading-snug">{statement}</span>
                            </li>
                          ))}
                        </ol>
                      </div>
                    </div>

                    {/* Signature & Environmental Responsibility Row */}
                    <div className="mt-4 grid grid-cols-2 items-center relative z-10">
                      <div className="flex flex-col items-center text-center pr-6">
                        <div className="font-serif font-bold text-[16px] text-[#0B2545]">
                          {COMPANY_HEADER_NAME}
                        </div>
                        <svg viewBox="0 0 120 34" className="w-32 h-9 mt-1" aria-hidden="true">
                          <path
                            d="M6 26 C12 10, 20 2, 23 8 C24 14, 15 24, 17 26 C21 25, 31 11, 36 11 C40 12, 37 22, 43 24 C51 25, 62 11, 70 11 C74 12, 66 23, 70 26 C77 27, 94 18, 110 15"
                            fill="none"
                            stroke="#0D47A1"
                            strokeWidth="2.2"
                            strokeLinecap="round"
                            strokeLinejoin="round"
                          />
                        </svg>
                        <div className="border-t border-[#0B2545] w-52 pt-1 font-bold text-xs text-[#0B2545]">
                          Authorised Signatory
                        </div>
                      </div>

                      <div className="border-l border-[#0F2D52] pl-10 space-y-2 text-xs text-[#111827]">
                        <div className="flex items-center gap-3">
                          <span className="w-6 h-6 rounded-full border border-[#2E7D32] inline-flex items-center justify-center text-[#2E7D32] text-xs shrink-0">
                            🍃
                          </span>
                          <span>Environmentally Responsible</span>
                        </div>
                        <div className="flex items-center gap-3">
                          <span className="w-6 h-6 rounded-full border border-[#2E7D32] inline-flex items-center justify-center text-[#2E7D32] text-xs shrink-0">
                            ♻
                          </span>
                          <span>Resource Conservation</span>
                        </div>
                        <div className="flex items-center gap-3">
                          <span className="w-6 h-6 rounded-full border border-[#2E7D32] inline-flex items-center justify-center text-[#2E7D32] text-xs shrink-0">
                            🌱
                          </span>
                          <span>Sustainable Tomorrow</span>
                        </div>
                      </div>
                    </div>

                    {/* Rounded 3-Column Bottom Footer Bar */}
                    <div className="mt-4 rounded-lg bg-[#DCE6F2] px-4 py-2 grid grid-cols-3 items-center text-[11px] font-bold text-[#0B2545] relative z-10">
                      <div className="flex items-center justify-center gap-2 border-r border-[#0F2D52]/60 pr-2">
                        <span aria-hidden="true">💻</span>
                        <span>Computer Generated Certificate</span>
                      </div>
                      <div className="flex items-center justify-center gap-2 border-r border-[#0F2D52]/60 px-2">
                        <span aria-hidden="true">🛡</span>
                        <span>Digitally Verified</span>
                      </div>
                      <div className="flex items-center justify-center gap-2 pl-2">
                        <span aria-hidden="true">⊞</span>
                        <span>Scan QR Code to Verify</span>
                      </div>
                    </div>
                  </div>
                </div>
              ) : (
                <div className={`border-[2.5px] ${borderTone} p-[4px]`}>
                  <div className={`border ${borderTone} px-5 sm:px-7 py-5 relative overflow-hidden bg-white`}>
                    {/* Subtle Circular Watermark (Scrap Route isolated branch) */}
                    {isScrapRoute ? (
                    <svg
                      viewBox="0 0 400 400"
                      aria-hidden="true"
                      className="pointer-events-none select-none absolute left-1/2 top-[62.5%] -translate-x-1/2 -translate-y-1/2 w-[565px] h-[565px]"
                    >
                      <defs>
                        <path id="srWmTopArc" d="M 44,200 A 156,156 0 1,1 356,200" />
                        <path id="srWmBottomArc" d="M 35,200 A 165,165 0 0,0 365,200" />
                      </defs>
                      <circle cx="200" cy="200" r="192" fill="none" stroke="#D6DEE8" strokeWidth="2.6" />
                      <circle
                        cx="200"
                        cy="200"
                        r="185"
                        fill="none"
                        stroke="#D6DEE8"
                        strokeWidth="1.4"
                        strokeDasharray="6.5 4.8"
                      />
                      <circle cx="200" cy="200" r="179" fill="none" stroke="#D6DEE8" strokeWidth="1.2" />
                      <circle cx="200" cy="200" r="131" fill="none" stroke="#D6DEE8" strokeWidth="1.1" />
                      <circle cx="200" cy="200" r="125" fill="none" stroke="#D6DEE8" strokeWidth="0.65" />
                      <circle cx="45" cy="200" r="2.8" fill="#D2DBE6" />
                      <circle cx="355" cy="200" r="2.8" fill="#D2DBE6" />
                      <text fill="#D2DBE6" fontSize="19" fontWeight="700" fontFamily="Georgia, serif" letterSpacing="3">
                        <textPath href="#srWmTopArc" startOffset="50%" textAnchor="middle">
                          {COMPANY_HEADER_NAME}
                        </textPath>
                      </text>
                      <text fill="#D2DBE6" fontSize="13" fontWeight="700" fontFamily="Georgia, serif" letterSpacing="1.8">
                        <textPath href="#srWmBottomArc" startOffset="50%" textAnchor="middle">
                          RESPONSIBLE RECYCLING • GREENER INDIA
                        </textPath>
                      </text>
                    </svg>
                  ) : (
                    <svg
                      viewBox="0 0 400 400"
                      aria-hidden="true"
                      className="pointer-events-none select-none absolute left-1/2 top-[48%] -translate-x-1/2 -translate-y-1/2 w-[380px] h-[380px] opacity-30"
                    >
                      <defs>
                        <path id="wmTopArc" d="M 55,200 A 145,145 0 1,1 345,200" />
                        <path id="wmBottomArc" d="M 345,200 A 145,145 0 1,1 55,200" />
                      </defs>
                      <circle cx="200" cy="200" r="192" fill="none" stroke="#94A3B8" strokeWidth="3" />
                      <circle
                        cx="200"
                        cy="200"
                        r="183"
                        fill="none"
                        stroke="#94A3B8"
                        strokeWidth="1.6"
                        strokeDasharray="7 5"
                      />
                      <circle cx="200" cy="200" r="175" fill="none" stroke="#94A3B8" strokeWidth="1.2" />
                      <circle cx="200" cy="200" r="128" fill="none" stroke="#94A3B8" strokeWidth="1" />
                      <text fill="#94A3B8" fontSize="22" fontWeight="700" fontFamily="Georgia, serif" letterSpacing="4">
                        <textPath href="#wmTopArc" startOffset="50%" textAnchor="middle">
                          {brandHeaderName}
                        </textPath>
                      </text>
                      <text fill="#94A3B8" fontSize="14" fontWeight="700" fontFamily="Georgia, serif" letterSpacing="2">
                        <textPath href="#wmBottomArc" startOffset="50%" textAnchor="middle">
                          RESPONSIBLE RECYCLING • GREENER INDIA
                        </textPath>
                      </text>
                    </svg>
                  )}

                {/* Cancelled Watermark */}
                {certificate.status === 'CANCELLED' && (
                  <div className="pointer-events-none select-none absolute inset-0 z-20 flex items-center justify-center">
                    <span className="text-5xl font-bold text-red-600/25 -rotate-24 tracking-widest border-4 border-red-600/25 px-6 py-2">
                      CANCELLED
                    </span>
                  </div>
                )}

                <div className="relative z-10">
                  {/* Top Header */}
                  <div className={`flex flex-row items-stretch justify-between gap-4 pb-3 border-b-2 ${borderTone}`}>
                    <div>
                      <h4 className={`font-serif font-bold text-[28px] leading-tight ${primaryTextTone} tracking-tight`}>
                        {COMPANY_HEADER_NAME}
                      </h4>
                      {isScrapRoute && (
                        <div className="mt-1 font-serif font-bold text-[11.5px] tracking-[0.06em] text-[#006045]">
                          {SCRAP_ROUTE_UNIT_SUBTITLE}
                        </div>
                      )}
                      <div className="mt-2.5 space-y-1 text-xs text-[#1D293D]">
                        <div className="flex items-center gap-2">
                          <span className={`inline-block w-3.5 text-center ${primaryTextTone}`}>📍</span>
                          <span>{COMPANY_ADDRESS_LINE}</span>
                        </div>
                        <div className="flex items-center gap-2">
                          <span className={`inline-block w-3.5 text-center ${primaryTextTone}`}>📞</span>
                          <span>{COMPANY_PHONE_LINE}</span>
                        </div>
                        {!isScrapRoute && (
                          <div className="flex items-center gap-2">
                            <span className={`inline-block w-3.5 text-center ${primaryTextTone}`}>🌐</span>
                            <span className={primaryTextTone}>{COMPANY_WEBSITE_LINE}</span>
                          </div>
                        )}
                      </div>
                    </div>

                    <div className={`border-l ${borderTone} pl-5 flex items-center gap-3 shrink-0 self-center`}>
                      <svg viewBox="0 0 36 56" className="w-7 h-11 shrink-0" aria-hidden="true">
                        <path
                          d="M18 3 C29 14, 32 34, 18 49 C4 34, 7 14, 18 3 Z"
                          fill="#006045"
                        />
                        <line x1="18" y1="11" x2="18" y2="46" stroke="#FFFFFF" strokeWidth="1.6" />
                        <line x1="18" y1="48" x2="18" y2="54" stroke="#006045" strokeWidth="2.2" />
                      </svg>
                      <div className="font-serif font-bold text-sm leading-snug">
                        <div className={primaryTextTone}>Responsible</div>
                        <div className={primaryTextTone}>Recycling</div>
                        <div className="text-[#006045]">Greener India</div>
                      </div>
                    </div>
                  </div>

                  {/* Metadata Row */}
                  <div className={`flex flex-wrap items-center justify-between gap-2 pt-2.5 text-xs sm:text-sm font-serif font-bold ${primaryTextTone}`}>
                    <div>Certificate No. : {certificate.certificateNumber}</div>
                    <div>Date of Issue : {formatDisplayDate(certificate.issueDate)}</div>
                  </div>

                  {/* Centered Title & Sustainability Banner */}
                  <div className="text-center mt-4">
                    <h2 className={`font-serif font-bold text-xl sm:text-2xl tracking-wide ${primaryTextTone}`}>
                      VEHICLE SCRAPPING CERTIFICATE
                    </h2>
                    <p className="text-[10px] tracking-[0.16em] text-[#1E3A5F] uppercase mt-1">
                      ISSUED IN ACCORDANCE WITH APPLICABLE VEHICLE SCRAPPAGE REGULATIONS
                    </p>
                    <div className="flex justify-center my-1.5">
                      <svg viewBox="0 0 20 20" className="w-3.5 h-3.5" aria-hidden="true">
                        <path d="M16 4 C10 4, 4 9, 5 15 C11 16, 16 10, 16 4 Z" fill="#007A55" />
                      </svg>
                    </div>
                    <div className="inline-block bg-[#E1EEE6] px-6 py-1.5 text-[10px] sm:text-[11px] font-bold tracking-[0.12em] text-[#224D36] uppercase">
                      RESPONSIBLE SCRAPPING FOR A GREENER TOMORROW
                    </div>
                  </div>

                  {/* Introductory Paragraph */}
                  {isScrapRoute ? (
                    <p className="font-serif text-xs sm:text-[13px] leading-relaxed text-[#1D293D] mt-3.5 text-justify">
                      This certificate is issued by{' '}
                      <strong className={`font-bold ${primaryTextTone}`}>
                        {COMPANY_HEADER_NAME}, {SCRAP_ROUTE_UNIT_SUBTITLE},
                      </strong>{' '}
                      confirming the receipt of the mentioned vehicle for responsible dismantling
                      and environmentally sound recycling.
                    </p>
                  ) : (
                    <p className="font-serif text-xs sm:text-[13px] leading-relaxed text-[#1D293D] mt-3.5 text-justify">
                      This is to certify that the motor vehicle mentioned below has been received by{' '}
                      <strong className={`font-bold ${primaryTextTone}`}>{brandHeaderName}</strong>{' '}
                      for dismantling and environmentally sound recycling, in accordance with the
                      provisions of the Vehicle Scrappage Policy and all applicable environmental
                      regulations.
                    </p>
                  )}

                  {/* Section A: Owner Details */}
                  <div className="mt-3.5">
                    <div className={`${sectionBgTone} border px-3 py-1 font-serif font-bold text-xs`}>
                      A. OWNER DETAILS
                    </div>
                    <div className={`border-x border-b ${tableBorderTone} ${tableCellBg} grid grid-cols-[34%_66%] text-xs`}>
                      <div className={`px-3 py-1.5 font-bold text-[#1D293D] border-r ${tableBorderTone}`}>
                        Owner Name
                      </div>
                      <div className="px-3 py-1.5 font-bold text-[#0D2847] uppercase break-words">
                        {certificate.ownerName}
                      </div>
                      {trimmedAddress && (
                        <>
                          <div className="px-3 py-1.5 font-bold text-[#1D293D] border-r border-[#B4CBE5]">
                            Address
                          </div>
                          <div className="px-3 py-1.5 text-[#334155] break-words">
                            {trimmedAddress}
                          </div>
                        </>
                      )}
                      {idProofDisplay && (
                        <>
                          <div className="px-3 py-1.5 font-bold text-[#1D293D] border-r border-[#B4CBE5]">
                            ID Proof Number
                          </div>
                          <div className="px-3 py-1.5 text-[#334155] break-words">
                            {idProofDisplay}
                          </div>
                        </>
                      )}
                    </div>
                  </div>

                  {/* Section B: Vehicle Details + QR Panel */}
                  <div className="mt-3">
                    <div className={`${sectionBgTone} border px-3 py-1 font-serif font-bold text-xs`}>
                      B. VEHICLE DETAILS
                    </div>
                    <div className={`mt-1 border ${tableBorderTone} grid grid-cols-[76%_24%]`}>
                      {/* Left Vehicle Info Table */}
                      <div className="border-r border-[#B4CBE5] text-xs">
                        <div className={`grid grid-cols-[41%_59%] border-b border-[#B4CBE5] ${tableCellBg}`}>
                          <div className="px-3 py-1 font-bold text-[#1D293D] border-r border-[#B4CBE5]">
                            Registration No. for Scrapping
                          </div>
                          <div className="px-3 py-1 font-bold text-[#0D2847]">
                            {certificate.scrappingRegNumber}
                          </div>
                        </div>
                        <div className={`grid grid-cols-[41%_59%] border-b border-[#B4CBE5] ${tableCellBg}`}>
                          <div className="px-3 py-1 font-bold text-[#1D293D] border-r border-[#B4CBE5]">
                            Vehicle Reg. (RC) No.
                          </div>
                          <div className="px-3 py-1 font-bold text-[#0D2847]">
                            {certificate.vehicleRegNumber}
                          </div>
                        </div>
                        <div className={`grid grid-cols-[41%_59%] border-b border-[#B4CBE5] ${tableCellBg}`}>
                          <div className="px-3 py-1 font-bold text-[#1D293D] border-r border-[#B4CBE5]">
                            Chassis No.
                          </div>
                          <div className="px-3 py-1 text-[#1D293D]">{displayChassis}</div>
                        </div>
                        <div className={`grid grid-cols-[41%_59%] ${tableCellBg}`}>
                          <div className="px-3 py-1 font-bold text-[#1D293D] border-r border-[#B4CBE5]">
                            Engine No.
                          </div>
                          <div className="px-3 py-1 text-[#1D293D]">{displayEngine}</div>
                        </div>
                        <div className={`grid grid-cols-[41%_59%] ${tableCellBg}`}>
                          <div className="px-3 py-1 font-bold text-[#1D293D] border-r border-[#B4CBE5]">
                            Maker (Bike Brand)
                          </div>
                          <div className="px-3 py-1 text-[#1D293D]">{certificate.make}</div>
                        </div>
                        <div className={`grid grid-cols-[41%_59%] border-b border-[#B4CBE5] ${tableCellBg}`}>
                          <div className="px-3 py-1.5 font-bold text-[#1D293D] border-r border-[#B4CBE5]">
                            Model
                          </div>
                          <div className="px-3 py-1.5 text-[#1D293D]">{certificate.model}</div>
                        </div>
                        <div className={`grid grid-cols-[41%_59%] border-b border-[#B4CBE5] ${tableCellBg}`}>
                          <div className="px-3 py-1.5 font-bold text-[#1D293D] border-r border-[#B4CBE5]">
                            Year of Manufacture
                          </div>
                          <div className="px-3 py-1.5 text-[#1D293D]">
                            {certificate.manufactureYear}
                          </div>
                        </div>
                        <div className={`grid grid-cols-[41%_59%] ${isScrapRoute ? 'bg-transparent' : 'bg-white/80'}`}>
                          <div className="px-3 py-1.5 pb-4 font-bold text-[#1D293D] border-r border-[#B4CBE5]">
                            Date of Handover
                          </div>
                          <div className="px-3 py-1.5 pb-4 text-[#1D293D]">
                            {formatDisplayDate(certificate.handoverDate)}
                          </div>
                        </div>
                      </div>

                      {/* Right QR Verification Panel */}
                      <div className={`${tableCellBg} p-3 flex flex-col items-center justify-center text-center`}>
                        <div className="border border-[#CAD5E2] rounded p-1.5 bg-white">
                          {qrDataUrl ? (
                            <img
                              src={qrDataUrl}
                              alt={`QR Code for ${certificate.certificateNumber}`}
                              className="w-28 h-28 object-contain"
                            />
                          ) : (
                            <div className="w-28 h-28 bg-slate-100" />
                          )}
                        </div>
                        <div className="font-serif font-bold text-[11px] text-[#0D2847] mt-2 tracking-wide">
                          SCAN TO VERIFY
                        </div>
                        <div className="flex items-center gap-1.5 w-full max-w-[118px] my-1">
                          <div className="h-px bg-[#CAD5E2] flex-1" />
                          <svg viewBox="0 0 20 20" className="w-3 h-3 shrink-0" aria-hidden="true">
                            <path d="M16 4 C10 4, 4 9, 5 15 C11 16, 16 10, 16 4 Z" fill="#007A55" />
                          </svg>
                          <div className="h-px bg-[#CAD5E2] flex-1" />
                        </div>
                        <div className="text-[11px] font-bold text-[#0D2847]">
                          {certificate.certificateNumber}
                        </div>
                      </div>
                    </div>
                  </div>

                  {/* Section C: Terms & Certifications */}
                  <div className="mt-3">
                    <div className={`${sectionBgTone} border px-3 py-1 font-serif font-bold text-xs`}>
                      C. TERMS &amp; CERTIFICATIONS
                    </div>
                    <ol className="mt-2 space-y-1.5 text-[11px] font-serif text-[#334155]">
                      {[
                        `${brandProseName} undertakes to dismantle the vehicle and process all recoverable metal, plastic, and fluid components through authorized channels compliant with environmental and recycling standards.`,
                        'Once accepted for scrapping, the vehicle, its chassis, engine, or registered component parts shall not be restored, resold, re-registered, or returned to road use in any jurisdiction.',
                        'This certificate, with the scrapping video record, constitutes complete documentary proof of the vehicle disposal furnished to the customer.',
                        "This certificate is issued as proof of handover and processing intent; statutory de-registration remains the customer's responsibility with the transport authority.",
                      ].map((statement, idx) => (
                        <li key={idx} className="flex items-start gap-2">
                          <span className={`inline-flex items-center justify-center w-4 h-4 rounded-full ${termBadgeBg} text-white font-sans font-bold text-[9px] shrink-0 mt-0.5`}>
                            {idx + 1}
                          </span>
                          <span className="leading-snug">{statement}</span>
                        </li>
                      ))}
                    </ol>
                  </div>

                  {/* Signatory, Eco Badges & Green Message Panel */}
                  <div className="mt-4 grid grid-cols-[38%_36%_26%] gap-4 items-center">
                    <div>
                      <div className={`font-serif font-bold text-xs ${primaryTextTone}`}>
                        {COMPANY_HEADER_NAME}
                      </div>
                      {isScrapRoute ? (
                        <div className="font-serif font-bold text-[9.5px] tracking-[0.04em] text-[#006045]">
                          {SCRAP_ROUTE_UNIT_SUBTITLE}
                        </div>
                      ) : (
                        <div className="font-serif font-bold text-[10px] text-[#475569]">
                          {COMPANY_BOTTOM_SUBTITLE}
                        </div>
                      )}
                      <svg viewBox="0 0 120 34" className="w-28 h-8 mt-1.5" aria-hidden="true">
                        <path
                          d="M6 26 C12 10, 20 2, 23 8 C24 14, 15 24, 17 26 C21 25, 31 11, 36 11 C40 12, 37 22, 43 24 C51 25, 62 11, 70 11 C74 12, 66 23, 70 26 C77 27, 94 18, 110 15"
                          fill="none"
                          stroke="#0D47A1"
                          strokeWidth="2.2"
                          strokeLinecap="round"
                          strokeLinejoin="round"
                        />
                      </svg>
                      <div className={`border-t ${borderTone} w-44 pt-1 font-serif font-bold text-xs ${primaryTextTone}`}>
                        Authorised Signatory
                      </div>
                    </div>

                    <div className="border-l border-[#CAD5E2] pl-4 space-y-2 text-[11px] text-[#334155]">
                      <div className="flex items-center gap-2">
                        <span className="w-5 h-5 rounded-full border border-[#006045] inline-flex items-center justify-center text-[#007A55] text-[10px] shrink-0">
                          🍃
                        </span>
                        <span>Environmentally Responsible</span>
                      </div>
                      <div className="flex items-center gap-2">
                        <span className="w-5 h-5 rounded-full border border-[#006045] inline-flex items-center justify-center text-[#006045] text-[10px] shrink-0">
                          ♻
                        </span>
                        <span>Resource Conservation</span>
                      </div>
                      <div className="flex items-center gap-2">
                        <span className="w-5 h-5 rounded-full border border-[#006045] inline-flex items-center justify-center text-[#006045] text-[10px] shrink-0">
                          🌐
                        </span>
                        <span>Sustainable Tomorrow</span>
                      </div>
                    </div>

                    <div
                      className={`${
                        isScrapRoute ? 'bg-[#EDF7F2]/75' : 'bg-[#EDF7F2]'
                      } border border-[#CFDFD6] px-4 py-4 text-center font-serif font-bold text-xs leading-snug text-[#143828]`}
                    >
                      <div>End-of-Life</div>
                      <div>Vehicles Deserve</div>
                      <div>a Better Future.</div>
                    </div>
                  </div>

                  {/* Bottom Verification Statement Box (Scrap Route ONLY) */}
                  {isScrapRoute && (
                    <div className="mt-4 border border-[#B4CBE5] border-l-[4px] border-l-[#0D2847] bg-[#F4F8FC]/75 px-3.5 py-2.5 flex items-center justify-between gap-3">
                      <div className="min-w-0 flex-1">
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <div className="flex items-center gap-1.5 font-serif font-bold text-[11.5px] text-[#0D2847]">
                            <span className="inline-flex items-center justify-center w-3.5 h-3.5 rounded-full bg-[#006045] text-white shrink-0">
                              <Check className="w-2.5 h-2.5 stroke-[3]" />
                            </span>
                            <span>Digitally Signed &amp; Online Verifiable Certificate</span>
                          </div>
                          {confirmedVerificationStatus?.confirmed && (
                            <span className="text-[9.5px] font-bold uppercase tracking-wider text-[#006045]">
                              STATUS: {confirmedVerificationStatus.statusLabel || 'VERIFIED ONLINE'}
                            </span>
                          )}
                        </div>
                        <p className="font-serif text-[10.5px] text-[#334155] mt-1 leading-snug">
                          This certificate is digitally issued and can be independently verified
                          through its unique QR code and certificate number.
                        </p>
                        <div className="mt-1.5 pt-1.5 border-t border-[#B4CBE5] space-y-0.5 text-[10px]">
                          <div className="flex items-baseline gap-1.5">
                            <span className="font-semibold text-[#475569] shrink-0">
                              Certificate Number:
                            </span>
                            <span className="font-bold text-[#0D2847]">
                              {certificate.certificateNumber}
                            </span>
                          </div>
                          <div className="flex items-baseline gap-1.5 min-w-0">
                            <span className="font-semibold text-[#475569] shrink-0">
                              Verification URL:
                            </span>
                            <span className="text-[#143E6D] truncate">{verifyUrl}</span>
                          </div>
                        </div>
                      </div>
                      <div className="border border-[#CAD5E2] rounded bg-white p-1 shrink-0">
                        {qrDataUrl ? (
                          <img
                            src={qrDataUrl}
                            alt={`Verification QR for ${certificate.certificateNumber}`}
                            className="w-16 h-16 object-contain"
                          />
                        ) : (
                          <div className="w-16 h-16 bg-slate-100" />
                        )}
                      </div>
                    </div>
                  )}

                  {/* Bottom Footer */}
                  <div className="mt-5 pt-2 border-t border-[#9EA9B5] flex items-center justify-between gap-2 text-[10px]">
                    <div className="text-[#475569]">
                      {isScrapRoute
                        ? 'Computer Generated Certificate • Online Verifiable'
                        : 'Computer Generated Certificate • Digitally Verified'}
                    </div>
                    <div className="font-bold text-[#0D2847]">Scan QR Code to Verify</div>
                  </div>
                  </div>
                </div>
              </div>
              )}
            </div>
          </div>

          {certificate.versionHistory && certificate.versionHistory.length > 0 && (
            <div className="mt-4 max-w-[780px] mx-auto p-3 rounded-lg bg-white border border-slate-200 text-xs text-slate-600 wrap-safe">
              <span className="font-semibold text-[#0D2847]">Version History Preserved: </span>
              <span>
                {certificate.versionHistory.length} prior revision(s) archived with original
                canonical hashes in audit records.
              </span>
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
