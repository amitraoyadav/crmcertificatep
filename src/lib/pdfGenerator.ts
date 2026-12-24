import type { jsPDF } from 'jspdf';
import QRCode from 'qrcode';
import type { CertificateBrand, CertificateRecord } from '../shared/types';
import { formatChassisOrEngine } from '../shared/vehicleData';

export const COMPANY_HEADER_NAME = 'PARIVAHAN SCRAPPERS';
export const COMPANY_BOTTOM_SUBTITLE = 'A UNIT OF SCRAP ROOT';
export const SCRAP_ROUTE_HEADER_NAME = 'SCRAP ROOT';
export const SCRAP_ROUTE_UNIT_SUBTITLE = 'A UNIT OF SCRAP ROOT (VERIFIED)';
export const SCRAP_ROUTE_ISSUER_DESCRIPTION =
  'This certificate is issued by PARIVAHAN SCRAPPERS, A UNIT OF SCRAP ROOT (VERIFIED), confirming the receipt of the mentioned vehicle for responsible dismantling and environmentally sound recycling.';
export const COMPANY_ADDRESS_LINE = 'B12, Dwarka, New Delhi.';
export const COMPANY_PHONE_LINE = '8506925495';
export const COMPANY_WEBSITE_LINE = 'https://parivahanscrappers.netlify.app/';

export function getCertificateBrand(
  cert: Pick<CertificateRecord, 'brand' | 'certificateNumber'>
): CertificateBrand {
  if (cert.brand === 'scrap_route' || cert.brand === 'parivahan') {
    return cert.brand;
  }
  return cert.certificateNumber?.toUpperCase().startsWith('SR/') ? 'scrap_route' : 'parivahan';
}

function resolveSafeVerificationBase(customDomain?: string): string {
  const raw = customDomain?.trim() || '';
  if (raw) {
    if (!/^(?:javascript|data|vbscript):/i.test(raw)) {
      const withScheme = /^https?:\/\//i.test(raw) ? raw : `https://${raw}`;
      try {
        const parsed = new URL(withScheme);
        if (parsed.protocol === 'https:' || parsed.protocol === 'http:') {
          return parsed.origin + parsed.pathname.replace(/\/+$/, '');
        }
      } catch {
        // fall through to window.location.origin
      }
    }
  }
  return typeof window !== 'undefined' ? window.location.origin : '';
}

export function buildVerificationUrl(
  cert: Pick<CertificateRecord, 'certificateNumber' | 'qrToken'>,
  customDomain?: string
): string {
  const base = resolveSafeVerificationBase(customDomain);
  const qs = new URLSearchParams({
    certificateNumber: cert.certificateNumber,
    token: cert.qrToken,
  });
  return `${base}/verify?${qs.toString()}`;
}

/**
 * Normalizes text for jsPDF standard PDF fonts (WinAnsiEncoding) so symbols like
 * the rupee sign, smart quotes, dashes, or invisible characters never render as
 * black boxes or broken glyphs while keeping business meaning intact.
 */
export function sanitizePdfText(value: unknown): string {
  const normalized = String(value ?? '')
    .normalize('NFC')
    .replace(/[\u200B-\u200D\u2060\uFEFF]/g, '')
    .replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g, '')
    .replace(/\u20B9/g, 'Rs. ')
    .replace(/[\u2018\u2019\u201A\u2032]/g, "'")
    .replace(/[\u201C\u201D\u201E\u2033]/g, '"')
    .replace(/[\u2010-\u2015\u2212]/g, '-')
    .replace(/\u2026/g, '...')
    .replace(/[\u00A0\u2000-\u200A\u202F\u205F\u3000]/g, ' ')
    .replace(/\u2713|\u2714/g, '')
    .replace(/[^\x20-\x7E\u00A1-\u00FF\u2022]/g, '');
  return normalized.replace(/\s+/g, ' ').trim();
}

export async function generateQrDataUrl(url: string): Promise<string> {
  const safeUrl = String(url ?? '').trim();
  if (!safeUrl || safeUrl.length > 2048) {
    throw new Error('Cannot generate QR code: verification URL is empty or exceeds safe length.');
  }
  return QRCode.toDataURL(safeUrl, {
    errorCorrectionLevel: 'M',
    margin: 2,
    width: 360,
    color: {
      dark: '#000000',
      light: '#FFFFFF',
    },
  });
}

export function formatDisplayDate(isoDate: string): string {
  if (!isoDate) return '-';
  const datePart = String(isoDate).trim().slice(0, 10);
  const parts = datePart.split('-');
  if (parts.length !== 3 || !/^\d{4}$/.test(parts[0])) return String(isoDate);
  return `${parts[2]}-${parts[1]}-${parts[0]}`;
}

export interface PdfVerificationStatus {
  confirmed: boolean;
  statusLabel?: string;
}

export interface PdfBrandingOptions {
  customDomain?: string;
  authorizedSignatory?: string;
  signatoryDesignation?: string;
  unhideChassisEngine?: boolean;
  /**
   * Optional real verification status returned by the existing /api/verify endpoint.
   * Only rendered on Scrap Root PDFs when confirmed === true; never fabricated.
   */
  verificationStatus?: PdfVerificationStatus;
}

type Rgb = [number, number, number];

interface BrandPalette {
  primary: Rgb;
  sectionText: Rgb;
  subtitle: Rgb;
  inkDark: Rgb;
  inkBody: Rgb;
  inkMuted: Rgb;
  leafGreen: Rgb;
  smallLeafGreen: Rgb;
  bannerFill: Rgb;
  bannerText: Rgb;
  sectionFill: Rgb;
  tableBorder: Rgb;
  subtleBorder: Rgb;
  footerRule: Rgb;
  signatureBlue: Rgb;
  greenBoxFill: Rgb;
  greenBoxBorder: Rgb;
  greenBoxText: Rgb;
  watermarkStroke: Rgb;
  watermarkText: Rgb;
}

const PARIVAHAN_COLORS: BrandPalette = {
  primary: [13, 40, 71], // #0D2847
  sectionText: [20, 62, 109], // #143E6D
  subtitle: [30, 58, 95], // #1E3A5F
  inkDark: [29, 41, 61], // #1D293D
  inkBody: [51, 65, 85], // #334155
  inkMuted: [71, 85, 105], // #475569
  leafGreen: [0, 96, 69], // #006045
  smallLeafGreen: [0, 122, 85], // #007A55
  bannerFill: [225, 238, 230], // #E1EEE6
  bannerText: [34, 77, 54], // #224D36
  sectionFill: [220, 232, 245], // #DCE8F5
  tableBorder: [180, 203, 229], // #B4CBE5
  subtleBorder: [202, 213, 226], // #CAD5E2
  footerRule: [158, 169, 181], // #9EA9B5
  signatureBlue: [13, 71, 161], // #0D47A1
  greenBoxFill: [237, 247, 242], // #EDF7F2
  greenBoxBorder: [207, 223, 214], // #CFDFD6
  greenBoxText: [20, 56, 40], // #143828
  watermarkStroke: [222, 227, 224], // #DEE3E0
  watermarkText: [224, 228, 226], // #E0E4E2
};

const SCRAP_ROUTE_COLORS: BrandPalette = {
  primary: [13, 40, 71], // #0D2847 official navy blue
  sectionText: [20, 62, 109], // #143E6D deep navy
  subtitle: [30, 58, 95], // #1E3A5F
  inkDark: [29, 41, 61], // #1D293D
  inkBody: [51, 65, 85], // #334155
  inkMuted: [71, 85, 105], // #475569
  leafGreen: [0, 96, 69], // #006045 official recycling green
  smallLeafGreen: [0, 122, 85], // #007A55
  bannerFill: [225, 238, 230], // #E1EEE6
  bannerText: [34, 77, 54], // #224D36
  sectionFill: [220, 232, 245], // #DCE8F5
  tableBorder: [180, 203, 229], // #B4CBE5
  subtleBorder: [202, 213, 226], // #CAD5E2
  footerRule: [158, 169, 181], // #9EA9B5
  signatureBlue: [13, 71, 161], // #0D47A1
  greenBoxFill: [237, 247, 242], // #EDF7F2
  greenBoxBorder: [207, 223, 214], // #CFDFD6
  greenBoxText: [20, 56, 40], // #143828
  watermarkStroke: [214, 222, 232], // #D6DEE8 subtle print-friendly blue-grey
  watermarkText: [210, 219, 230], // #D2DBE6 subtle print-friendly blue-grey
};

function getBrandPalette(brand: CertificateBrand): BrandPalette {
  return brand === 'scrap_route' ? SCRAP_ROUTE_COLORS : PARIVAHAN_COLORS;
}

/**
 * Draws centered text with exact letter-spacing compensation (fixes jsPDF charSpace center drift).
 */
function drawCenteredSpacedText(
  doc: jsPDF,
  text: string,
  centerX: number,
  y: number,
  charSpaceMm: number
): void {
  const baseWidth = doc.getTextWidth(text);
  const spacedWidth = baseWidth + charSpaceMm * Math.max(0, text.length - 1);
  doc.text(text, centerX - spacedWidth / 2, y, { charSpace: charSpaceMm });
}

/**
 * Draws a single-line string fitted neatly within maxWidth by reducing font size smoothly if needed.
 */
function drawFittedSingleLine(
  doc: jsPDF,
  text: string,
  x: number,
  y: number,
  maxWidth: number,
  font: 'helvetica' | 'times' | 'courier',
  style: 'normal' | 'bold',
  baseSize: number,
  minSize = 6.5,
  align: 'left' | 'center' | 'right' = 'left'
): void {
  const safeText = sanitizePdfText(text || '-') || '-';
  let size = baseSize;
  doc.setFont(font, style);
  doc.setFontSize(size);

  while (size > minSize && doc.getTextWidth(safeText) > maxWidth) {
    size = Math.max(minSize, Number((size - 0.35).toFixed(2)));
    doc.setFontSize(size);
  }

  let output = safeText;
  if (doc.getTextWidth(output) > maxWidth) {
    while (output.length > 3 && doc.getTextWidth(`${output}...`) > maxWidth) {
      output = output.slice(0, -1);
    }
    output = `${output}...`;
  }

  doc.text(output, x, y, { align });
}

/**
 * Draws a multi-line value constrained strictly inside maxWidth and maxLines.
 */
function drawFittedMultiLine(
  doc: jsPDF,
  text: string,
  x: number,
  y: number,
  maxWidth: number,
  maxLines: number,
  font: 'helvetica' | 'times',
  style: 'normal' | 'bold',
  baseSize: number,
  lineHeight: number,
  minSize = 6.5
): void {
  const safeText = sanitizePdfText(text ?? '');
  if (!safeText) return;
  let size = baseSize;
  doc.setFont(font, style);
  doc.setFontSize(size);

  let lines = doc.splitTextToSize(safeText, maxWidth) as string[];
  while (lines.length > maxLines && size > minSize) {
    size = Math.max(minSize, Number((size - 0.4).toFixed(2)));
    doc.setFontSize(size);
    lines = doc.splitTextToSize(safeText, maxWidth) as string[];
  }

  if (lines.length > maxLines) {
    lines = lines.slice(0, maxLines);
    let last = lines[maxLines - 1];
    while (last.length > 3 && doc.getTextWidth(`${last}...`) > maxWidth) {
      last = last.slice(0, -1);
    }
    lines[maxLines - 1] = `${last}...`;
  }

  const effectiveLH = lines.length > 1 ? Math.min(lineHeight, size * 0.42) : lineHeight;
  const startY = lines.length > 1 ? y - effectiveLH * 0.35 : y;
  lines.forEach((line, idx) => {
    doc.text(line, x, startY + idx * effectiveLH);
  });
}

/**
 * Draws the sleek upright Responsible Recycling green leaf emblem at top-right,
 * matching the almond leaf silhouette with single crisp vertical white midrib.
 */
function drawHeaderLeafIcon(
  doc: jsPDF,
  cx: number,
  topY: number,
  width: number,
  height: number,
  palette: BrandPalette
): void {
  const halfW = width / 2;
  const bottomY = topY + height;

  doc.setFillColor(...palette.leafGreen);
  doc.setDrawColor(...palette.leafGreen);
  doc.setLineWidth(0.08);

  const pts: Array<[number, number]> = [];
  const steps = 28;
  for (let i = 0; i <= steps; i++) {
    const t = i / steps;
    const x = cx + halfW * Math.sin(Math.PI * Math.pow(t, 0.92));
    const y = topY + height * t;
    pts.push([x, y]);
  }
  for (let i = steps; i >= 0; i--) {
    const t = i / steps;
    const x = cx - halfW * Math.sin(Math.PI * Math.pow(t, 0.92));
    const y = topY + height * t;
    pts.push([x, y]);
  }

  const segs: Array<[number, number]> = [];
  for (let i = 1; i < pts.length; i++) {
    segs.push([pts[i][0] - pts[i - 1][0], pts[i][1] - pts[i - 1][1]]);
  }
  doc.lines(segs, pts[0][0], pts[0][1], [1, 1], 'F', true);

  // Clean vertical white center vein + subtle lower stem
  doc.setDrawColor(255, 255, 255);
  doc.setLineWidth(0.32);
  doc.line(cx, topY + height * 0.16, cx, bottomY - height * 0.06);
  doc.setDrawColor(...palette.leafGreen);
  doc.setLineWidth(0.42);
  doc.line(cx, bottomY - 0.2, cx, bottomY + 0.75);
}

/**
 * Draws the solid small tilted green leaf accent (above green banner, QR divider, and eco badge 1).
 */
function drawSmallTiltedLeaf(
  doc: jsPDF,
  cx: number,
  cy: number,
  size: number,
  palette: BrandPalette
): void {
  const angle = -Math.PI / 4;
  const cos = Math.cos(angle);
  const sin = Math.sin(angle);
  const rot = (lx: number, ly: number): [number, number] => [
    cx + lx * cos - ly * sin,
    cy + lx * sin + ly * cos,
  ];

  const halfL = size * 0.58;
  const halfW = size * 0.36;
  const pts: Array<[number, number]> = [];
  const steps = 18;
  for (let i = 0; i <= steps; i++) {
    const t = i / steps;
    const lx = -halfL + 2 * halfL * t;
    const ly = -halfW * Math.sin(Math.PI * Math.pow(t, 0.85));
    pts.push(rot(lx, ly));
  }
  for (let i = steps; i >= 0; i--) {
    const t = i / steps;
    const lx = -halfL + 2 * halfL * t;
    const ly = halfW * Math.sin(Math.PI * Math.pow(t, 0.85));
    pts.push(rot(lx, ly));
  }

  const segs: Array<[number, number]> = [];
  for (let i = 1; i < pts.length; i++) {
    segs.push([pts[i][0] - pts[i - 1][0], pts[i][1] - pts[i - 1][1]]);
  }

  doc.setFillColor(...palette.smallLeafGreen);
  doc.lines(segs, pts[0][0], pts[0][1], [1, 1], 'F', true);

  // Subtle tiny stem at base
  const [s1x, s1y] = rot(-halfL * 1.18, 0.12);
  const [s2x, s2y] = rot(-halfL * 0.72, 0);
  doc.setDrawColor(...palette.smallLeafGreen);
  doc.setLineWidth(0.28);
  doc.line(s1x, s1y, s2x, s2y);
}

/**
 * Draws the crisp monochrome contact icons in the top-left header.
 */
function drawPinIcon(doc: jsPDF, cx: number, cy: number, color: Rgb): void {
  doc.setDrawColor(...color);
  doc.setLineWidth(0.28);
  const r = 1.05;
  doc.circle(cx, cy - 0.45, r, 'S');
  doc.line(cx - r * 0.82, cy + 0.15, cx, cy + 1.45);
  doc.line(cx + r * 0.82, cy + 0.15, cx, cy + 1.45);
  doc.setFillColor(...color);
  doc.circle(cx, cy - 0.45, 0.35, 'F');
}

function drawPhoneIcon(doc: jsPDF, cx: number, cy: number, color: Rgb): void {
  doc.setDrawColor(...color);
  doc.setLineWidth(0.32);
  const pts: Array<[number, number]> = [
    [cx - 1.05, cy - 1.1],
    [cx - 0.45, cy - 1.1],
    [cx - 0.2, cy - 0.55],
    [cx - 0.55, cy - 0.2],
    [cx + 0.2, cy + 0.55],
    [cx + 0.55, cy + 0.2],
    [cx + 1.1, cy + 0.45],
    [cx + 1.1, cy + 1.05],
    [cx + 0.55, cy + 1.15],
    [cx - 0.35, cy + 0.65],
    [cx - 0.85, cy + 0.15],
    [cx - 1.15, cy - 0.55],
  ];
  const segs: Array<[number, number]> = [];
  for (let i = 1; i < pts.length; i++) {
    segs.push([pts[i][0] - pts[i - 1][0], pts[i][1] - pts[i - 1][1]]);
  }
  doc.lines(segs, pts[0][0], pts[0][1], [1, 1], 'S', true);
}

function drawGlobeIcon(doc: jsPDF, cx: number, cy: number, r: number, color: Rgb): void {
  doc.setDrawColor(...color);
  doc.setLineWidth(0.24);
  doc.circle(cx, cy, r, 'S');
  doc.ellipse(cx, cy, r * 0.48, r, 'S');
  doc.line(cx - r, cy, cx + r, cy);
  doc.line(cx - r * 0.84, cy - r * 0.48, cx + r * 0.84, cy - r * 0.48);
  doc.line(cx - r * 0.84, cy + r * 0.48, cx + r * 0.84, cy + r * 0.48);
}

/**
 * Draws a subtle circular verification badge with a crisp white checkmark (used on Scrap Root PDF).
 */
function drawVerifiedCheckBadge(
  doc: jsPDF,
  cx: number,
  cy: number,
  r: number,
  fillColor: Rgb
): void {
  doc.saveGraphicsState();
  doc.setFillColor(...fillColor);
  doc.circle(cx, cy, r, 'F');
  doc.setDrawColor(255, 255, 255);
  doc.setLineWidth(Math.max(0.24, r * 0.24));
  doc.setLineCap('round');
  doc.setLineJoin('round');
  doc.line(cx - r * 0.46, cy + r * 0.04, cx - r * 0.1, cy + r * 0.38);
  doc.line(cx - r * 0.1, cy + r * 0.38, cx + r * 0.5, cy - r * 0.34);
  doc.restoreGraphicsState();
}

/**
 * Draws the complete, unclipped 360-degree circular PARIVAHAN SCRAPPERS watermark for Scrap Root PDFs.
 * Centered at (105, 188) with outerR = 79.0mm (spanning x = 26..184mm, y = 109..267mm) so the full
 * seal extends behind Section A, Section B, Section C, Terms, Signature area, and Lower Verification Box
 * while staying well inside the page borders and keeping both curved branding arcs clear of QR boxes.
 */
function drawScrapRouteCircularWatermark(
  doc: jsPDF,
  cx: number,
  cy: number,
  palette: BrandPalette
): void {
  const outerR = 79.0;
  const dashR = 76.2;
  const innerRingR = 73.6;
  const centerRingR = 54.0;
  const bandMidR = (innerRingR + centerRingR) / 2; // 63.8mm

  doc.saveGraphicsState();

  // Outer solid ring
  doc.setDrawColor(...palette.watermarkStroke);
  doc.setLineWidth(1.0);
  doc.circle(cx, cy, outerR, 'S');

  // Middle dashed ring (84 crisp evenly spaced segments around the full 360 deg)
  doc.setLineWidth(0.55);
  const dashCount = 84;
  const step = (Math.PI * 2) / dashCount;
  for (let i = 0; i < dashCount; i++) {
    const a1 = i * step;
    const a2 = a1 + step * 0.52;
    doc.line(
      cx + dashR * Math.cos(a1),
      cy + dashR * Math.sin(a1),
      cx + dashR * Math.cos(a2),
      cy + dashR * Math.sin(a2)
    );
  }

  // Inner solid ring
  doc.setLineWidth(0.46);
  doc.circle(cx, cy, innerRingR, 'S');

  // Inner emblem boundary ring + subtle inner hairline ring
  doc.setLineWidth(0.4);
  doc.circle(cx, cy, centerRingR, 'S');
  doc.setLineWidth(0.24);
  doc.circle(cx, cy, centerRingR - 2.6, 'S');

  // Subtle decorative divider dots at 9 o'clock (180 deg) and 3 o'clock (0 deg)
  doc.setFillColor(...palette.watermarkText);
  doc.circle(cx - bandMidR, cy, 1.05, 'F');
  doc.circle(cx + bandMidR, cy, 1.05, 'F');

  // Top curved arc: PARIVAHAN SCRAPPERS (span 108 deg keeps rightmost letter left of main QR box)
  doc.setTextColor(...palette.watermarkText);
  doc.setFont('times', 'bold');
  doc.setFontSize(14.2);
  const topText = COMPANY_HEADER_NAME;
  const topRadius = 61.6;
  const topSpanDeg = 108;
  const topStartDeg = -90 - topSpanDeg / 2;
  const topStepDeg = topSpanDeg / Math.max(1, topText.length - 1);

  for (let i = 0; i < topText.length; i++) {
    const ch = topText[i];
    if (ch === ' ') continue;
    const deg = topStartDeg + i * topStepDeg;
    const rad = (deg * Math.PI) / 180;
    const tx = cx + topRadius * Math.cos(rad);
    const ty = cy + topRadius * Math.sin(rad);
    const rotDeg = -(deg + 90);
    doc.text(ch, tx, ty, { align: 'center', angle: rotDeg });
  }

  // Bottom curved arc: RESPONSIBLE RECYCLING  •  GREENER INDIA (upright left-to-right across lower sections)
  doc.setFont('times', 'bold');
  doc.setFontSize(10.0);
  const bottomText = 'RESPONSIBLE RECYCLING  •  GREENER INDIA';
  const bottomRadius = 65.2;
  const bottomSpanDeg = 122;
  const bottomStartDeg = 90 + bottomSpanDeg / 2;
  const bottomStepDeg = bottomSpanDeg / Math.max(1, bottomText.length - 1);

  for (let i = 0; i < bottomText.length; i++) {
    const ch = bottomText[i];
    if (ch === ' ') continue;
    const deg = bottomStartDeg - i * bottomStepDeg;
    const rad = (deg * Math.PI) / 180;
    const tx = cx + bottomRadius * Math.cos(rad);
    const ty = cy + bottomRadius * Math.sin(rad);
    const rotDeg = 90 - deg;
    doc.text(ch, tx, ty, { align: 'center', angle: rotDeg });
  }

  doc.restoreGraphicsState();
}

/**
 * Draws a section header bar with subtle translucent fill on Scrap Root so the full-circle
 * watermark stays visibly continuous behind header bands while borders and text remain 100% crisp.
 */
function drawSectionHeaderBar(
  doc: jsPDF,
  x: number,
  y: number,
  w: number,
  h: number,
  palette: BrandPalette,
  isScrapRoute: boolean
): void {
  if (isScrapRoute) {
    doc.saveGraphicsState();
    const gStateCtor = (doc as unknown as { GState?: new (p: { opacity: number }) => unknown })
      .GState;
    if (typeof gStateCtor === 'function') {
      doc.setGState(new gStateCtor({ opacity: 0.68 }));
    }
    doc.setFillColor(...palette.sectionFill);
    doc.rect(x, y, w, h, 'F');
    doc.restoreGraphicsState();

    doc.setDrawColor(...palette.tableBorder);
    doc.setLineWidth(0.3);
    doc.rect(x, y, w, h, 'S');
  } else {
    doc.setFillColor(...palette.sectionFill);
    doc.setDrawColor(...palette.tableBorder);
    doc.setLineWidth(0.3);
    doc.rect(x, y, w, h, 'FD');
  }
}

/**
 * Draws the subtle circular watermark behind the central certificate content.
 * Matches the exact circular rings, top/bottom curved text arcs, and faint inner emblem
 * visible behind the intro paragraph, Owner/Vehicle tables, and Section C in PS-26-R1001042.pdf.
 */
function drawCircularWatermark(
  doc: jsPDF,
  cx: number,
  cy: number,
  brandHeaderName: string,
  palette: BrandPalette
): void {
  const outerR = 66.0;
  const dashR = 63.4;
  const innerRingR = 61.1;
  const centerRingR = 45.0;

  doc.saveGraphicsState();

  // Outer thick solid ring
  doc.setDrawColor(...palette.watermarkStroke);
  doc.setLineWidth(1.0);
  doc.circle(cx, cy, outerR, 'S');

  // Middle dashed ring (deterministic manual arc segments)
  doc.setLineWidth(0.55);
  const dashCount = 72;
  const step = (Math.PI * 2) / dashCount;
  for (let i = 0; i < dashCount; i++) {
    const a1 = i * step;
    const a2 = a1 + step * 0.52;
    doc.line(
      cx + dashR * Math.cos(a1),
      cy + dashR * Math.sin(a1),
      cx + dashR * Math.cos(a2),
      cy + dashR * Math.sin(a2)
    );
  }

  // Inner solid ring
  doc.setLineWidth(0.45);
  doc.circle(cx, cy, innerRingR, 'S');

  // Inner emblem circle
  doc.setLineWidth(0.35);
  doc.circle(cx, cy, centerRingR, 'S');

  // Curved text along top arc: brand name (PARIVAHAN SCRAPPERS or SCRAP ROOT)
  doc.setTextColor(...palette.watermarkText);
  doc.setFont('times', 'bold');
  doc.setFontSize(14.0);
  const topText = brandHeaderName;
  const topRadius = 52.6;
  const topSpanDeg = topText.length <= 12 ? 84 : 122;
  const topStartDeg = -90 - topSpanDeg / 2;
  const topStepDeg = topSpanDeg / Math.max(1, topText.length - 1);

  for (let i = 0; i < topText.length; i++) {
    const ch = topText[i];
    if (ch === ' ') continue;
    const deg = topStartDeg + i * topStepDeg;
    const rad = (deg * Math.PI) / 180;
    const tx = cx + topRadius * Math.cos(rad);
    const ty = cy + topRadius * Math.sin(rad);
    const rotDeg = -(deg + 90);
    doc.text(ch, tx, ty, { align: 'center', angle: rotDeg });
  }

  // Curved text along bottom arc: RESPONSIBLE RECYCLING • GREENER INDIA
  doc.setFont('times', 'bold');
  doc.setFontSize(9.8);
  const bottomText = 'RESPONSIBLE RECYCLING  •  GREENER INDIA';
  const bottomRadius = 47.6;
  const bottomSpanDeg = 136;
  const bottomStartDeg = 90 + bottomSpanDeg / 2;
  const bottomStepDeg = bottomSpanDeg / Math.max(1, bottomText.length - 1);

  for (let i = 0; i < bottomText.length; i++) {
    const ch = bottomText[i];
    if (ch === ' ') continue;
    const deg = bottomStartDeg - i * bottomStepDeg;
    const rad = (deg * Math.PI) / 180;
    const tx = cx + bottomRadius * Math.cos(rad);
    const ty = cy + bottomRadius * Math.sin(rad);
    const rotDeg = 90 - deg;
    doc.text(ch, tx, ty, { align: 'center', angle: rotDeg });
  }

  doc.restoreGraphicsState();
}

/**
 * Draws the handwritten blue-ink authorised signatory flourish matching the reference PDF.
 */
function drawBlueSignatureStroke(
  doc: jsPDF,
  startX: number,
  baseY: number,
  palette: BrandPalette
): void {
  doc.saveGraphicsState();
  doc.setDrawColor(...palette.signatureBlue);
  doc.setLineWidth(0.44);
  doc.setLineCap('round');
  doc.setLineJoin('round');

  const pts: Array<[number, number]> = [
    [0.0, 5.1],
    [0.8, 2.7],
    [1.9, 0.7],
    [3.1, 0.0],
    [3.8, 0.6],
    [3.5, 2.3],
    [2.7, 4.3],
    [2.3, 5.4],
    [3.1, 5.1],
    [4.8, 3.1],
    [6.4, 1.7],
    [7.5, 1.6],
    [7.7, 2.7],
    [7.9, 4.3],
    [9.1, 5.0],
    [11.0, 4.5],
    [13.0, 3.0],
    [14.8, 1.7],
    [16.3, 1.5],
    [16.8, 2.5],
    [15.8, 4.1],
    [14.8, 5.2],
    [15.6, 5.5],
    [17.9, 4.8],
    [21.2, 3.8],
    [24.3, 3.0],
    [25.8, 2.7],
  ];

  for (let i = 1; i < pts.length; i++) {
    doc.line(
      startX + pts[i - 1][0],
      baseY + pts[i - 1][1],
      startX + pts[i][0],
      baseY + pts[i][1]
    );
  }
  doc.restoreGraphicsState();
}

/**
 * Draws the 3 Environmental Responsibility circular icons in the bottom middle section.
 */
function drawEcoBadges(
  doc: jsPDF,
  iconCx: number,
  textX: number,
  startY: number,
  palette: BrandPalette
): void {
  const rowGap = 5.8;
  const r = 2.05;

  // Row 1: Solid green leaf inside circular border
  const y1 = startY;
  doc.setDrawColor(...palette.leafGreen);
  doc.setLineWidth(0.28);
  doc.circle(iconCx, y1, r, 'S');
  drawSmallTiltedLeaf(doc, iconCx, y1, 2.0, palette);

  doc.setFont('helvetica', 'normal');
  doc.setFontSize(7.6);
  doc.setTextColor(...palette.inkBody);
  doc.text('Environmentally Responsible', textX, y1 + 0.9);

  // Row 2: Circular recycle arrows inside circular border
  const y2 = startY + rowGap;
  doc.setDrawColor(...palette.leafGreen);
  doc.setLineWidth(0.28);
  doc.circle(iconCx, y2, r, 'S');
  const ir = 1.05;
  doc.setLineWidth(0.24);
  doc.setFillColor(...palette.leafGreen);
  for (let arc = 0; arc < 2; arc++) {
    const startDeg = arc === 0 ? -155 : 25;
    const endDeg = arc === 0 ? -25 : 155;
    let prevX = iconCx + ir * Math.cos((startDeg * Math.PI) / 180);
    let prevY = y2 + ir * Math.sin((startDeg * Math.PI) / 180);
    for (let d = startDeg + 15; d <= endDeg; d += 15) {
      const nx = iconCx + ir * Math.cos((d * Math.PI) / 180);
      const ny = y2 + ir * Math.sin((d * Math.PI) / 180);
      doc.line(prevX, prevY, nx, ny);
      prevX = nx;
      prevY = ny;
    }
    const tipX = iconCx + ir * Math.cos((endDeg * Math.PI) / 180);
    const tipY = y2 + ir * Math.sin((endDeg * Math.PI) / 180);
    doc.circle(tipX, tipY, 0.24, 'F');
  }

  doc.setFont('helvetica', 'normal');
  doc.setFontSize(7.6);
  doc.setTextColor(...palette.inkBody);
  doc.text('Resource Conservation', textX, y2 + 0.9);

  // Row 3: Globe inside circular border
  const y3 = startY + rowGap * 2;
  doc.setDrawColor(...palette.leafGreen);
  doc.setLineWidth(0.28);
  doc.circle(iconCx, y3, r, 'S');
  drawGlobeIcon(doc, iconCx, y3, 1.3, palette.leafGreen);

  doc.setFont('helvetica', 'normal');
  doc.setFontSize(7.6);
  doc.setTextColor(...palette.inkBody);
  doc.text('Sustainable Tomorrow', textX, y3 + 0.9);
}

/**
 * Draws the introductory paragraph with crisp word spacing and inline bold brand name.
 */
function drawIntroParagraph(
  doc: jsPDF,
  x: number,
  y: number,
  maxWidth: number,
  brandHeaderName: string,
  palette: BrandPalette,
  isScrapRoute = false
): void {
  const words: Array<{ text: string; bold: boolean }> = isScrapRoute
    ? [
        ...'This certificate is issued by'.split(' ').map((text) => ({ text, bold: false })),
        ...`${COMPANY_HEADER_NAME},`.split(' ').map((text) => ({ text, bold: true })),
        ...`${SCRAP_ROUTE_UNIT_SUBTITLE},`.split(' ').map((text) => ({ text, bold: true })),
        ...'confirming the receipt of the mentioned vehicle for responsible dismantling and environmentally sound recycling.'
          .split(' ')
          .map((text) => ({ text, bold: false })),
      ]
    : [
        ...'This is to certify that the motor vehicle mentioned below has been received by'
          .split(' ')
          .map((text) => ({ text, bold: false })),
        { text: brandHeaderName, bold: true },
        ...'for dismantling and environmentally sound recycling, in accordance with the provisions of the Vehicle Scrappage Policy and all applicable environmental regulations.'
          .split(' ')
          .map((text) => ({ text, bold: false })),
      ];

  const fontSize = 9.35;
  const lineHeight = 4.65;
  doc.setFont('times', 'normal');
  doc.setFontSize(fontSize);
  doc.setTextColor(...palette.inkDark);

  const naturalSpaceW = Math.max(doc.getTextWidth(' '), 0.95);

  // Measure each word accurately in its own style (with slight safety cushion on bold phrase)
  const measured = words.map((w) => {
    doc.setFont('times', w.bold ? 'bold' : 'normal');
    const rawW = doc.getTextWidth(w.text);
    return { ...w, width: w.bold ? rawW + 0.6 : rawW };
  });

  // Greedy word-wrap
  const lines: Array<typeof measured> = [];
  let currentLine: typeof measured = [];
  let currentW = 0;

  for (const w of measured) {
    const needed = currentLine.length === 0 ? w.width : naturalSpaceW + w.width;
    if (currentLine.length > 0 && currentW + needed > maxWidth) {
      lines.push(currentLine);
      currentLine = [w];
      currentW = w.width;
    } else {
      currentLine.push(w);
      currentW += needed;
    }
  }
  if (currentLine.length > 0) {
    lines.push(currentLine);
  }

  // Render lines with crisp full-line justification (never compressing below naturalSpaceW)
  lines.forEach((line, lineIdx) => {
    const isLastLine = lineIdx === lines.length - 1;
    const wordsTotalW = line.reduce((acc, w) => acc + w.width, 0);
    const gaps = Math.max(0, line.length - 1);
    const gapW =
      !isLastLine && gaps > 0 && maxWidth - wordsTotalW > gaps * naturalSpaceW
        ? Math.min((maxWidth - wordsTotalW) / gaps, naturalSpaceW * 2.1)
        : naturalSpaceW;

    let cursorX = x;
    const baselineY = y + lineIdx * lineHeight;
    line.forEach((w, idx) => {
      doc.setFont('times', w.bold ? 'bold' : 'normal');
      doc.text(w.text, cursorX, baselineY);
      cursorX += w.width + (idx < line.length - 1 ? gapW : 0);
    });
  });
}

export function assertAuthoritativeCertificateRecord(cert: CertificateRecord): void {
  if (!cert || typeof cert !== 'object') {
    throw new Error('Cannot generate PDF: certificate record is missing.');
  }
  const requiredFields: Array<[string, unknown]> = [
    ['id', cert.id],
    ['certificateNumber', cert.certificateNumber],
    ['scrappingRegNumber', cert.scrappingRegNumber],
    ['ownerName', cert.ownerName],
    ['vehicleRegNumber', cert.vehicleRegNumber],
    ['make', cert.make],
    ['model', cert.model],
    ['chassisNumber', cert.chassisNumber],
    ['engineNumber', cert.engineNumber],
    ['issueDate', cert.issueDate],
    ['handoverDate', cert.handoverDate],
    ['facilityRvsfCode', cert.facilityRvsfCode],
    ['qrToken', cert.qrToken],
    ['canonicalHash', cert.canonicalHash],
  ];
  for (const [field, val] of requiredFields) {
    if (typeof val !== 'string' || !val.trim()) {
      throw new Error(
        `Cannot generate PDF: authoritative database certificate field "${field}" is missing.`
      );
    }
  }
  if (!Number.isFinite(Number(cert.manufactureYear)) || Number(cert.manufactureYear) < 1950) {
    throw new Error(
      `Cannot generate PDF: invalid manufacture year on certificate ${cert.certificateNumber}.`
    );
  }
  const brand = getCertificateBrand(cert);
  const certNoUpper = cert.certificateNumber.trim().toUpperCase();
  if (brand === 'scrap_route' && !certNoUpper.startsWith('SR/')) {
    throw new Error(
      `Cannot generate PDF: Scrap Root brand mismatch for certificate number ${cert.certificateNumber}.`
    );
  }
  if (brand === 'parivahan' && certNoUpper.startsWith('SR/')) {
    throw new Error(
      `Cannot generate PDF: Parivahan brand mismatch for certificate number ${cert.certificateNumber}.`
    );
  }
}

export function verifyPdfMatchesRecord(
  cert: CertificateRecord,
  verifyUrl: string
): void {
  assertAuthoritativeCertificateRecord(cert);
  let parsed: URL;
  try {
    parsed = new URL(verifyUrl, 'https://verify.local');
  } catch {
    throw new Error('Cannot generate PDF: verification URL is malformed.');
  }
  const urlCertNo = (parsed.searchParams.get('certificateNumber') ?? '').trim().toUpperCase();
  const urlToken = (parsed.searchParams.get('token') ?? '').trim();
  if (urlCertNo !== cert.certificateNumber.trim().toUpperCase()) {
    throw new Error(
      `Cannot generate PDF: QR certificate number (${urlCertNo}) does not match record (${cert.certificateNumber}).`
    );
  }
  if (urlToken !== cert.qrToken.trim()) {
    throw new Error(
      `Cannot generate PDF: QR token does not match certificate record ${cert.certificateNumber}.`
    );
  }
}

/**
 * Helper to apply jsPDF fill opacity safely without affecting subsequent strokes/text.
 */
function withPdfOpacity(doc: jsPDF, opacity: number, drawFn: () => void): void {
  doc.saveGraphicsState();
  const gStateCtor = (doc as unknown as { GState?: new (p: { opacity: number }) => unknown })
    .GState;
  if (typeof gStateCtor === 'function') {
    doc.setGState(new gStateCtor({ opacity }));
  }
  drawFn();
  doc.restoreGraphicsState();
}

/**
 * Draws a crisp 3-arrow triangular recycling emblem (used in green header/eco badge and translucent watermark).
 */
function drawRecycleTriSymbol(
  doc: jsPDF,
  cx: number,
  cy: number,
  r: number,
  color: Rgb,
  strokeW?: number
): void {
  doc.saveGraphicsState();
  doc.setDrawColor(...color);
  doc.setFillColor(...color);
  const sw = strokeW ?? Math.max(0.45, r * 0.24);
  doc.setLineWidth(sw);
  doc.setLineCap('round');
  doc.setLineJoin('round');

  // Three curved/angled arrow segments arranged at 120-degree intervals
  for (let i = 0; i < 3; i++) {
    const baseAngle = (-90 + i * 120) * (Math.PI / 180);
    const aStart = baseAngle - 0.62;
    const aMid = baseAngle;
    const aEnd = baseAngle + 0.56;

    const rOuter = r * 0.94;
    const rCorner = r * 1.06;
    const x1 = cx + rOuter * Math.cos(aStart);
    const y1 = cy + rOuter * Math.sin(aStart);
    const xm = cx + rCorner * Math.cos(aMid);
    const ym = cy + rCorner * Math.sin(aMid);
    const x2 = cx + rOuter * Math.cos(aEnd);
    const y2 = cy + rOuter * Math.sin(aEnd);

    doc.line(x1, y1, xm, ym);
    doc.line(xm, ym, x2, y2);

    // Arrowhead at (x2, y2) pointing along tangent (xm->x2)
    const dir = Math.atan2(y2 - ym, x2 - xm);
    const headLen = Math.max(1.05, r * 0.42);
    const hAngle = 0.64;
    const tx = x2 + headLen * 0.42 * Math.cos(dir);
    const ty = y2 + headLen * 0.42 * Math.sin(dir);
    const lx = x2 - headLen * Math.cos(dir - hAngle);
    const ly = y2 - headLen * Math.sin(dir - hAngle);
    const rx = x2 - headLen * Math.cos(dir + hAngle);
    const ry = y2 - headLen * Math.sin(dir + hAngle);
    doc.triangle(tx, ty, lx, ly, rx, ry, 'F');
  }
  doc.restoreGraphicsState();
}

/**
 * Draws the sleek right-tilted green leaf icon for the Parivahan reference header.
 */
function drawParivahanTiltedLeaf(doc: jsPDF, cx: number, cy: number, color: Rgb): void {
  doc.saveGraphicsState();
  const pts: Array<[number, number]> = [
    [cx + 4.4, cy - 6.8], // upper-right tip
    [cx + 4.8, cy - 2.4],
    [cx + 3.4, cy + 1.8],
    [cx + 0.6, cy + 4.5],
    [cx - 2.2, cy + 5.2], // lower-left base
    [cx - 4.2, cy + 2.4],
    [cx - 4.0, cy - 1.8],
    [cx - 1.5, cy - 5.0],
    [cx + 1.6, cy - 6.4],
  ];
  const segs: Array<[number, number]> = [];
  for (let i = 1; i < pts.length; i++) {
    segs.push([pts[i][0] - pts[i - 1][0], pts[i][1] - pts[i - 1][1]]);
  }
  doc.setFillColor(...color);
  doc.lines(segs, pts[0][0], pts[0][1], [1, 1], 'F', true);

  // Subtle pale midrib vein
  doc.setDrawColor(236, 248, 236);
  doc.setLineWidth(0.35);
  doc.line(cx - 2.0, cy + 5.0, cx + 3.5, cy - 5.2);

  // Short downward-left stem
  doc.setDrawColor(...color);
  doc.setLineWidth(0.7);
  doc.line(cx - 2.2, cy + 5.0, cx - 3.3, cy + 7.2);
  doc.restoreGraphicsState();
}

/**
 * Draws minimal white icons inside dark-navy section tabs (Owner, Bike, Document).
 */
function drawWhiteTabIcon(
  doc: jsPDF,
  cx: number,
  cy: number,
  kind: 'owner' | 'vehicle' | 'terms'
): void {
  doc.saveGraphicsState();
  doc.setFillColor(255, 255, 255);
  doc.setDrawColor(255, 255, 255);

  if (kind === 'owner') {
    doc.circle(cx, cy - 1.05, 0.95, 'F');
    doc.roundedRect(cx - 1.85, cy + 0.15, 3.7, 1.9, 0.85, 0.85, 'F');
  } else if (kind === 'vehicle') {
    doc.setLineWidth(0.36);
    doc.circle(cx - 1.65, cy + 0.95, 0.85, 'S');
    doc.circle(cx + 1.65, cy + 0.95, 0.85, 'S');
    doc.line(cx - 1.65, cy + 0.95, cx - 0.3, cy - 0.35);
    doc.line(cx - 0.3, cy - 0.35, cx + 1.0, cy - 0.35);
    doc.line(cx + 1.0, cy - 0.35, cx + 1.65, cy + 0.95);
    doc.line(cx + 0.55, cy - 1.15, cx + 1.15, cy - 0.35);
    doc.line(cx - 0.85, cy - 0.65, cx + 0.2, cy - 0.65);
  } else {
    doc.setLineWidth(0.32);
    doc.roundedRect(cx - 1.45, cy - 1.85, 2.9, 3.7, 0.35, 0.35, 'S');
    doc.line(cx - 0.85, cy - 0.85, cx + 0.85, cy - 0.85);
    doc.line(cx - 0.85, cy + 0.0, cx + 0.85, cy + 0.0);
    doc.line(cx - 0.85, cy + 0.85, cx + 0.45, cy + 0.85);
  }
  doc.restoreGraphicsState();
}

/**
 * Draws the dark-navy beveled ribbon tab + subtle pale blue-grey header extension bar
 * matching the approved Parivahan Scrappers reference layout.
 */
function drawParivahanSectionTab(
  doc: jsPDF,
  x: number,
  y: number,
  totalW: number,
  tabW: number,
  h: number,
  iconKind: 'owner' | 'vehicle' | 'terms',
  title: string
): void {
  const slant = 4.6;
  // Subtle translucent pale blue-grey horizontal extension behind tab
  withPdfOpacity(doc, 0.72, () => {
    doc.setFillColor(220, 230, 242);
    doc.roundedRect(x, y + 1.2, totalW, h - 1.2, 1.4, 1.4, 'F');
  });

  // Dark navy beveled tab polygon (rounded top-left via overlapping roundedRect + polygon)
  doc.setFillColor(15, 45, 82); // #0F2D52
  doc.roundedRect(x, y, tabW - 2.0, h, 2.0, 2.0, 'F');
  doc.rect(x, y + h / 2, tabW - 2.0, h / 2, 'F');
  const pts: Array<[number, number]> = [
    [tabW - 4.0, 0],
    [tabW, 0],
    [tabW + slant, h],
    [tabW - 4.0, h],
  ];
  const segs: Array<[number, number]> = [];
  for (let i = 1; i < pts.length; i++) {
    segs.push([pts[i][0] - pts[i - 1][0], pts[i][1] - pts[i - 1][1]]);
  }
  doc.lines(segs, x + pts[0][0], y + pts[0][1], [1, 1], 'F', true);

  // White icon & bold white serif section heading
  drawWhiteTabIcon(doc, x + 5.2, y + h / 2 + 0.1, iconKind);
  doc.setFont('times', 'bold');
  doc.setFontSize(9.8);
  doc.setTextColor(255, 255, 255);
  doc.text(title, x + 9.4, y + h * 0.69);
}

/**
 * Draws the centered translucent circular PARIVAHAN SCRAPPERS watermark with inner recycling emblem
 * and laurel accents matching the approved reference image.
 */
function drawParivahanReferenceWatermark(doc: jsPDF, cx: number, cy: number): void {
  const outerR = 45.2;
  const outerInnerR = 43.2;
  const innerRingR = 30.8;
  const strokeCol: Rgb = [192, 205, 219]; // #C0CDDB subtle & crisp
  const textCol: Rgb = [182, 196, 211]; // #B6C4D3
  const emblemCol: Rgb = [206, 217, 228]; // #CED9E4 soft translucent emblem behind text

  doc.saveGraphicsState();

  // Outer double solid ring
  doc.setDrawColor(...strokeCol);
  doc.setLineWidth(0.7);
  doc.circle(cx, cy, outerR, 'S');
  doc.setLineWidth(0.32);
  doc.circle(cx, cy, outerInnerR, 'S');

  // Inner circle enclosing the central recycling symbol
  doc.setLineWidth(0.55);
  doc.circle(cx, cy, innerRingR, 'S');

  // Central translucent recycling emblem
  drawRecycleTriSymbol(doc, cx, cy, 13.0, emblemCol, 2.35);

  // Top curved arc: PARIVAHAN SCRAPPERS
  doc.setTextColor(...textCol);
  doc.setFont('times', 'bold');
  doc.setFontSize(13.6);
  const topText = COMPANY_HEADER_NAME;
  const topRadius = 35.6;
  const topSpanDeg = 132;
  const topStartDeg = -90 - topSpanDeg / 2;
  const topStepDeg = topSpanDeg / Math.max(1, topText.length - 1);

  for (let i = 0; i < topText.length; i++) {
    const ch = topText[i];
    if (ch === ' ') continue;
    const deg = topStartDeg + i * topStepDeg;
    const rad = (deg * Math.PI) / 180;
    const tx = cx + topRadius * Math.cos(rad);
    const ty = cy + topRadius * Math.sin(rad);
    const rotDeg = -(deg + 90);
    doc.text(ch, tx, ty, { align: 'center', angle: rotDeg });
  }

  // Bottom curved arc: RESPONSIBLE RECYCLING • GREENER INDIA
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(6.9);
  const bottomText = 'RESPONSIBLE RECYCLING  •  GREENER INDIA';
  const bottomRadius = 38.2;
  const bottomSpanDeg = 114;
  const bottomStartDeg = 90 + bottomSpanDeg / 2;
  const bottomStepDeg = bottomSpanDeg / Math.max(1, bottomText.length - 1);

  for (let i = 0; i < bottomText.length; i++) {
    const ch = bottomText[i];
    if (ch === ' ') continue;
    const deg = bottomStartDeg - i * bottomStepDeg;
    const rad = (deg * Math.PI) / 180;
    const tx = cx + bottomRadius * Math.cos(rad);
    const ty = cy + bottomRadius * Math.sin(rad);
    const rotDeg = 90 - deg;
    doc.text(ch, tx, ty, { align: 'center', angle: rotDeg });
  }

  // Small laurel leaf accents along left (168..198 deg) and right (-18..12 deg)
  doc.setFillColor(...textCol);
  for (const side of [-1, 1]) {
    for (let k = -2; k <= 2; k++) {
      const deg = (side === 1 ? 6 : 174) + k * 7.2;
      const rad = (deg * Math.PI) / 180;
      const lx = cx + 37.0 * Math.cos(rad);
      const ly = cy + 37.0 * Math.sin(rad);
      doc.circle(lx, ly, 0.75, 'F');
    }
  }

  doc.restoreGraphicsState();
}

/**
 * Draws the 3 Environmental Responsibility circular icons & labels for the Parivahan reference footer row.
 */
function drawParivahanEcoBadges(
  doc: jsPDF,
  iconCx: number,
  textX: number,
  startY: number,
  palette: BrandPalette
): void {
  const rowGap = 8.0;
  const r = 3.2;
  const ecoGreen: Rgb = [46, 125, 50]; // #2E7D32

  // Row 1: Leaf inside circle
  const y1 = startY;
  doc.setDrawColor(...ecoGreen);
  doc.setLineWidth(0.35);
  doc.circle(iconCx, y1, r, 'S');
  drawSmallTiltedLeaf(doc, iconCx, y1, 3.0, { ...palette, smallLeafGreen: ecoGreen });

  doc.setFont('helvetica', 'normal');
  doc.setFontSize(9.5);
  doc.setTextColor(17, 24, 39);
  doc.text('Environmentally Responsible', textX, y1 + 1.15);

  // Row 2: 3-arrow recycling icon inside circle
  const y2 = startY + rowGap;
  doc.setDrawColor(...ecoGreen);
  doc.setLineWidth(0.35);
  doc.circle(iconCx, y2, r, 'S');
  drawRecycleTriSymbol(doc, iconCx, y2, 1.75, ecoGreen, 0.42);

  doc.setFont('helvetica', 'normal');
  doc.setFontSize(9.5);
  doc.setTextColor(17, 24, 39);
  doc.text('Resource Conservation', textX, y2 + 1.15);

  // Row 3: Sprout inside circle
  const y3 = startY + rowGap * 2;
  doc.setDrawColor(...ecoGreen);
  doc.setLineWidth(0.35);
  doc.circle(iconCx, y3, r, 'S');
  doc.setLineWidth(0.35);
  doc.line(iconCx, y3 + 1.5, iconCx, y3 - 0.4);
  doc.setFillColor(...ecoGreen);
  doc.ellipse(iconCx - 0.95, y3 - 0.55, 0.95, 0.55, 'F');
  doc.ellipse(iconCx + 0.95, y3 - 0.55, 0.95, 0.55, 'F');

  doc.setFont('helvetica', 'normal');
  doc.setFontSize(9.5);
  doc.setTextColor(17, 24, 39);
  doc.text('Sustainable Tomorrow', textX, y3 + 1.15);
}

/**
 * Draws the justified introductory paragraph for the Parivahan Scrappers reference layout,
 * retaining bold "PARIVAHAN SCRAPPERS (A UNIT OF SCRAP ROOT (VERIFIED))".
 */
function drawParivahanReferenceIntro(
  doc: jsPDF,
  x: number,
  y: number,
  maxWidth: number,
  navy: Rgb
): void {
  const words: Array<{ text: string; bold: boolean }> = [
    ...'This is to certify that the motor vehicle mentioned below has been received by'
      .split(' ')
      .map((text) => ({ text, bold: false })),
    ...`${COMPANY_HEADER_NAME} (${SCRAP_ROUTE_UNIT_SUBTITLE})`
      .split(' ')
      .map((text) => ({ text, bold: true })),
    ...'for dismantling and environmentally sound recycling, in accordance with the provisions of the Vehicle Scrappage Policy and all applicable environmental regulations.'
      .split(' ')
      .map((text) => ({ text, bold: false })),
  ];

  const fontSize = 9.5;
  const lineHeight = 4.65;
  doc.setFont('times', 'normal');
  doc.setFontSize(fontSize);
  doc.setTextColor(17, 24, 39);

  const naturalSpaceW = Math.max(doc.getTextWidth(' '), 0.95);
  const measured = words.map((w) => {
    doc.setFont('times', w.bold ? 'bold' : 'normal');
    const rawW = doc.getTextWidth(w.text);
    return { ...w, width: w.bold ? rawW + 0.35 : rawW };
  });

  const lines: Array<typeof measured> = [];
  let currentLine: typeof measured = [];
  let currentW = 0;

  for (const w of measured) {
    const needed = currentLine.length === 0 ? w.width : naturalSpaceW + w.width;
    if (currentLine.length > 0 && currentW + needed > maxWidth) {
      lines.push(currentLine);
      currentLine = [w];
      currentW = w.width;
    } else {
      currentLine.push(w);
      currentW += needed;
    }
  }
  if (currentLine.length > 0) lines.push(currentLine);

  lines.forEach((line, lineIdx) => {
    const isLastLine = lineIdx === lines.length - 1;
    const wordsTotalW = line.reduce((acc, w) => acc + w.width, 0);
    const gaps = Math.max(0, line.length - 1);
    const gapW =
      !isLastLine && gaps > 0 && maxWidth - wordsTotalW > gaps * naturalSpaceW
        ? Math.min((maxWidth - wordsTotalW) / gaps, naturalSpaceW * 2.0)
        : naturalSpaceW;

    let cursorX = x;
    const baselineY = y + lineIdx * lineHeight;
    line.forEach((w, idx) => {
      doc.setFont('times', w.bold ? 'bold' : 'normal');
      doc.setTextColor(...(w.bold ? navy : ([17, 24, 39] as Rgb)));
      doc.text(w.text, cursorX, baselineY);
      cursorX += w.width + (idx < line.length - 1 ? gapW : 0);
    });
  });
}

/**
 * Renders the permanent default Parivahan Scrappers A4 portrait certificate matching the
 * approved Vehicle Scrapping Certificate Layout reference image.
 */
async function renderParivahanReferencePdf(
  doc: jsPDF,
  cert: CertificateRecord,
  options?: PdfBrandingOptions
): Promise<{ doc: jsPDF; fileName: string; verifyUrl: string }> {
  const palette = PARIVAHAN_COLORS;
  const pageWidth = doc.internal.pageSize.getWidth(); // 210
  const pageHeight = doc.internal.pageSize.getHeight(); // 297
  const centerX = pageWidth / 2; // 105

  const navy: Rgb = [11, 37, 69]; // #0B2545
  const tabNavy: Rgb = [15, 45, 82]; // #0F2D52
  const pillFill: Rgb = [220, 230, 242]; // #DCE6F2
  const pillBorder: Rgb = [149, 175, 201]; // #95AFC9
  const cardBorder: Rgb = [93, 118, 148]; // #5D7694
  const rowRule: Rgb = [154, 176, 199]; // #9AB0C7
  const labelTint: Rgb = [232, 239, 247]; // #E8EFF7
  const ribbonFill: Rgb = [215, 231, 206]; // #D7E7CE
  const ecoGreen: Rgb = [46, 125, 50]; // #2E7D32
  const inkDark: Rgb = [17, 24, 39]; // #111827

  const contentX = 8.4;
  const contentRight = 201.6;
  const contentW = contentRight - contentX; // 193.2mm

  // =========================================================================
  // 1. DOUBLE-LINE OUTER BORDER
  // =========================================================================
  doc.setDrawColor(...navy);
  doc.setLineWidth(0.65);
  doc.rect(3.8, 3.8, pageWidth - 7.6, pageHeight - 7.6);
  doc.setLineWidth(0.25);
  doc.rect(5.2, 5.2, pageWidth - 10.4, pageHeight - 10.4);

  // =========================================================================
  // 2. TOP HEADER — PARIVAHAN SCRAPPERS & RESPONSIBLE RECYCLING
  // =========================================================================
  doc.setFont('times', 'bold');
  doc.setFontSize(25.2);
  doc.setTextColor(...navy);
  doc.text(COMPANY_HEADER_NAME, contentX + 1.5, 16.0);

  const iconX = contentX + 3.6;
  const contactX = contentX + 7.6;
  doc.setFont('helvetica', 'normal');
  doc.setFontSize(8.8);
  doc.setTextColor(...inkDark);

  drawPinIcon(doc, iconX, 21.0, navy);
  doc.text(COMPANY_ADDRESS_LINE, contactX, 21.9);

  drawPhoneIcon(doc, iconX, 26.0, navy);
  doc.text(COMPANY_PHONE_LINE, contactX, 26.9);

  drawGlobeIcon(doc, iconX, 31.1, 1.4, navy);
  doc.text(COMPANY_WEBSITE_LINE, contactX, 32.0);

  // Vertical Header Divider
  doc.setDrawColor(...tabNavy);
  doc.setLineWidth(0.32);
  doc.line(148.5, 8.6, 148.5, 33.4);

  // Top-Right Tilted Leaf & Responsible Recycling Greener India
  drawParivahanTiltedLeaf(doc, 160.2, 20.5, ecoGreen);

  doc.setFont('times', 'bold');
  doc.setFontSize(11.6);
  doc.setTextColor(...navy);
  doc.text('Responsible', 170.0, 14.8);
  doc.text('Recycling', 170.0, 19.7);
  doc.setTextColor(...ecoGreen);
  doc.text('Greener India', 170.0, 24.6);

  // Subtle curved green underline beneath Greener India
  doc.setDrawColor(...ecoGreen);
  doc.setLineWidth(0.7);
  const swooshPts: Array<[number, number]> = [
    [170.0, 29.0],
    [175.0, 27.6],
    [181.5, 27.2],
    [188.5, 27.8],
    [194.5, 27.7],
    [199.5, 26.8],
  ];
  for (let i = 1; i < swooshPts.length; i++) {
    doc.line(swooshPts[i - 1][0], swooshPts[i - 1][1], swooshPts[i][0], swooshPts[i][1]);
  }

  // Horizontal Header Rule
  doc.setDrawColor(...navy);
  doc.setLineWidth(0.42);
  doc.line(contentX, 35.8, contentRight, 35.8);

  // =========================================================================
  // 3. METADATA STRIP — Certificate No., Reg. No., Recycling Emblem & Date of Issue
  // =========================================================================
  const leftPillW = 73.5;
  const pillH = 6.7;

  // Certificate No. Pill
  doc.setFillColor(...pillFill);
  doc.setDrawColor(...pillBorder);
  doc.setLineWidth(0.3);
  doc.roundedRect(contentX, 38.4, leftPillW, pillH, 2.7, 2.7, 'FD');
  doc.setTextColor(...navy);
  drawFittedSingleLine(
    doc,
    `Certificate No. : ${cert.certificateNumber}`,
    contentX + leftPillW / 2,
    43.0,
    leftPillW - 5,
    'times',
    'bold',
    10.4,
    7.8,
    'center'
  );

  // Reg. No. Pill (actual dynamically generated scrapping registration number)
  doc.setFillColor(...pillFill);
  doc.setDrawColor(...pillBorder);
  doc.setLineWidth(0.3);
  doc.roundedRect(contentX, 46.4, leftPillW, pillH, 2.7, 2.7, 'FD');
  doc.setTextColor(...navy);
  drawFittedSingleLine(
    doc,
    `Reg. No. : ${cert.scrappingRegNumber}`,
    contentX + leftPillW / 2,
    51.0,
    leftPillW - 5,
    'times',
    'bold',
    10.4,
    7.8,
    'center'
  );

  // Center Recycling Emblem flanked by crisp double horizontal navy rules
  const midY = 45.8;
  doc.setDrawColor(...tabNavy);
  doc.setLineWidth(0.42);
  doc.line(85.0, midY - 0.45, 96.5, midY - 0.45);
  doc.line(113.5, midY - 0.45, 134.5, midY - 0.45);
  doc.setLineWidth(0.24);
  doc.line(88.0, midY + 0.55, 96.5, midY + 0.55);
  doc.line(113.5, midY + 0.55, 131.5, midY + 0.55);
  drawRecycleTriSymbol(doc, centerX, midY, 4.6, ecoGreen, 1.1);

  // Right Pill — Date of Issue
  const rightPillW = 63.4;
  const rightPillX = contentRight - rightPillW;
  doc.setFillColor(...pillFill);
  doc.setDrawColor(...pillBorder);
  doc.setLineWidth(0.3);
  doc.roundedRect(rightPillX, 42.2, rightPillW, 7.2, 2.8, 2.8, 'FD');
  doc.setTextColor(...navy);
  drawFittedSingleLine(
    doc,
    `Date of Issue : ${formatDisplayDate(cert.issueDate)}`,
    rightPillX + rightPillW / 2,
    47.1,
    rightPillW - 5,
    'times',
    'bold',
    10.4,
    7.8,
    'center'
  );

  // =========================================================================
  // 4. MAIN TITLE, SUBTITLE, GREEN RIBBON & INTRO PARAGRAPH
  // =========================================================================
  doc.setFont('times', 'bold');
  doc.setFontSize(23.2);
  doc.setTextColor(...navy);
  doc.text('VEHICLE SCRAPPING CERTIFICATE', centerX, 63.2, { align: 'center' });

  doc.setDrawColor(...tabNavy);
  doc.setLineWidth(0.32);
  doc.line(15.5, 68.1, 31.0, 68.1);
  doc.line(179.0, 68.1, 194.5, 68.1);

  doc.setFont('helvetica', 'bold');
  doc.setFontSize(7.4);
  doc.setTextColor(...tabNavy);
  drawCenteredSpacedText(
    doc,
    'ISSUED IN ACCORDANCE WITH APPLICABLE VEHICLE SCRAPPAGE REGULATIONS',
    centerX,
    69.0,
    0.26
  );

  // Soft green sustainability ribbon with inward-notched ends
  const ribX = 31.0;
  const ribY = 72.2;
  const ribW = 148.0;
  const ribH = 6.2;
  const notch = 3.2;
  doc.setFillColor(...ribbonFill);
  const ribPts: Array<[number, number]> = [
    [ribX, ribY],
    [ribX + ribW, ribY],
    [ribX + ribW - notch, ribY + ribH / 2],
    [ribX + ribW, ribY + ribH],
    [ribX, ribY + ribH],
    [ribX + notch, ribY + ribH / 2],
  ];
  const ribSegs: Array<[number, number]> = [];
  for (let i = 1; i < ribPts.length; i++) {
    ribSegs.push([ribPts[i][0] - ribPts[i - 1][0], ribPts[i][1] - ribPts[i - 1][1]]);
  }
  doc.lines(ribSegs, ribPts[0][0], ribPts[0][1], [1, 1], 'F', true);

  doc.setFont('times', 'bold');
  doc.setFontSize(9.8);
  doc.setTextColor(21, 46, 28);
  drawCenteredSpacedText(
    doc,
    'RESPONSIBLE SCRAPPING FOR A GREENER TOMORROW',
    centerX,
    76.55,
    0.28
  );

  // Introductory Paragraph (contains PARIVAHAN SCRAPPERS (A UNIT OF SCRAP ROOT (VERIFIED)) ONLY here)
  drawParivahanReferenceIntro(doc, contentX + 1.0, 84.2, contentW - 2.0, navy);

  // =========================================================================
  // 5. PREPARE OWNER & VEHICLE TABLE GEOMETRY (DYNAMICALLY SUPPORTS OPTIONAL ADDRESS/ID)
  // =========================================================================
  const leftColW = 124.8; // x = 8.4 .. 133.2
  const qrGap = 3.6;
  const qrCardX = contentX + leftColW + qrGap; // 136.8
  const qrCardW = contentRight - qrCardX; // 64.8mm
  const qrCenterX = qrCardX + qrCardW / 2; // 169.2mm

  const trimmedAddress = (cert.ownerAddress ?? '').trim();
  const trimmedIdNumber = (cert.idProofNumber ?? '').trim();
  const formattedIdProof = trimmedIdNumber
    ? `${cert.idProofType ? `${cert.idProofType}: ` : ''}${trimmedIdNumber}`
    : '';

  const ownerRows: Array<{ label: string; value: string; kind: 'name' | 'address' | 'id' }> = [
    { label: 'Owner Name', value: cert.ownerName.toUpperCase(), kind: 'name' },
  ];
  if (trimmedAddress) {
    ownerRows.push({ label: 'Address', value: trimmedAddress, kind: 'address' });
  }
  if (formattedIdProof) {
    ownerRows.push({ label: 'ID Proof Number', value: formattedIdProof, kind: 'id' });
  }

  const col1W = 53.0;
  const colonColW = 7.4;
  const col1EndX = contentX + col1W;
  const col2EndX = col1EndX + colonColW;
  const colonCenterX = col1EndX + colonColW / 2;
  const valStartX = col2EndX + 2.8;
  const valMaxW = contentX + leftColW - valStartX - 2.4;

  // Measure dynamic row heights so multi-line addresses sit centered without touching borders
  const baseOwnerRowH = ownerRows.length === 1 ? 8.2 : ownerRows.length === 2 ? 7.2 : 6.4;
  const ownerRowHeights = ownerRows.map((row) => {
    if (row.kind !== 'address') return baseOwnerRowH;
    doc.setFont('helvetica', 'normal');
    doc.setFontSize(7.8);
    const wrapped = doc.splitTextToSize(row.value, valMaxW) as string[];
    return wrapped.length > 1 ? Math.max(baseOwnerRowH, 8.8) : baseOwnerRowH;
  });

  const secAY = 100.2;
  const tabH = 6.7;
  const ownerCardY = secAY + tabH;
  const ownerCardH = Number(
    ownerRowHeights.reduce((sum, h) => sum + h, 0).toFixed(2)
  );
  const secABottom = ownerCardY + ownerCardH;

  const secBY = Number((secABottom + (ownerRows.length === 1 ? 5.2 : 3.0)).toFixed(2));
  const vehCardY = secBY + tabH;
  const vehRowH = ownerRows.length === 1 ? 7.45 : ownerRows.length === 2 ? 6.6 : 5.95;
  const vehCardH = Number((8 * vehRowH).toFixed(2));
  const vehBottom = vehCardY + vehCardH;

  // =========================================================================
  // 6. CENTERED TRANSLUCENT CIRCULAR WATERMARK BEHIND SECTIONS A & B
  // =========================================================================
  const wmCenterY = Number(((ownerCardY + vehBottom) / 2 + 2.0).toFixed(2));
  drawParivahanReferenceWatermark(doc, 98.5, wmCenterY);

  // =========================================================================
  // 7. SECTION A — OWNER DETAILS (3-column Label | : | Value)
  // =========================================================================
  drawParivahanSectionTab(doc, contentX, secAY, leftColW, 60.5, tabH, 'owner', 'A. OWNER DETAILS');

  // Subtle translucent label column tint so watermark shows cleanly behind
  withPdfOpacity(doc, 0.56, () => {
    doc.setFillColor(...labelTint);
    doc.rect(contentX + 0.2, ownerCardY + 0.2, col1W - 0.2, ownerCardH - 0.4, 'F');
  });

  doc.setDrawColor(...cardBorder);
  doc.setLineWidth(0.35);
  doc.roundedRect(contentX, ownerCardY, leftColW, ownerCardH, 1.8, 1.8, 'S');
  doc.setDrawColor(...rowRule);
  doc.setLineWidth(0.28);
  doc.line(col1EndX, ownerCardY, col1EndX, ownerCardY + ownerCardH);
  doc.line(col2EndX, ownerCardY, col2EndX, ownerCardY + ownerCardH);

  let currentOwnerY = ownerCardY;
  ownerRows.forEach((row, idx) => {
    const rowTop = currentOwnerY;
    const rowH = ownerRowHeights[idx];
    const baseY = rowTop + rowH * 0.64;

    if (idx > 0) {
      doc.setDrawColor(...rowRule);
      doc.setLineWidth(0.24);
      doc.line(contentX, rowTop, contentX + leftColW, rowTop);
    }

    doc.setFont('helvetica', 'bold');
    doc.setFontSize(8.8);
    doc.setTextColor(...inkDark);
    doc.text(row.label, contentX + 3.0, baseY);
    doc.text(':', colonCenterX, baseY, { align: 'center' });

    if (row.kind === 'name') {
      doc.setTextColor(...navy);
      drawFittedSingleLine(
        doc,
        row.value,
        valStartX,
        baseY,
        valMaxW,
        'helvetica',
        'bold',
        9.0,
        6.8
      );
    } else if (row.kind === 'address') {
      doc.setTextColor(...inkDark);
      doc.setFont('helvetica', 'normal');
      doc.setFontSize(7.8);
      const isMulti = (doc.splitTextToSize(row.value, valMaxW) as string[]).length > 1;
      const addrStartY = isMulti ? rowTop + 3.7 : baseY;
      drawFittedMultiLine(
        doc,
        row.value,
        valStartX,
        addrStartY,
        valMaxW,
        2,
        'helvetica',
        'normal',
        7.8,
        3.3,
        6.2
      );
    } else {
      doc.setTextColor(...inkDark);
      drawFittedSingleLine(
        doc,
        row.value,
        valStartX,
        baseY,
        valMaxW,
        'helvetica',
        'normal',
        8.4,
        6.6
      );
    }
    currentOwnerY += rowH;
  });

  // =========================================================================
  // 8. SECTION B — VEHICLE DETAILS (8 rows, 3-column Label | : | Value)
  // =========================================================================
  drawParivahanSectionTab(
    doc,
    contentX,
    secBY,
    leftColW,
    60.5,
    tabH,
    'vehicle',
    'B. VEHICLE DETAILS'
  );

  // Subtle translucent label column tint
  withPdfOpacity(doc, 0.56, () => {
    doc.setFillColor(...labelTint);
    doc.rect(contentX + 0.2, vehCardY + 0.2, col1W - 0.2, vehCardH - 0.4, 'F');
  });

  doc.setDrawColor(...cardBorder);
  doc.setLineWidth(0.35);
  doc.roundedRect(contentX, vehCardY, leftColW, vehCardH, 1.8, 1.8, 'S');
  doc.setDrawColor(...rowRule);
  doc.setLineWidth(0.28);
  doc.line(col1EndX, vehCardY, col1EndX, vehCardY + vehCardH);
  doc.line(col2EndX, vehCardY, col2EndX, vehCardY + vehCardH);

  const showFullChassisEngine = options?.unhideChassisEngine ?? cert.unhideChassisEngine === true;
  const displayChassis = formatChassisOrEngine(cert.chassisNumber, showFullChassisEngine);
  const displayEngine = formatChassisOrEngine(cert.engineNumber, showFullChassisEngine);

  const vehicleRows: Array<{ label: string; value: string; boldValue?: boolean }> = [
    { label: 'Registration No. for Scrapping', value: cert.scrappingRegNumber, boldValue: true },
    { label: 'Vehicle Reg. (RC) No.', value: cert.vehicleRegNumber, boldValue: true },
    { label: 'Chassis No.', value: displayChassis },
    { label: 'Engine No.', value: displayEngine },
    { label: 'Maker (Bike Brand)', value: cert.make },
    { label: 'Model', value: cert.model },
    { label: 'Year of Manufacture', value: String(cert.manufactureYear) },
    { label: 'Date of Handover', value: formatDisplayDate(cert.handoverDate) },
  ];

  vehicleRows.forEach((row, idx) => {
    const rowTop = vehCardY + idx * vehRowH;
    const baseY = rowTop + vehRowH * 0.65;

    if (idx > 0) {
      doc.setDrawColor(...rowRule);
      doc.setLineWidth(0.24);
      doc.line(contentX, rowTop, contentX + leftColW, rowTop);
    }

    doc.setFont('helvetica', 'bold');
    doc.setFontSize(8.6);
    doc.setTextColor(...inkDark);
    doc.text(row.label, contentX + 3.0, baseY);
    doc.text(':', colonCenterX, baseY, { align: 'center' });

    doc.setTextColor(...(row.boldValue ? navy : inkDark));
    drawFittedSingleLine(
      doc,
      row.value,
      valStartX,
      baseY,
      valMaxW,
      'helvetica',
      row.boldValue ? 'bold' : 'normal',
      8.7,
      6.6
    );
  });

  // =========================================================================
  // 9. RIGHT COLUMN — LARGE QR VERIFICATION PANEL (PURE WHITE, UNOBSTRUCTED)
  // =========================================================================
  const qrCardY = secAY;
  const qrCardH = Math.max(92.0, vehBottom - secAY);

  doc.setFillColor(255, 255, 255);
  doc.setDrawColor(...cardBorder);
  doc.setLineWidth(0.35);
  doc.roundedRect(qrCardX, qrCardY, qrCardW, qrCardH, 2.8, 2.8, 'FD');

  const verifyUrl = buildVerificationUrl(cert, options?.customDomain);
  verifyPdfMatchesRecord(cert, verifyUrl);
  const qrDataUrl = await generateQrDataUrl(verifyUrl);

  const qrImgSize = Math.min(54.0, qrCardH - 35.0);
  const qrImgX = qrCenterX - qrImgSize / 2;
  const qrImgY = qrCardY + Math.max(8.0, (qrCardH - 30.5 - qrImgSize) / 2 + 2.0);
  doc.addImage(qrDataUrl, 'PNG', qrImgX, qrImgY, qrImgSize, qrImgSize);

  // Dark Navy Pill: TO VERIFY THE AUTHENTICITY
  const authPillX = qrCardX + 3.2;
  const authPillW = qrCardW - 6.4;
  const authPillY = qrCardY + qrCardH - 25.0;
  doc.setFillColor(...navy);
  doc.roundedRect(authPillX, authPillY, authPillW, 6.4, 3.0, 3.0, 'F');
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(8.1);
  doc.setTextColor(255, 255, 255);
  doc.text('TO VERIFY THE AUTHENTICITY', qrCenterX, authPillY + 4.3, { align: 'center' });

  // LIFETIME SCAN & VERIFY with green accent bars
  const lifetimeY = authPillY + 10.6;
  doc.setDrawColor(...ecoGreen);
  doc.setLineWidth(0.5);
  doc.line(authPillX + 0.5, lifetimeY - 0.9, authPillX + 7.2, lifetimeY - 0.9);
  doc.line(authPillX + authPillW - 7.2, lifetimeY - 0.9, authPillX + authPillW - 0.5, lifetimeY - 0.9);

  doc.setFont('helvetica', 'bold');
  doc.setFontSize(8.1);
  doc.setTextColor(...navy);
  doc.text('LIFETIME SCAN & VERIFY', qrCenterX, lifetimeY, { align: 'center' });

  // Bottom Certificate Number Pill inside QR card
  const certPillX = qrCardX + 5.6;
  const certPillW = qrCardW - 11.2;
  const certPillY = qrCardY + qrCardH - 10.8;
  doc.setFillColor(...pillFill);
  doc.roundedRect(certPillX, certPillY, certPillW, 7.2, 2.8, 2.8, 'F');
  doc.setTextColor(...navy);
  drawFittedSingleLine(
    doc,
    cert.certificateNumber,
    qrCenterX,
    certPillY + 4.95,
    certPillW - 4,
    'helvetica',
    'bold',
    10.4,
    7.4,
    'center'
  );

  // =========================================================================
  // 10. SECTION C — TERMS & CERTIFICATIONS
  // =========================================================================
  const secCY = Number((Math.max(vehBottom, qrCardY + qrCardH) + 4.8).toFixed(2));
  drawParivahanSectionTab(
    doc,
    contentX,
    secCY,
    contentW,
    80.0,
    tabH,
    'terms',
    'C. TERMS & CERTIFICATIONS'
  );

  const termsCardY = secCY + tabH;
  const termsCardH = 38.6;
  doc.setFillColor(246, 249, 253); // #F6F9FD
  doc.setDrawColor(...cardBorder);
  doc.setLineWidth(0.35);
  doc.roundedRect(contentX, termsCardY, contentW, termsCardH, 1.8, 1.8, 'FD');

  const terms: Array<{ num: string; text: string }> = [
    {
      num: '1',
      text: 'Parivahan Scrappers undertakes to dismantle the vehicle and process all recoverable metal, plastic, and fluid components through authorized channels compliant with environmental and recycling standards.',
    },
    {
      num: '2',
      text: 'Once accepted for scrapping, the vehicle, its chassis, engine, or registered component parts shall not be restored, resold, re-registered, or returned to road use in any jurisdiction.',
    },
    {
      num: '3',
      text: 'This certificate, with the scrapping video record, constitutes complete documentary proof of the vehicle disposal furnished to the customer.',
    },
    {
      num: '4',
      text: "This certificate is issued as proof of handover and processing intent; statutory de-registration remains the customer's responsibility with the transport authority.",
    },
  ];

  const badgeX = contentX + 4.0;
  const termTextX = contentX + 13.6;
  const termMaxW = contentRight - termTextX - 3.2;
  let termY = termsCardY + 5.6;

  for (const term of terms) {
    doc.setFillColor(...navy);
    doc.roundedRect(badgeX, termY - 3.2, 6.4, 4.7, 1.5, 1.5, 'F');
    doc.setFont('helvetica', 'bold');
    doc.setFontSize(8.0);
    doc.setTextColor(255, 255, 255);
    doc.text(term.num, badgeX + 3.2, termY + 0.1, { align: 'center' });

    doc.setFont('helvetica', 'normal');
    doc.setFontSize(8.2);
    doc.setTextColor(...inkDark);
    const wrapped = doc.splitTextToSize(term.text, termMaxW) as string[];
    wrapped.forEach((line, idx) => {
      doc.text(line, termTextX, termY + idx * 3.6);
    });
    termY += Math.max(8.6, wrapped.length * 3.6 + 2.2);
  }

  // =========================================================================
  // 11. BOTTOM SIGNATURE & ENVIRONMENTAL RESPONSIBILITY ROW
  // =========================================================================
  const sigTopY = Math.min(252.5, Math.max(termsCardY + termsCardH + 3.2, 249.5));
  const sigCenterX = 56.5;

  doc.setFont('times', 'bold');
  doc.setFontSize(13.0);
  doc.setTextColor(...navy);
  doc.text(COMPANY_HEADER_NAME, sigCenterX, sigTopY + 5.0, { align: 'center' });

  // Blue handwritten signature centered below PARIVAHAN SCRAPPERS (NO unit subtitle!)
  drawBlueSignatureStroke(doc, sigCenterX - 14.5, sigTopY + 7.2, palette);

  doc.setDrawColor(...navy);
  doc.setLineWidth(0.35);
  doc.line(sigCenterX - 28.5, sigTopY + 15.8, sigCenterX + 28.5, sigTopY + 15.8);

  doc.setFont('helvetica', 'bold');
  doc.setFontSize(9.8);
  doc.setTextColor(...navy);
  doc.text('Authorised Signatory', sigCenterX, sigTopY + 20.5, { align: 'center' });

  // Vertical Divider
  doc.setDrawColor(...tabNavy);
  doc.setLineWidth(0.35);
  doc.line(110.5, sigTopY + 1.5, 110.5, sigTopY + 23.0);

  // 3 Environmental Responsibility Badges
  drawParivahanEcoBadges(doc, 128.0, 136.5, sigTopY + 4.4, palette);

  // =========================================================================
  // 12. CANCELLED STAMP OVERLAY (ONLY IF STATUS IS CANCELLED)
  // =========================================================================
  if (cert.status === 'CANCELLED') {
    doc.saveGraphicsState();
    doc.setTextColor(220, 38, 38);
    doc.setFont('helvetica', 'bold');
    doc.setFontSize(34);
    doc.text('CANCELLED', centerX, pageHeight / 2 + 10, {
      align: 'center',
      angle: 32,
    });
    doc.restoreGraphicsState();
  }

  // =========================================================================
  // 13. BOTTOM FOOTER BAR (3-COLUMN ROUNDED PALE BLUE-GREY BAR)
  // =========================================================================
  const footerY = 279.0;
  const footerH = 9.0;
  const footerMidY = footerY + footerH / 2;

  doc.setFillColor(...pillFill);
  doc.roundedRect(contentX, footerY, contentW, footerH, 2.6, 2.6, 'F');

  // Vertical separators inside footer bar
  doc.setDrawColor(...tabNavy);
  doc.setLineWidth(0.32);
  doc.line(83.2, footerY + 2.0, 83.2, footerY + footerH - 2.0);
  doc.line(138.0, footerY + 2.0, 138.0, footerY + footerH - 2.0);

  // Item 1: Laptop icon + Computer Generated Certificate
  doc.setDrawColor(...navy);
  doc.setLineWidth(0.35);
  doc.rect(16.0, footerMidY - 2.0, 4.4, 3.0, 'S');
  doc.line(15.2, footerMidY + 1.5, 21.2, footerMidY + 1.5);
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(8.4);
  doc.setTextColor(...navy);
  doc.text('Computer Generated Certificate', 23.5, footerMidY + 1.0);

  // Item 2: Shield checkmark icon + Digitally Verified
  const shX = 93.2;
  const shY = footerMidY;
  doc.setDrawColor(...navy);
  doc.setLineWidth(0.38);
  const shPts: Array<[number, number]> = [
    [shX, shY - 2.3],
    [shX + 2.1, shY - 1.5],
    [shX + 2.0, shY + 0.5],
    [shX, shY + 2.3],
    [shX - 2.0, shY + 0.5],
    [shX - 2.1, shY - 1.5],
  ];
  const shSegs: Array<[number, number]> = [];
  for (let i = 1; i < shPts.length; i++) {
    shSegs.push([shPts[i][0] - shPts[i - 1][0], shPts[i][1] - shPts[i - 1][1]]);
  }
  doc.lines(shSegs, shPts[0][0], shPts[0][1], [1, 1], 'S', true);
  doc.line(shX - 0.9, shY + 0.1, shX - 0.15, shY + 0.85);
  doc.line(shX - 0.15, shY + 0.85, shX + 1.05, shY - 0.75);
  doc.text('Digitally Verified', 98.2, footerMidY + 1.0);

  // Item 3: QR frame icon + Scan QR Code to Verify
  const qfX = 148.0;
  const qfY = footerMidY;
  doc.setDrawColor(...navy);
  doc.setLineWidth(0.38);
  // 4 corner brackets
  doc.line(qfX - 2.2, qfY - 1.2, qfX - 2.2, qfY - 2.2);
  doc.line(qfX - 2.2, qfY - 2.2, qfX - 1.2, qfY - 2.2);
  doc.line(qfX + 1.2, qfY - 2.2, qfX + 2.2, qfY - 2.2);
  doc.line(qfX + 2.2, qfY - 2.2, qfX + 2.2, qfY - 1.2);
  doc.line(qfX - 2.2, qfY + 1.2, qfX - 2.2, qfY + 2.2);
  doc.line(qfX - 2.2, qfY + 2.2, qfX - 1.2, qfY + 2.2);
  doc.line(qfX + 1.2, qfY + 2.2, qfX + 2.2, qfY + 2.2);
  doc.line(qfX + 2.2, qfY + 2.2, qfX + 2.2, qfY + 1.2);
  // tiny inner dots
  doc.setFillColor(...navy);
  doc.rect(qfX - 1.1, qfY - 1.1, 0.9, 0.9, 'F');
  doc.rect(qfX + 0.2, qfY - 1.1, 0.9, 0.9, 'F');
  doc.rect(qfX - 1.1, qfY + 0.2, 0.9, 0.9, 'F');
  doc.rect(qfX + 0.3, qfY + 0.3, 0.7, 0.7, 'F');
  doc.text('Scan QR Code to Verify', 153.2, footerMidY + 1.0);

  const safeFileName = getCertificatePdfFilename(cert.certificateNumber);
  return { doc, fileName: safeFileName, verifyUrl };
}

export async function buildCertificatePdfDoc(
  cert: CertificateRecord,
  options?: PdfBrandingOptions
): Promise<{ doc: jsPDF; fileName: string; verifyUrl: string }> {
  assertAuthoritativeCertificateRecord(cert);
  const brand = getCertificateBrand(cert);
  const isScrapRoute = brand === 'scrap_route';
  const palette = getBrandPalette(brand);
  const brandHeaderName = isScrapRoute ? SCRAP_ROUTE_HEADER_NAME : COMPANY_HEADER_NAME;

  const { jsPDF: JsPDF } = await import('jspdf');
  const doc = new JsPDF({ orientation: 'portrait', unit: 'mm', format: 'a4' });

  // Permanent default Parivahan Scrappers layout (approved visual reference);
  // Scrap Root branch below remains completely isolated and untouched.
  if (!isScrapRoute) {
    return renderParivahanReferencePdf(doc, cert, options);
  }

  const pageWidth = doc.internal.pageSize.getWidth(); // 210
  const pageHeight = doc.internal.pageSize.getHeight(); // 297

  const contentX = 8.9;
  const contentRight = 201.0;
  const contentW = contentRight - contentX; // 192.1mm
  const centerX = pageWidth / 2; // 105mm

  // =========================================================================
  // 1. DOUBLE-LINE OUTER BORDER
  // =========================================================================
  doc.setDrawColor(...palette.primary);
  doc.setLineWidth(0.6);
  doc.rect(4.6, 4.6, pageWidth - 9.2, pageHeight - 9.2);
  doc.setLineWidth(0.25);
  doc.rect(6.1, 6.1, pageWidth - 12.2, pageHeight - 12.2);

  // =========================================================================
  // 2. SUBTLE CIRCULAR WATERMARK BEHIND CENTRAL CONTENT
  // =========================================================================
  drawScrapRouteCircularWatermark(doc, centerX, 188.0, palette);

  // =========================================================================
  // 3. TOP HEADER — BRANDING & RESPONSIBLE RECYCLING PANEL
  // =========================================================================
  const iconX = 10.4;
  const contactTextX = 14.2;

  if (isScrapRoute) {
    doc.setFont('times', 'bold');
    doc.setFontSize(22.8);
    doc.setTextColor(...palette.primary);
    doc.text(COMPANY_HEADER_NAME, contentX, 16.4);

    // Formal subtitle directly below PARIVAHAN SCRAPPERS (Location 1 of 3)
    doc.setFont('times', 'bold');
    doc.setFontSize(8.8);
    doc.setTextColor(...palette.leafGreen);
    doc.text(SCRAP_ROUTE_UNIT_SUBTITLE, contentX, 22.1, { charSpace: 0.28 });

    // Contact rows spaced cleanly below the verified subtitle (no Netlify website on Scrap Root)
    doc.setFont('helvetica', 'normal');
    doc.setFontSize(8.3);
    doc.setTextColor(...palette.inkDark);

    drawPinIcon(doc, iconX, 28.6, palette.primary);
    doc.text(COMPANY_ADDRESS_LINE, contactTextX, 29.4);

    drawPhoneIcon(doc, iconX, 34.5, palette.primary);
    doc.text(COMPANY_PHONE_LINE, contactTextX, 35.4);
  } else {
    doc.setFont('times', 'bold');
    doc.setFontSize(23.2);
    doc.setTextColor(...palette.primary);
    doc.text(brandHeaderName, contentX, 17.6);

    // Contact Rows with crisp vector icons (NO top subtitle; website shown ONLY on Parivahan)
    doc.setFont('helvetica', 'normal');
    doc.setFontSize(8.3);
    doc.setTextColor(...palette.inkDark);

    drawPinIcon(doc, iconX, 25.4, palette.primary);
    doc.text(COMPANY_ADDRESS_LINE, contactTextX, 26.2);

    drawPhoneIcon(doc, iconX, 31.0, palette.primary);
    doc.text(COMPANY_PHONE_LINE, contactTextX, 31.9);

    drawGlobeIcon(doc, iconX, 36.8, 1.35, palette.primary);
    doc.setTextColor(...palette.primary);
    doc.text(COMPANY_WEBSITE_LINE, contactTextX, 37.6);
  }

  // Vertical Header Divider
  doc.setDrawColor(...palette.primary);
  doc.setLineWidth(0.28);
  doc.line(150.7, 9.5, 150.7, 40.6);

  // Top-Right Responsible Recycling Logo & Text
  drawHeaderLeafIcon(doc, 164.0, 19.6, 6.4, 10.2, palette);

  doc.setFont('times', 'bold');
  doc.setFontSize(10.6);
  doc.setTextColor(...palette.primary);
  doc.text('Responsible', 174.3, 21.3);
  doc.text('Recycling', 174.3, 25.9);
  doc.setTextColor(...palette.leafGreen);
  doc.text('Greener India', 174.3, 30.5);

  // Header Horizontal Divider
  doc.setDrawColor(...palette.primary);
  doc.setLineWidth(0.42);
  doc.line(contentX, 44.5, contentRight, 44.5);

  // =========================================================================
  // 4. CERTIFICATE METADATA ROW (Certificate No. & Date of Issue)
  // =========================================================================
  doc.setFont('times', 'bold');
  doc.setFontSize(10.5);
  doc.setTextColor(...palette.primary);
  doc.text(`Certificate No. : ${cert.certificateNumber}`, contentX, 50.8);
  doc.text(`Date of Issue : ${formatDisplayDate(cert.issueDate)}`, contentRight, 50.8, {
    align: 'right',
  });

  // =========================================================================
  // 5. MAIN TITLE, REGULATORY SUBTITLE, LEAF & SUSTAINABILITY BANNER
  // =========================================================================
  doc.setFont('times', 'bold');
  doc.setFontSize(20.0);
  doc.setTextColor(...palette.primary);
  doc.text('VEHICLE SCRAPPING CERTIFICATE', centerX, 62.2, { align: 'center' });

  doc.setFont('helvetica', 'normal');
  doc.setFontSize(7.1);
  doc.setTextColor(...palette.subtitle);
  drawCenteredSpacedText(
    doc,
    'ISSUED IN ACCORDANCE WITH APPLICABLE VEHICLE SCRAPPAGE REGULATIONS',
    centerX,
    68.4,
    0.42
  );

  // Small centered solid green leaf above banner
  drawSmallTiltedLeaf(doc, centerX, 72.7, 3.0, palette);

  // Pale-green Sustainability Banner
  doc.setFillColor(...palette.bannerFill);
  doc.rect(51.65, 76.2, 106.7, 6.4, 'F');
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(7.6);
  doc.setTextColor(...palette.bannerText);
  drawCenteredSpacedText(
    doc,
    'RESPONSIBLE SCRAPPING FOR A GREENER TOMORROW',
    centerX,
    80.35,
    0.34
  );

  // =========================================================================
  // 6. INTRODUCTORY PARAGRAPH
  // =========================================================================
  drawIntroParagraph(doc, contentX, 87.9, contentW, brandHeaderName, palette, isScrapRoute);

  // =========================================================================
  // 7. SECTION A — OWNER DETAILS (Address & ID Proof are optional)
  // =========================================================================
  const secAY = 101.8;
  const secAHdrH = 6.0;
  const ownerSplitX = 73.3;

  const trimmedAddress = (cert.ownerAddress ?? '').trim();
  const trimmedIdNumber = (cert.idProofNumber ?? '').trim();
  const formattedIdProof = trimmedIdNumber
    ? `${cert.idProofType ? `${cert.idProofType}: ` : ''}${trimmedIdNumber}`
    : '';

  interface OwnerRowSpec {
    label: string;
    value: string;
    kind: 'name' | 'address' | 'id';
  }

  const ownerRows: OwnerRowSpec[] = [
    { label: 'Owner Name', value: cert.ownerName.toUpperCase(), kind: 'name' },
  ];
  if (trimmedAddress) {
    ownerRows.push({ label: 'Address', value: trimmedAddress, kind: 'address' });
  }
  if (formattedIdProof) {
    ownerRows.push({ label: 'ID Proof Number', value: formattedIdProof, kind: 'id' });
  }

  const ownerLabelX = contentX + 2.6;
  const ownerValX = ownerSplitX + 2.6;
  const ownerValMaxW = contentRight - ownerValX - 2.6;

  // Measure whether address wraps to 2 lines when only 2 rows are rendered
  let addressWrapsTwoLines = false;
  if (trimmedAddress) {
    doc.setFont('helvetica', 'normal');
    doc.setFontSize(8.4);
    const addrLines = doc.splitTextToSize(trimmedAddress.replace(/\s+/g, ' '), ownerValMaxW) as string[];
    addressWrapsTwoLines = addrLines.length > 1;
  }

  const secABodyH =
    ownerRows.length === 3
      ? 21.8
      : ownerRows.length === 2
        ? addressWrapsTwoLines
          ? 17.6
          : 14.8
        : 8.0;

  // Section A Header Bar
  drawSectionHeaderBar(doc, contentX, secAY, contentW, secAHdrH, palette, isScrapRoute);

  doc.setFont('times', 'bold');
  doc.setFontSize(9.5);
  doc.setTextColor(...palette.sectionText);
  doc.text('A. OWNER DETAILS', contentX + 2.6, secAY + 4.15);

  // Section A Table Body (transparent on Scrap Root so full circular watermark stays unclipped)
  const ownerBodyY = secAY + secAHdrH;
  doc.setDrawColor(...palette.tableBorder);
  doc.setLineWidth(0.3);
  if (isScrapRoute) {
    doc.rect(contentX, ownerBodyY, contentW, secABodyH, 'S');
  } else {
    doc.setFillColor(255, 255, 255);
    doc.rect(contentX, ownerBodyY, contentW, secABodyH, 'FD');
  }
  doc.line(ownerSplitX, ownerBodyY, ownerSplitX, ownerBodyY + secABodyH);

  ownerRows.forEach((row, idx) => {
    const rowBaselineY =
      ownerRows.length === 1 ? ownerBodyY + 5.2 : ownerBodyY + 5.1 + idx * 7.1;

    doc.setFont('helvetica', 'bold');
    doc.setFontSize(8.7);
    doc.setTextColor(...palette.inkDark);
    doc.text(row.label, ownerLabelX, rowBaselineY);

    if (row.kind === 'name') {
      doc.setTextColor(...palette.primary);
      drawFittedSingleLine(
        doc,
        row.value,
        ownerValX,
        rowBaselineY,
        ownerValMaxW,
        'helvetica',
        'bold',
        8.7,
        6.8
      );
    } else if (row.kind === 'address') {
      doc.setTextColor(...palette.inkBody);
      drawFittedMultiLine(
        doc,
        row.value,
        ownerValX,
        rowBaselineY,
        ownerValMaxW,
        2,
        'helvetica',
        'normal',
        8.4,
        3.6,
        6.5
      );
    } else {
      doc.setTextColor(...palette.inkBody);
      drawFittedSingleLine(
        doc,
        row.value,
        ownerValX,
        rowBaselineY,
        ownerValMaxW,
        'helvetica',
        'normal',
        8.4,
        6.8
      );
    }
  });

  // Automatically redistribute space saved when optional Address/ID rows are omitted
  // (savedSpace === 0 when all 3 rows are present, preserving exact reference coordinates)
  const savedSpace = Math.max(0, 21.8 - secABodyH);
  const secABottom = ownerBodyY + secABodyH;

  // =========================================================================
  // 8. SECTION B — VEHICLE DETAILS + QR VERIFICATION PANEL
  // =========================================================================
  const secBY = Number((secABottom + 2.3 + savedSpace * 0.15).toFixed(2));
  const secBHdrH = 6.2;

  // Section B Header Bar
  drawSectionHeaderBar(doc, contentX, secBY, contentW, secBHdrH, palette, isScrapRoute);

  doc.setFont('times', 'bold');
  doc.setFontSize(9.5);
  doc.setTextColor(...palette.sectionText);
  doc.text('B. VEHICLE DETAILS', contentX + 2.6, secBY + 4.25);

  // Main Vehicle Table + QR Panel Box (1.4mm gap below header matches reference)
  const vehTableY = Number((secBY + secBHdrH + 1.4).toFixed(2));
  const vehTableH = 58.3;
  const vehSplitX = 68.9;
  const qrPanelX = 154.8;
  const qrPanelW = contentRight - qrPanelX; // 46.2mm
  const qrCenterX = qrPanelX + qrPanelW / 2; // 177.9mm

  // Standard Parivahan keeps its existing white fill behavior; Scrap Root keeps the table
  // interior transparent so the complete circular watermark remains continuously visible.
  if (!isScrapRoute) {
    doc.setFillColor(255, 255, 255);
    doc.rect(contentX, vehTableY, qrPanelX - contentX, 52.0, 'F');
    doc.rect(qrPanelX, vehTableY, qrPanelW, vehTableH, 'F');
  }

  doc.setDrawColor(...palette.tableBorder);
  doc.setLineWidth(0.3);
  doc.rect(contentX, vehTableY, contentW, vehTableH, 'S');
  doc.line(vehSplitX, vehTableY, vehSplitX, vehTableY + vehTableH);
  doc.line(qrPanelX, vehTableY, qrPanelX, vehTableY + vehTableH);

  const showFullChassisEngine = options?.unhideChassisEngine ?? cert.unhideChassisEngine === true;
  const displayChassis = formatChassisOrEngine(cert.chassisNumber, showFullChassisEngine);
  const displayEngine = formatChassisOrEngine(cert.engineNumber, showFullChassisEngine);

  interface VehicleRowSpec {
    label: string;
    value: string;
    boldValue?: boolean;
    drawBottomBorder: boolean;
    rowHeight: number;
  }

  const vehicleRows: VehicleRowSpec[] = [
    {
      label: 'Registration No. for Scrapping',
      value: cert.scrappingRegNumber,
      boldValue: true,
      drawBottomBorder: true,
      rowHeight: 5.85,
    },
    {
      label: 'Vehicle Reg. (RC) No.',
      value: cert.vehicleRegNumber,
      boldValue: true,
      drawBottomBorder: true,
      rowHeight: 6.75,
    },
    {
      label: 'Chassis No.',
      value: displayChassis,
      boldValue: false,
      drawBottomBorder: true,
      rowHeight: 6.75,
    },
    {
      label: 'Engine No.',
      value: displayEngine,
      boldValue: false,
      drawBottomBorder: false,
      rowHeight: 6.75,
    },
    {
      label: 'Maker (Bike Brand)',
      value: cert.make,
      boldValue: false,
      drawBottomBorder: false,
      rowHeight: 6.75,
    },
    {
      label: 'Model',
      value: cert.model,
      boldValue: false,
      drawBottomBorder: true,
      rowHeight: 6.75,
    },
    {
      label: 'Year of Manufacture',
      value: String(cert.manufactureYear),
      boldValue: false,
      drawBottomBorder: true,
      rowHeight: 6.75,
    },
    {
      label: 'Date of Handover',
      value: formatDisplayDate(cert.handoverDate),
      boldValue: false,
      drawBottomBorder: false,
      rowHeight: 11.5,
    },
  ];

  const vehLabelX = contentX + 2.6;
  const vehValX = vehSplitX + 2.6;
  const vehValMaxW = qrPanelX - vehValX - 2.4;

  let curRowY = vehTableY;
  vehicleRows.forEach((row, idx) => {
    const baselineY = curRowY + (idx === vehicleRows.length - 1 ? 4.6 : 4.55);

    doc.setFont('helvetica', 'bold');
    doc.setFontSize(8.5);
    doc.setTextColor(...palette.inkDark);
    doc.text(row.label, vehLabelX, baselineY);

    doc.setTextColor(...(row.boldValue ? palette.primary : palette.inkDark));
    drawFittedSingleLine(
      doc,
      row.value,
      vehValX,
      baselineY,
      vehValMaxW,
      'helvetica',
      row.boldValue ? 'bold' : 'normal',
      8.5,
      6.6
    );

    curRowY += row.rowHeight;
    if (row.drawBottomBorder) {
      doc.setDrawColor(...palette.tableBorder);
      doc.setLineWidth(0.28);
      doc.line(contentX, curRowY, qrPanelX, curRowY);
    }
  });

  // Right QR Verification Panel (positioned relative to vehTableY)
  const verifyUrl = buildVerificationUrl(cert, options?.customDomain);
  verifyPdfMatchesRecord(cert, verifyUrl);
  const qrDataUrl = await generateQrDataUrl(verifyUrl);

  const qrBoxSize = 33.4;
  const qrBoxX = qrCenterX - qrBoxSize / 2; // 161.2mm
  const qrBoxY = vehTableY + 5.3;
  doc.setDrawColor(...palette.subtleBorder);
  doc.setLineWidth(0.28);
  if (isScrapRoute) {
    doc.setFillColor(255, 255, 255);
    doc.roundedRect(qrBoxX, qrBoxY, qrBoxSize, qrBoxSize, 1.0, 1.0, 'FD');
  } else {
    doc.roundedRect(qrBoxX, qrBoxY, qrBoxSize, qrBoxSize, 1.0, 1.0, 'S');
  }

  // Crisp pure-black QR image centered inside box
  const qrImgSize = 30.2;
  doc.addImage(
    qrDataUrl,
    'PNG',
    qrCenterX - qrImgSize / 2,
    qrBoxY + (qrBoxSize - qrImgSize) / 2,
    qrImgSize,
    qrImgSize
  );

  // "SCAN TO VERIFY"
  doc.setFont('times', 'bold');
  doc.setFontSize(8.2);
  doc.setTextColor(...palette.primary);
  doc.text('SCAN TO VERIFY', qrCenterX, vehTableY + 42.3, { align: 'center' });

  // Subtle horizontal rule split by solid small green leaf
  const qrDividerY = vehTableY + 46.2;
  doc.setDrawColor(...palette.subtleBorder);
  doc.setLineWidth(0.24);
  doc.line(qrBoxX, qrDividerY, qrCenterX - 3.6, qrDividerY);
  doc.line(qrCenterX + 3.6, qrDividerY, qrBoxX + qrBoxSize, qrDividerY);
  drawSmallTiltedLeaf(doc, qrCenterX, qrDividerY, 2.4, palette);

  // Dynamic Certificate Number below QR
  doc.setTextColor(...palette.primary);
  drawFittedSingleLine(
    doc,
    cert.certificateNumber,
    qrCenterX,
    vehTableY + 52.3,
    qrPanelW - 4,
    'helvetica',
    'bold',
    8.2,
    6.8,
    'center'
  );

  // =========================================================================
  // 9. SECTION C — TERMS & CERTIFICATIONS
  // =========================================================================
  const secCY = Number((vehTableY + vehTableH + 2.7 + savedSpace * 0.2).toFixed(2));
  const secCHdrH = 5.6;

  drawSectionHeaderBar(doc, contentX, secCY, contentW, secCHdrH, palette, isScrapRoute);

  doc.setFont('times', 'bold');
  doc.setFontSize(9.5);
  doc.setTextColor(...palette.sectionText);
  doc.text('C. TERMS & CERTIFICATIONS', contentX + 2.6, secCY + 3.9);

  const extraTermStep = Number((savedSpace * 0.06).toFixed(2));
  const brandProseName = isScrapRoute ? 'Scrap Root' : 'Parivahan Scrappers';
  const terms: Array<{ num: string; text: string; y: number }> = [
    {
      num: '1',
      text: `${brandProseName} undertakes to dismantle the vehicle and process all recoverable metal, plastic, and fluid components through authorized channels compliant with environmental and recycling standards.`,
      y: secCY + 9.9,
    },
    {
      num: '2',
      text: 'Once accepted for scrapping, the vehicle, its chassis, engine, or registered component parts shall not be restored, resold, re-registered, or returned to road use in any jurisdiction.',
      y: secCY + 17.9 + extraTermStep,
    },
    {
      num: '3',
      text: 'This certificate, with the scrapping video record, constitutes complete documentary proof of the vehicle disposal furnished to the customer.',
      y: secCY + 25.9 + extraTermStep * 2,
    },
    {
      num: '4',
      text: "This certificate is issued as proof of handover and processing intent; statutory de-registration remains the customer's responsibility with the transport authority.",
      y: secCY + 31.5 + extraTermStep * 3,
    },
  ];

  const badgeCx = 10.7;
  const termTextX = 14.8;
  const termMaxW = contentRight - termTextX - 0.5;

  for (const term of terms) {
    doc.setFillColor(...palette.primary);
    doc.circle(badgeCx, term.y - 0.7, 1.85, 'F');
    doc.setFont('helvetica', 'bold');
    doc.setFontSize(6.6);
    doc.setTextColor(255, 255, 255);
    doc.text(term.num, badgeCx, term.y + 0.1, { align: 'center' });

    doc.setFont('times', 'normal');
    doc.setFontSize(8.2);
    doc.setTextColor(...palette.inkBody);
    const wrapped = doc.splitTextToSize(term.text, termMaxW) as string[];
    wrapped.forEach((line, idx) => {
      doc.text(line, termTextX, term.y + idx * 3.45);
    });
  }

  // =========================================================================
  // 10. AUTHORISATION, ENVIRONMENTAL RESPONSIBILITY & GREEN MESSAGE PANEL
  // =========================================================================
  const authBaseY = Number((secCY + 36.9 + extraTermStep * 3 + savedSpace * 0.25).toFixed(2));

  if (isScrapRoute) {
    // Scrap Root Bottom Signature Section (Location 3 of 3):
    // PARIVAHAN SCRAPPERS / A UNIT OF SCRAP ROOT (VERIFIED) / Signature / Authorised Signatory
    doc.setFont('times', 'bold');
    doc.setFontSize(9.2);
    doc.setTextColor(...palette.primary);
    doc.text(COMPANY_HEADER_NAME, contentX, authBaseY + 2.2);

    doc.setFont('times', 'bold');
    doc.setFontSize(7.3);
    doc.setTextColor(...palette.leafGreen);
    doc.text(SCRAP_ROUTE_UNIT_SUBTITLE, contentX, authBaseY + 5.3, { charSpace: 0.16 });

    // Existing Handwritten Blue Signature
    drawBlueSignatureStroke(doc, 11.6, authBaseY + 7.2, palette);

    // Signature Rule & Authorised Signatory
    doc.setDrawColor(...palette.primary);
    doc.setLineWidth(0.32);
    doc.line(contentX, authBaseY + 14.0, 58.0, authBaseY + 14.0);

    doc.setFont('times', 'bold');
    doc.setFontSize(8.7);
    doc.setTextColor(...palette.primary);
    doc.text('Authorised Signatory', contentX, authBaseY + 17.4);

    // Middle: Vertical Divider + 3 Environmental Responsibility Badges
    doc.setDrawColor(...palette.subtleBorder);
    doc.setLineWidth(0.25);
    doc.line(89.8, authBaseY + 1.8, 89.8, authBaseY + 17.8);
    drawEcoBadges(doc, 95.0, 99.0, authBaseY + 4.1, palette);

    // Right: Green Message Panel (translucent fill so extended circular watermark remains visible)
    const greenBoxX = 154.8;
    const greenBoxY = authBaseY;
    const greenBoxW = 46.2;
    const greenBoxH = 19.6;
    const greenBoxCx = greenBoxX + greenBoxW / 2;

    doc.saveGraphicsState();
    const gStateCtor = (doc as unknown as { GState?: new (p: { opacity: number }) => unknown })
      .GState;
    if (typeof gStateCtor === 'function') {
      doc.setGState(new gStateCtor({ opacity: 0.72 }));
    }
    doc.setFillColor(...palette.greenBoxFill);
    doc.rect(greenBoxX, greenBoxY, greenBoxW, greenBoxH, 'F');
    doc.restoreGraphicsState();

    doc.setDrawColor(...palette.greenBoxBorder);
    doc.setLineWidth(0.35);
    doc.rect(greenBoxX, greenBoxY, greenBoxW, greenBoxH, 'S');

    doc.setFont('times', 'bold');
    doc.setFontSize(9.3);
    doc.setTextColor(...palette.greenBoxText);
    doc.text('End-of-Life', greenBoxCx, greenBoxY + 7.2, { align: 'center' });
    doc.text('Vehicles Deserve', greenBoxCx, greenBoxY + 11.0, { align: 'center' });
    doc.text('a Better Future.', greenBoxCx, greenBoxY + 14.8, { align: 'center' });

    // =========================================================================
    // 10B. BOTTOM VERIFICATION STATEMENT BOX (SCRAP ROOT ONLY)
    // =========================================================================
    const verifyBoxY = 259.6;
    const verifyBoxH = 21.6;

    // Formal bordered container with translucent surface so bottom watermark arc shows cleanly through
    doc.saveGraphicsState();
    if (typeof gStateCtor === 'function') {
      doc.setGState(new gStateCtor({ opacity: 0.72 }));
    }
    doc.setFillColor(244, 248, 252);
    doc.rect(contentX, verifyBoxY, contentW, verifyBoxH, 'F');
    doc.restoreGraphicsState();

    doc.setDrawColor(...palette.tableBorder);
    doc.setLineWidth(0.35);
    doc.rect(contentX, verifyBoxY, contentW, verifyBoxH, 'S');

    doc.setFillColor(...palette.primary);
    doc.rect(contentX, verifyBoxY, 1.5, verifyBoxH, 'F');

    // Right compact QR container using existing generated qrDataUrl
    const miniQrBoxSize = 17.4;
    const miniQrBoxX = contentRight - 2.0 - miniQrBoxSize;
    const miniQrBoxY = verifyBoxY + (verifyBoxH - miniQrBoxSize) / 2;
    doc.setFillColor(255, 255, 255);
    doc.setDrawColor(...palette.subtleBorder);
    doc.setLineWidth(0.28);
    doc.roundedRect(miniQrBoxX, miniQrBoxY, miniQrBoxSize, miniQrBoxSize, 0.8, 0.8, 'FD');

    const miniQrImgSize = 15.8;
    doc.addImage(
      qrDataUrl,
      'PNG',
      miniQrBoxX + (miniQrBoxSize - miniQrImgSize) / 2,
      miniQrBoxY + (miniQrBoxSize - miniQrImgSize) / 2,
      miniQrImgSize,
      miniQrImgSize
    );

    const vLeftX = contentX + 3.8;
    const vRightLimit = miniQrBoxX - 3.2;
    const vTextMaxW = vRightLimit - vLeftX;

    // Heading row: Verified symbol + Digitally Signed & Online Verifiable Certificate
    drawVerifiedCheckBadge(doc, vLeftX + 1.35, verifyBoxY + 3.8, 1.35, palette.leafGreen);
    doc.setFont('times', 'bold');
    doc.setFontSize(9.0);
    doc.setTextColor(...palette.primary);
    doc.text('Digitally Signed & Online Verifiable Certificate', vLeftX + 3.9, verifyBoxY + 4.75);

    // Optional confirmed verification status — rendered ONLY when confirmed by existing /api/verify
    if (options?.verificationStatus?.confirmed === true) {
      const confirmedLabel =
        (options.verificationStatus.statusLabel || 'VERIFIED ONLINE').trim().toUpperCase();
      doc.setFont('helvetica', 'bold');
      doc.setFontSize(6.8);
      doc.setTextColor(...palette.leafGreen);
      doc.text(`STATUS: ${confirmedLabel}`, vRightLimit, verifyBoxY + 4.65, { align: 'right' });
    }

    // Supporting verification statement
    doc.setTextColor(...palette.inkBody);
    drawFittedSingleLine(
      doc,
      'This certificate is digitally issued and can be independently verified through its unique QR code and certificate number.',
      vLeftX,
      verifyBoxY + 8.95,
      vTextMaxW,
      'times',
      'normal',
      7.95,
      6.8
    );

    // Subtle horizontal separator
    doc.setDrawColor(...palette.tableBorder);
    doc.setLineWidth(0.22);
    doc.line(vLeftX, verifyBoxY + 10.95, vRightLimit, verifyBoxY + 10.95);

    // Unique Certificate Number row
    doc.setFont('helvetica', 'bold');
    doc.setFontSize(7.2);
    doc.setTextColor(...palette.inkMuted);
    const certNoLabel = 'Certificate Number: ';
    doc.text(certNoLabel, vLeftX, verifyBoxY + 14.6);
    const certNoLabelW = doc.getTextWidth(certNoLabel);

    doc.setTextColor(...palette.primary);
    drawFittedSingleLine(
      doc,
      cert.certificateNumber,
      vLeftX + certNoLabelW,
      verifyBoxY + 14.6,
      vTextMaxW - certNoLabelW,
      'helvetica',
      'bold',
      7.5,
      6.5
    );

    // Real Certificate Verification URL row (exact URL from existing buildVerificationUrl)
    doc.setFont('helvetica', 'bold');
    doc.setFontSize(7.2);
    doc.setTextColor(...palette.inkMuted);
    const verifyUrlLabel = 'Verification URL: ';
    doc.text(verifyUrlLabel, vLeftX, verifyBoxY + 18.6);
    const verifyUrlLabelW = doc.getTextWidth(verifyUrlLabel);

    doc.setTextColor(...palette.sectionText);
    drawFittedSingleLine(
      doc,
      verifyUrl,
      vLeftX + verifyUrlLabelW,
      verifyBoxY + 18.6,
      vTextMaxW - verifyUrlLabelW,
      'helvetica',
      'normal',
      7.0,
      5.6
    );
  } else {
    // Standard Parivahan Scrappers Authorisation & Signature (100% preserved)
    doc.setFont('times', 'bold');
    doc.setFontSize(9.2);
    doc.setTextColor(...palette.primary);
    doc.text(brandHeaderName, contentX, authBaseY + 2.6);

    doc.setFont('times', 'bold');
    doc.setFontSize(7.5);
    doc.setTextColor(...palette.inkMuted);
    doc.text(COMPANY_BOTTOM_SUBTITLE, contentX, authBaseY + 6.0);

    // Handwritten Blue Signature
    drawBlueSignatureStroke(doc, 11.6, authBaseY + 9.9, palette);

    // Signature Rule & Label
    doc.setDrawColor(...palette.primary);
    doc.setLineWidth(0.32);
    doc.line(contentX, authBaseY + 17.9, 54.7, authBaseY + 17.9);

    doc.setFont('times', 'bold');
    doc.setFontSize(8.8);
    doc.setTextColor(...palette.primary);
    doc.text('Authorised Signatory', contentX, authBaseY + 21.7);

    // Middle: Vertical Divider + 3 Environmental Responsibility Badges
    doc.setDrawColor(...palette.subtleBorder);
    doc.setLineWidth(0.25);
    doc.line(89.8, authBaseY + 3.6, 89.8, authBaseY + 20.0);
    drawEcoBadges(doc, 95.0, 99.0, authBaseY + 6.1, palette);

    // Right: Green Message Panel
    const greenBoxX = 154.8;
    const greenBoxY = authBaseY;
    const greenBoxW = 46.2;
    const greenBoxH = 23.0;
    const greenBoxCx = greenBoxX + greenBoxW / 2;

    doc.setFillColor(...palette.greenBoxFill);
    doc.setDrawColor(...palette.greenBoxBorder);
    doc.setLineWidth(0.35);
    doc.rect(greenBoxX, greenBoxY, greenBoxW, greenBoxH, 'FD');

    doc.setFont('times', 'bold');
    doc.setFontSize(9.4);
    doc.setTextColor(...palette.greenBoxText);
    doc.text('End-of-Life', greenBoxCx, greenBoxY + 8.8, { align: 'center' });
    doc.text('Vehicles Deserve', greenBoxCx, greenBoxY + 12.8, { align: 'center' });
    doc.text('a Better Future.', greenBoxCx, greenBoxY + 16.8, { align: 'center' });
  }

  // =========================================================================
  // 11. CANCELLED STAMP OVERLAY (ONLY IF STATUS IS CANCELLED)
  // =========================================================================
  if (cert.status === 'CANCELLED') {
    doc.saveGraphicsState();
    doc.setTextColor(220, 38, 38);
    doc.setFont('helvetica', 'bold');
    doc.setFontSize(34);
    doc.text('CANCELLED', centerX, pageHeight / 2 + 10, {
      align: 'center',
      angle: 32,
    });
    doc.restoreGraphicsState();
  }

  // =========================================================================
  // 12. BOTTOM FOOTER
  // =========================================================================
  doc.setDrawColor(...palette.footerRule);
  doc.setLineWidth(0.28);
  doc.line(contentX, 283.5, contentRight, 283.5);

  // Small minimal laptop/document icon on bottom-left
  doc.setDrawColor(...palette.inkMuted);
  doc.setLineWidth(0.28);
  doc.rect(9.3, 285.4, 2.3, 1.55, 'S');
  doc.line(8.9, 287.2, 12.0, 287.2);

  doc.setFont('helvetica', 'normal');
  doc.setFontSize(7.1);
  doc.setTextColor(...palette.inkMuted);
  doc.text(
    isScrapRoute
      ? 'Computer Generated Certificate • Online Verifiable'
      : 'Computer Generated Certificate • Digitally Verified',
    15.1,
    287.2
  );

  doc.setFont('helvetica', 'bold');
  doc.setFontSize(7.1);
  doc.setTextColor(...palette.primary);
  doc.text('Scan QR Code to Verify', contentRight, 287.2, { align: 'right' });

  const safeFileName = getCertificatePdfFilename(cert.certificateNumber);
  return { doc, fileName: safeFileName, verifyUrl };
}

export function getCertificatePdfFilename(certificateNumber: string): string {
  const sanitized = certificateNumber
    .trim()
    .replace(/[\\/]+/g, '-')
    .replace(/[^A-Za-z0-9._-]/g, '-');
  return `${sanitized}.pdf`;
}

export async function downloadCertificatePdf(
  cert: CertificateRecord,
  options?: PdfBrandingOptions
): Promise<string> {
  const { doc, fileName } = await buildCertificatePdfDoc(cert, options);
  doc.save(fileName);
  return fileName;
}

export async function openAndDownloadCertificatePdf(
  cert: CertificateRecord,
  options?: PdfBrandingOptions
): Promise<{ fileName: string; blobUrl: string; openedInNewTab: boolean }> {
  const { doc, fileName } = await buildCertificatePdfDoc(cert, options);
  const blob = doc.output('blob');
  const blobUrl = URL.createObjectURL(blob);

  // Attempt to open in a new browser tab; gracefully report if blocked by popup blocker
  let openedInNewTab = false;
  try {
    const openedWin = window.open(blobUrl, '_blank', 'noopener,noreferrer');
    if (openedWin && !openedWin.closed) {
      openedInNewTab = true;
    }
  } catch {
    openedInNewTab = false;
  }

  // Automatically trigger file download with exact certificate number filename
  const link = document.createElement('a');
  link.href = blobUrl;
  link.download = fileName;
  link.rel = 'noopener noreferrer';
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);

  return { fileName, blobUrl, openedInNewTab };
}
