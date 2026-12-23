import React, { useState } from 'react';
import { AlertCircle, ShieldAlert, X } from 'lucide-react';
import type { CertificateRecord, CreateCertificateInput, IdProofType } from '../shared/types';
import {
  ALL_PRESET_MANUFACTURERS,
  COMMON_MANUFACTURERS,
  OTHER_MANUFACTURER_VALUE,
} from '../shared/vehicleData';
import { api, ApiError } from '../lib/api';

const ID_PROOF_OPTIONS: Array<{ value: IdProofType; label: string }> = [
  { value: '', label: '-- Not Provided (Optional) --' },
  { value: 'Aadhaar Card', label: 'Aadhaar Card' },
  { value: 'PAN Card', label: 'PAN Card' },
  { value: 'Driving License', label: 'Driving License' },
  { value: 'Passport', label: 'Passport' },
  { value: 'Voter ID', label: 'Voter ID' },
];

export type ProtectedActionMode = 'edit' | 'cancel' | 'soft_delete' | 'permanent_delete' | 'restore';

interface ProtectedActionModalProps {
  certificate: CertificateRecord | null;
  mode: ProtectedActionMode | null;
  onClose: () => void;
  onSuccess: () => Promise<void>;
}

export const ProtectedActionModal: React.FC<ProtectedActionModalProps> = ({
  certificate,
  mode,
  onClose,
  onSuccess,
}) => {
  const [protectedPassword, setProtectedPassword] = useState('');
  const [mainAdminPassword, setMainAdminPassword] = useState('');
  const [confirmCertificateNumber, setConfirmCertificateNumber] = useState('');
  const [reason, setReason] = useState('');
  const [confirmPhrase, setConfirmPhrase] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const initialMake = certificate?.make ?? '';
  const initialIsPreset = ALL_PRESET_MANUFACTURERS.includes(initialMake);

  // Editable fields for Protected Edit mode
  const [ownerName, setOwnerName] = useState(certificate?.ownerName ?? '');
  const [ownerAddress, setOwnerAddress] = useState(certificate?.ownerAddress ?? '');
  const [idProofType, setIdProofType] = useState<IdProofType>(certificate?.idProofType ?? '');
  const [idProofNumber, setIdProofNumber] = useState(certificate?.idProofNumber ?? '');
  const [vehicleRegNumber, setVehicleRegNumber] = useState(certificate?.vehicleRegNumber ?? '');
  const [selectedMakeOption, setSelectedMakeOption] = useState(
    initialIsPreset ? initialMake : initialMake ? OTHER_MANUFACTURER_VALUE : ''
  );
  const [customMake, setCustomMake] = useState(initialIsPreset ? '' : initialMake);
  const [model, setModel] = useState(certificate?.model ?? '');
  const [chassisNumber, setChassisNumber] = useState(certificate?.chassisNumber ?? '');
  const [engineNumber, setEngineNumber] = useState(certificate?.engineNumber ?? '');
  const [unhideChassisEngine, setUnhideChassisEngine] = useState(
    certificate?.unhideChassisEngine === true
  );
  const [remarks, setRemarks] = useState(certificate?.remarks ?? '');

  if (!certificate || !mode) return null;

  const titles: Record<ProtectedActionMode, string> = {
    edit: 'Protected Certificate Edit',
    cancel: 'Protected Certificate Cancellation',
    soft_delete: 'Archive Certificate (Reversible)',
    permanent_delete: 'Owner-Authorized Permanent Deletion',
    restore: 'Restore Archived Certificate',
  };

  const cleanPassword = (raw: string) =>
    raw
      .replace(/^\uFEFF/, '')
      .replace(/[\u200B-\u200D\u2060\r\n]/g, '')
      .normalize('NFC');

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setSubmitting(true);

    const normalizedProtectedPassword = cleanPassword(protectedPassword);
    const normalizedMainAdminPassword = cleanPassword(mainAdminPassword);

    try {
      if (mode === 'edit') {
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

        const cleanedAddress = ownerAddress.trim();
        const cleanedIdNumber = idProofNumber.trim();
        const cleanedIdType: IdProofType = cleanedIdNumber ? idProofType : '';

        const updates: Partial<CreateCertificateInput> = {
          ownerName,
          ownerAddress: cleanedAddress,
          idProofType: cleanedIdType,
          idProofNumber: cleanedIdNumber,
          vehicleRegNumber,
          make: effectiveMake,
          model,
          chassisNumber,
          engineNumber,
          unhideChassisEngine,
          remarks,
        };
        await api.editCertificateProtected(certificate.id, {
          protectedPassword: normalizedProtectedPassword,
          reason,
          updates,
        });
      } else if (mode === 'cancel') {
        await api.cancelCertificateProtected(certificate.id, {
          protectedPassword: normalizedProtectedPassword,
          reason,
        });
      } else if (mode === 'soft_delete') {
        await api.deleteCertificateProtected(certificate.id, {
          deletePassword: normalizedProtectedPassword,
          reason,
          permanent: false,
        });
      } else if (mode === 'permanent_delete') {
        await api.deleteCertificateProtected(certificate.id, {
          deletePassword: normalizedProtectedPassword,
          mainAdminPassword: normalizedMainAdminPassword,
          confirmCertificateNumber,
          reason,
          permanent: true,
          confirmPhrase,
        });
      } else if (mode === 'restore') {
        await api.restoreCertificateProtected(certificate.id, {
          protectedPassword: normalizedProtectedPassword,
          reason,
        });
      }

      await onSuccess();
      onClose();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Protected operation failed.');
    } finally {
      setSubmitting(false);
    }
  };

  const isDestructive = mode === 'cancel' || mode === 'soft_delete' || mode === 'permanent_delete';

  return (
    <div
      className="fixed inset-0 z-50 bg-slate-900/60 flex items-center justify-center p-2.5 sm:p-4 overflow-y-auto"
      role="dialog"
      aria-modal="true"
    >
      <div className="bg-white rounded-xl border border-slate-200 w-full max-w-xl max-h-[92vh] overflow-y-auto shadow-xl min-w-0">
        <div className="px-4 sm:px-6 py-3.5 sm:py-4 border-b border-slate-200 flex items-center justify-between gap-3 bg-slate-50 sticky top-0 z-10 min-w-0">
          <div className="flex items-center gap-2.5 min-w-0">
            <ShieldAlert
              className={`w-5 h-5 shrink-0 ${isDestructive ? 'text-red-600' : 'text-[#0B1F3A]'}`}
            />
            <div className="min-w-0">
              <h3 className="font-display font-bold text-sm sm:text-base text-[#0B1F3A] wrap-safe">
                {titles[mode]}
              </h3>
              <p className="text-[11px] sm:text-xs font-mono text-slate-500 wrap-safe">
                {certificate.certificateNumber} · {certificate.vehicleRegNumber}
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close dialog"
            className="p-1.5 rounded-lg text-slate-500 hover:bg-slate-200 cursor-pointer shrink-0"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        <form onSubmit={handleSubmit} className="p-4 sm:p-6 space-y-4 min-w-0">
          {error && (
            <div className="p-3.5 rounded-lg bg-red-50 border border-red-200 text-red-800 text-sm flex items-start gap-2 wrap-safe">
              <AlertCircle className="w-4 h-4 shrink-0 mt-0.5 text-red-600" />
              <span className="min-w-0">{error}</span>
            </div>
          )}

          {mode === 'edit' && (
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3.5 pb-4 border-b border-slate-200 min-w-0">
              <div>
                <label className="block text-xs font-medium text-slate-700 mb-1">Owner Name</label>
                <input
                  type="text"
                  required
                  value={ownerName}
                  onChange={(e) => setOwnerName(e.target.value)}
                  className="w-full px-3 py-2 rounded-lg border border-slate-300 text-sm"
                />
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-700 mb-1">
                  RC Number (Vehicle No.)
                </label>
                <input
                  type="text"
                  required
                  value={vehicleRegNumber}
                  onChange={(e) => setVehicleRegNumber(e.target.value.toUpperCase())}
                  className="w-full px-3 py-2 rounded-lg border border-slate-300 text-sm font-mono"
                />
              </div>
              <div className="sm:col-span-2">
                <label className="block text-xs font-medium text-slate-700 mb-1">
                  Owner Address (Optional)
                </label>
                <input
                  type="text"
                  value={ownerAddress}
                  onChange={(e) => setOwnerAddress(e.target.value)}
                  className="w-full px-3 py-2 rounded-lg border border-slate-300 text-sm"
                />
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-700 mb-1">
                  ID Proof Type <span className="text-slate-400 font-normal">(Optional)</span>
                </label>
                <select
                  value={idProofType}
                  onChange={(e) => setIdProofType(e.target.value as IdProofType)}
                  className="w-full px-3 py-2 rounded-lg border border-slate-300 text-sm bg-white"
                >
                  {ID_PROOF_OPTIONS.map((opt) => (
                    <option key={opt.value || 'none'} value={opt.value}>
                      {opt.label}
                    </option>
                  ))}
                </select>
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-700 mb-1">
                  ID Proof Number <span className="text-slate-400 font-normal">(Optional)</span>
                </label>
                <input
                  type="text"
                  value={idProofNumber}
                  onChange={(e) => setIdProofNumber(e.target.value.toUpperCase())}
                  placeholder="Optional"
                  className="w-full px-3 py-2 rounded-lg border border-slate-300 text-sm font-mono"
                />
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-700 mb-1">
                  Make / Manufacturer
                </label>
                <select
                  required
                  value={selectedMakeOption}
                  onChange={(e) => setSelectedMakeOption(e.target.value)}
                  className="w-full px-3 py-2 rounded-lg border border-slate-300 text-sm bg-white"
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
                      htmlFor="protected-edit-custom-manufacturer"
                      className="block text-xs font-medium text-slate-700 mb-1"
                    >
                      Enter Manufacturer Name <span className="text-red-600">*</span>
                    </label>
                    <input
                      id="protected-edit-custom-manufacturer"
                      name="customManufacturerName"
                      type="text"
                      required
                      minLength={2}
                      value={customMake}
                      onChange={(e) => setCustomMake(e.target.value)}
                      placeholder="Enter Manufacturer Name"
                      className="w-full px-3 py-2 rounded-lg border border-slate-300 text-sm"
                    />
                  </div>
                )}
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-700 mb-1">Model</label>
                <input
                  type="text"
                  required
                  value={model}
                  onChange={(e) => setModel(e.target.value)}
                  className="w-full px-3 py-2 rounded-lg border border-slate-300 text-sm"
                />
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-700 mb-1">Chassis No.</label>
                <input
                  type="text"
                  required
                  value={chassisNumber}
                  onChange={(e) => setChassisNumber(e.target.value.toUpperCase())}
                  className="w-full px-3 py-2 rounded-lg border border-slate-300 text-sm font-mono"
                />
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-700 mb-1">Engine No.</label>
                <input
                  type="text"
                  required
                  value={engineNumber}
                  onChange={(e) => setEngineNumber(e.target.value.toUpperCase())}
                  className="w-full px-3 py-2 rounded-lg border border-slate-300 text-sm font-mono"
                />
              </div>
              <div className="sm:col-span-2">
                <label className="inline-flex items-center gap-2 text-xs font-medium text-slate-700 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={unhideChassisEngine}
                    onChange={(e) => setUnhideChassisEngine(e.target.checked)}
                    className="h-4 w-4 rounded border-slate-300 text-[#059669] focus:ring-[#059669]"
                  />
                  <span>Unhide full Chassis &amp; Engine Number on Certificate &amp; PDF</span>
                </label>
              </div>
              <div className="sm:col-span-2">
                <label className="block text-xs font-medium text-slate-700 mb-1">Remarks</label>
                <input
                  type="text"
                  value={remarks}
                  onChange={(e) => setRemarks(e.target.value)}
                  className="w-full px-3 py-2 rounded-lg border border-slate-300 text-sm"
                />
              </div>
              <p className="sm:col-span-2 text-xs text-slate-500">
                Editing archives version {certificate.version} in immutable history, updates the
                canonical SHA-256 digest, and regenerates the QR verification token.
              </p>
            </div>
          )}

          {mode === 'cancel' && (
            <div className="p-3.5 rounded-lg bg-amber-50 border border-amber-200 text-xs text-amber-950">
              Cancelling permanently marks this certificate as CANCELLED on public QR verification.
              The certificate number ({certificate.certificateNumber}) and registration number (
              {certificate.scrappingRegNumber}) remain permanently reserved and will never be reused.
            </div>
          )}

          {mode === 'soft_delete' && (
            <div className="p-3.5 rounded-lg bg-amber-50 border border-amber-200 text-xs text-amber-950">
              Archiving hides this certificate from Maker views and public QR verification while
              preserving the full record and version history in Supabase PostgreSQL. Main Core Admin can
              restore archived certificates at any time. Reserved numbers are never reused.
            </div>
          )}

          {mode === 'permanent_delete' && (
            <div className="p-3.5 rounded-lg bg-red-50 border border-red-200 text-xs text-red-900 space-y-1.5">
              <p className="font-semibold">
                Owner-Only Irreversible Operation — Verified Safety Backup &amp; Integrity Gate Enforced
              </p>
              <p>
                Permanent deletion is only allowed when database integrity is verified healthy. The
                system automatically creates and verifies a pre-delete safety backup snapshot before
                removing the document. The certificate number ({certificate.certificateNumber}) and
                scrapping number remain permanently locked against reuse.
              </p>
            </div>
          )}

          <div>
            <label className="block text-xs font-medium text-slate-700 mb-1.5">
              Mandatory Audit Reason <span className="text-red-600">*</span>
            </label>
            <textarea
              required
              minLength={5}
              rows={2}
              value={reason}
              onChange={(e) => setReason(e.target.value)}
              placeholder="Provide detailed justification recorded in immutable audit logs..."
              className="w-full px-3 py-2 rounded-lg border border-slate-300 text-sm focus:outline-none focus:ring-2 focus:ring-[#059669]"
            />
          </div>

          {mode === 'permanent_delete' && (
            <>
              <div>
                <label className="block text-xs font-medium text-slate-700 mb-1.5">
                  Re-enter Exact Certificate Number{' '}
                  <span className="font-mono font-bold text-[#0B1F3A]">
                    {certificate.certificateNumber}
                  </span>{' '}
                  <span className="text-red-600">*</span>
                </label>
                <input
                  type="text"
                  required
                  value={confirmCertificateNumber}
                  onChange={(e) => setConfirmCertificateNumber(e.target.value.toUpperCase())}
                  placeholder={certificate.certificateNumber}
                  className="w-full px-3 py-2 rounded-lg border border-red-300 text-sm font-mono focus:outline-none focus:ring-2 focus:ring-red-500"
                />
              </div>

              <div>
                <label className="block text-xs font-medium text-slate-700 mb-1.5">
                  Type <span className="font-mono font-bold text-red-700">PERMANENT DELETE</span> to
                  confirm <span className="text-red-600">*</span>
                </label>
                <input
                  type="text"
                  required
                  value={confirmPhrase}
                  onChange={(e) => setConfirmPhrase(e.target.value)}
                  placeholder="PERMANENT DELETE"
                  className="w-full px-3 py-2 rounded-lg border border-red-300 text-sm font-mono focus:outline-none focus:ring-2 focus:ring-red-500"
                />
              </div>

              <div>
                <label className="block text-xs font-medium text-slate-700 mb-1.5">
                  Fresh Main Core Admin Password <span className="text-red-600">*</span>
                </label>
                <input
                  type="password"
                  required
                  autoComplete="current-password"
                  autoCapitalize="none"
                  autoCorrect="off"
                  spellCheck={false}
                  value={mainAdminPassword}
                  onChange={(e) => setMainAdminPassword(e.target.value)}
                  placeholder="Re-enter Main Core Admin password"
                  className="w-full px-3 py-2 rounded-lg border border-red-300 text-sm focus:outline-none focus:ring-2 focus:ring-red-500"
                />
              </div>
            </>
          )}

          <div>
            <label className="block text-xs font-medium text-slate-700 mb-1.5">
              {mode === 'soft_delete' || mode === 'permanent_delete'
                ? 'Protected Deletion Password'
                : 'Protected Action Password'}{' '}
              <span className="text-red-600">*</span>
            </label>
            <input
              type="password"
              required
              autoComplete="current-password"
              autoCapitalize="none"
              autoCorrect="off"
              spellCheck={false}
              value={protectedPassword}
              onChange={(e) => setProtectedPassword(e.target.value)}
              placeholder="Enter separate protected authorization password"
              className="w-full px-3 py-2 rounded-lg border border-slate-300 text-sm focus:outline-none focus:ring-2 focus:ring-[#059669]"
            />
          </div>

          <div className="pt-3 flex flex-col-reverse sm:flex-row sm:items-center sm:justify-end gap-2.5 border-t border-slate-200">
            <button
              type="button"
              onClick={onClose}
              className="w-full sm:w-auto px-4 py-2.5 sm:py-2 rounded-lg border border-slate-300 bg-white hover:bg-slate-50 text-sm font-medium text-slate-700 cursor-pointer"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={submitting}
              className={`w-full sm:w-auto px-5 py-2.5 sm:py-2 rounded-lg text-sm font-semibold text-white transition-colors disabled:opacity-50 cursor-pointer ${
                isDestructive
                  ? 'bg-red-700 hover:bg-red-800'
                  : 'bg-[#0B1F3A] hover:bg-[#132f57]'
              }`}
            >
              {submitting ? 'Authorizing...' : 'Confirm Authorized Action'}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
};
