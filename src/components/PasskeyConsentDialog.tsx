import { useMemo, useRef, useState } from 'react';
import { PasskeyConsentRequest, UserVerificationMethod } from '../services/BrowserIntegrationService';
import { NEW_ENTRY_TARGET, normalizeOrigin, originMatchesRpId, PasskeyTarget } from '../services/PasskeyService';
import { QUICK_UNLOCK_NAMES } from '../services/QuickUnlockMethods';
import type { UserVerificationResult } from '../services/UserVerification';
import { Modal } from './Modal';
import './PasskeyConsentDialog.css';

interface PasskeyConsentDialogProps {
    request: PasskeyConsentRequest;
    onSubmit: (answer: string) => void;
    onCancel: () => void;
    verify?: (method: UserVerificationMethod, input: string) => Promise<UserVerificationResult>;
    searchEntries?: (query: string) => PasskeyTarget[];
}

const TargetRow = ({ target, checked, onSelect }: { target: PasskeyTarget; checked: boolean; onSelect: () => void }) => (
    <label className="passkey-entry-row">
        <input type="radio" name="passkey-target" checked={checked} onChange={onSelect} />
        <span className="passkey-target-text">
            <span className="passkey-entry-title">{target.title || 'Untitled'}</span>
            {(target.username || target.host) && (
                <span className="passkey-target-detail">
                    {[target.username, target.host].filter(Boolean).join(' · ')}
                </span>
            )}
        </span>
        {target.passkey && <span className="passkey-target-badge">Has a passkey</span>}
    </label>
);

const VERIFY_PROMPTS: Record<UserVerificationMethod, string> = {
    password: 'Enter your master password to continue',
    pin: 'Enter your PIN to continue',
    'touch-id': `Confirm with ${QUICK_UNLOCK_NAMES['touch-id']} to continue`,
    'windows-hello': `Confirm with ${QUICK_UNLOCK_NAMES['windows-hello']} to continue`,
};

export const PasskeyConsentDialog = ({ request, onSubmit, onCancel, verify, searchEntries }: PasskeyConsentDialogProps) => {
    const entries = request.entries ?? [];
    const [selected, setSelected] = useState(entries[0]?.credentialId ?? '');
    const [method, setMethod] = useState<UserVerificationMethod | undefined>(request.verification);
    const [secret, setSecret] = useState('');
    const [error, setError] = useState('');
    const [verifying, setVerifying] = useState(false);
    const needsInput = method === 'password' || method === 'pin';

    const isRegister = request.kind === 'register';
    const denyRef = useRef<HTMLButtonElement>(null);
    const targets = isRegister ? request.targets : undefined;
    const suggestions = targets?.suggestions ?? [];
    const [target, setTarget] = useState(targets?.selected ?? NEW_ENTRY_TARGET);
    const [picked, setPicked] = useState<PasskeyTarget | undefined>(
        suggestions.find(s => s.uuid === targets?.selected));
    const [query, setQuery] = useState('');
    const results = useMemo(() => {
        if (!isRegister || !searchEntries || !query.trim()) return [];
        const shown = new Set(suggestions.map(s => s.uuid));
        return searchEntries(query).filter(r => !shown.has(r.uuid));
    }, [isRegister, searchEntries, query, suggestions]);
    const choose = (next?: PasskeyTarget) => {
        setTarget(next ? next.uuid : NEW_ENTRY_TARGET);
        setPicked(next);
    };
    const overwrites = picked?.passkey;
    const sameAccount = !!picked && picked.uuid === targets?.sameAccount;

    // Naming the relying party is enough while the page asking belongs to it,
    // which is what the site's own domain being the rpId or a subdomain of it
    // means. It stops being enough when the rpId was accepted only because
    // the relying party lists this caller as a related origin
    // (PasskeyService.validateRpId): the page is then some other site
    // entirely, and a dialog that says only "bank.com" describes a request
    // coming from somewhere the user cannot see
    //
    // The normalized form is what is shown: scheme, host and port identify
    // the caller, and the path the request may also carry has no bound and
    // nothing to say here. The slice is for an origin that will not
    // normalize, which cannot reach this dialog (the ceremony refuses it as
    // DOMAIN_IS_NOT_VALID first) but must not be rendered whole if it ever does
    const shownOrigin = normalizeOrigin(request.origin) ?? request.origin.slice(0, 253);
    const foreignOrigin = originMatchesRpId(request.origin, request.rpId) ? null : shownOrigin;

    const answer = isRegister ? target : selected;
    const approve = async () => {
        if (!isRegister && !selected) return;
        if (!method) {
            onSubmit(answer);
            return;
        }
        if (!verify || verifying || (needsInput && !secret)) return;
        setVerifying(true);
        setError('');
        const result = await verify(method, secret).catch((): UserVerificationResult => ({ ok: false }));
        setSecret('');
        setVerifying(false);
        if (result.ok) {
            onSubmit(answer);
            return;
        }
        if (result.switchTo) setMethod(result.switchTo);
        setError(result.error || 'Could not confirm it is you');
    };

    return (
        <Modal
            overlayClassName="pairing-overlay"
            quietInitialFocus
            initialFocus={isRegister ? denyRef : 'first'}
            className="pairing-dialog passkey-dialog"
            labelledBy="passkey-title"
            onClose={onCancel}
        >
                <h3 id="passkey-title">{isRegister ? (overwrites ? 'Replace Passkey' : 'Create Passkey') : 'Use Passkey'}</h3>
                {isRegister ? (
                    <p>
                        <strong>{request.rpId}</strong> wants to create a passkey
                        {request.username ? <> for <strong>{request.username}</strong></> : null}.
                        Choose where to save it.
                    </p>
                ) : (
                    <p>
                        <strong>{request.rpId}</strong> is asking to sign in with a passkey
                        from this database.
                    </p>
                )}
                {foreignOrigin && (
                    <p className="passkey-origin-warning">
                        The page asking is <strong>{foreignOrigin}</strong>, which is not part
                        of {request.rpId}. It claims {request.rpId} allows it to sign in on its
                        behalf. Deny unless you know the two sites belong together.
                    </p>
                )}
                {isRegister && (
                    <div className="passkey-targets">
                        <div className="passkey-entry-list">
                            <label className="passkey-entry-row">
                                <input
                                    type="radio"
                                    name="passkey-target"
                                    checked={target === NEW_ENTRY_TARGET}
                                    onChange={() => choose(undefined)}
                                />
                                <span className="passkey-entry-title">New entry</span>
                            </label>
                            {suggestions.map((s) => (
                                <TargetRow key={s.uuid} target={s} checked={target === s.uuid} onSelect={() => choose(s)} />
                            ))}
                            {picked && !suggestions.some(s => s.uuid === picked.uuid) && !results.some(r => r.uuid === picked.uuid) && (
                                <TargetRow target={picked} checked onSelect={() => choose(picked)} />
                            )}
                        </div>
                        {searchEntries && (
                            <input
                                type="search"
                                className="pairing-name-input"
                                placeholder="Search for another entry"
                                aria-label="Search for another entry"
                                autoComplete="off"
                                value={query}
                                onChange={(e) => setQuery(e.target.value)}
                            />
                        )}
                        {results.length > 0 && (
                            <div className="passkey-entry-list">
                                {results.map((r) => (
                                    <TargetRow key={r.uuid} target={r} checked={target === r.uuid} onSelect={() => choose(r)} />
                                ))}
                            </div>
                        )}
                        {query.trim() && results.length === 0 && (
                            <p className="passkey-target-empty">No other entries match</p>
                        )}
                    </div>
                )}
                {isRegister && picked && overwrites && (
                    <p className="passkey-origin-warning">
                        {sameAccount ? (
                            <>
                                <strong>{picked.title}</strong> already holds your passkey for this account.
                                Continuing replaces it: the current passkey stops working for this site,
                                and the old key remains only in the entry's history.
                            </>
                        ) : (
                            <>
                                <strong>{picked.title}</strong> already holds a passkey
                                for <strong>{overwrites.relyingParty || 'another site'}</strong>
                                {overwrites.username ? <> ({overwrites.username})</> : null}.
                                Continuing replaces it: that passkey stops working,
                                and the old key remains only in the entry's history.
                            </>
                        )}
                    </p>
                )}
                {!isRegister && entries.length > 0 && (
                    <div className="passkey-entry-list">
                        {entries.map((entry) => (
                            <label key={entry.credentialId} className="passkey-entry-row">
                                <input
                                    type="radio"
                                    name="passkey-entry"
                                    checked={selected === entry.credentialId}
                                    onChange={() => setSelected(entry.credentialId)}
                                />
                                <span className="passkey-entry-title">{entry.title}</span>
                                {entry.username && <span className="passkey-entry-username">{entry.username}</span>}
                            </label>
                        ))}
                    </div>
                )}
                {method && (
                    <form
                        className="passkey-verify"
                        onSubmit={(e) => { e.preventDefault(); void approve(); }}
                    >
                        <label htmlFor={needsInput ? 'passkey-verify-input' : undefined}>{VERIFY_PROMPTS[method]}</label>
                        {needsInput && (
                            <input
                                id="passkey-verify-input"
                                key={method}
                                type="password"
                                className="pairing-name-input"
                                inputMode={method === 'pin' ? 'numeric' : undefined}
                                autoComplete="off"
                                autoFocus
                                value={secret}
                                disabled={verifying}
                                onChange={(e) => setSecret(e.target.value)}
                            />
                        )}
                    </form>
                )}
                {error && <p className="passkey-verify-error" role="alert">{error}</p>}
                <div className="pairing-actions">
                    <button ref={denyRef} className="pairing-cancel-button" onClick={onCancel}>Deny</button>
                    <button
                        className="pairing-allow-button"
                        disabled={(!isRegister && !selected) || verifying || (needsInput && !secret)}
                        onClick={() => void approve()}
                    >
                        {isRegister ? (overwrites ? 'Replace' : 'Create') : 'Sign in'}
                    </button>
                </div>
        </Modal>
    );
};
