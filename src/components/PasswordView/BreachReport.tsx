import { Database, Entry, Group } from '../../types/database';
import { ReactNode, useState } from 'react';
import { BreachedEntry, BreachedEmailEntry, ReusedPasswordGroup } from '../../services/BreachCheckService';
import { PlaceholderService } from '../../services/PlaceholderService';
import { VirtualList } from './VirtualList';
import { SpinnerIcon } from '../../icons/status/StatusIcons';
import { CloseActionIcon } from '../../icons/actions/ActionIcons';
import { Modal } from '../Modal';
import { TabStrip, tabPanelProps } from '../TabStrip';
import './BreachReport.css';

interface BreachReportProps {
    database: Database;
    onClose: () => void;
    onSelectEntry: (entry: Entry) => void;
    breachedEntries: Array<BreachedEntry>;
    weakEntries: Array<BreachedEntry>;
    breachedEmailEntries: Array<BreachedEmailEntry>;
    // Clusters of entries sharing one password, widest reuse first
    reusedPasswords: Array<ReusedPasswordGroup>;
    // Entries involved in any cluster, which is what the tab counts
    reusedEntryCount: number;
    expiredEntries: Array<{ entry: Entry; group: Group }>;
    isChecking: boolean;
    isCheckingEmails: boolean;
    showCompromised: boolean;
    showExposed: boolean;
    // Shown after unlock without the user asking; no focus ring until a key is pressed
    autoOpened?: boolean;
}

type TabType = 'breached' | 'reused' | 'weak' | 'emails' | 'expired';

const getStrengthColor = (score: number) => {
    switch (score) {
        case 0: return '#dc2626'; // red-600
        case 1: return '#dc2626'; // red-600
        case 2: return '#f59e0b'; // amber-500
        case 3: return '#10b981'; // emerald-500
        case 4: return '#10b981'; // emerald-500
        default: return '#94a3b8'; // gray-400
    }
};

const getStrengthLabel = (score: number) => {
    switch (score) {
        case 0: return 'Very Weak';
        case 1: return 'Weak';
        case 2: return 'Fair';
        case 3: return 'Strong';
        case 4: return 'Very Strong';
        default: return 'Unknown';
    }
};

export const BreachReport = ({
    breachedEntries,
    weakEntries,
    breachedEmailEntries,
    reusedPasswords,
    reusedEntryCount,
    expiredEntries,
    onClose,
    onSelectEntry,
    isChecking,
    isCheckingEmails,
    showCompromised,
    showExposed,
    autoOpened = false,
}: BreachReportProps) => {
    const tabs: Array<{ id: TabType; label: string }> = [
        ...(showCompromised ? [{ id: 'breached' as const, label: `Compromised (${breachedEntries.length})` }] : []),
        { id: 'reused', label: `Reused (${reusedEntryCount})` },
        { id: 'weak', label: `Weak (${weakEntries.length})` },
        ...(showExposed ? [{ id: 'emails' as const, label: `Exposed (${breachedEmailEntries.length})` }] : []),
        { id: 'expired', label: `Expired (${expiredEntries.length})` },
    ];
    const [chosenTab, setActiveTab] = useState<TabType>('breached');
    const activeTab = tabs.some(tab => tab.id === chosenTab) ? chosenTab : tabs[0].id;
    // Titles and usernames may hold {REF:...} and placeholders; the report
    // shows them the way the entry list does
    const shown = (text: string, entry: Entry) => PlaceholderService.displayField(text, entry);
    const hasWeakPasswords = weakEntries.length > 0;
    const hasBreachedPasswords = breachedEntries.length > 0;
    const hasBreachedEmails = breachedEmailEntries.length > 0;
    const hasReusedPasswords = reusedPasswords.length > 0;
    const hasExpiredEntries = expiredEntries.length > 0;
    // Reuse and expiry are read straight off the model, so those tabs have
    // nothing to wait for; only the HIBP-backed ones show the spinner
    const waiting = activeTab === 'emails' ? isCheckingEmails && !hasBreachedEmails
        : activeTab === 'breached' ? isChecking && !hasBreachedPasswords
        : activeTab === 'weak' && isChecking && !hasWeakPasswords;

    const renderRow = (entry: Entry, group: Group, badge?: ReactNode) => (
        <button key={entry.id} type="button" className="breached-entry" onClick={() => onSelectEntry(entry)}>
            <span className="report-entry-info">
                <span className="report-entry-title">{shown(entry.title, entry)}</span>
                <span className="username">{shown(entry.username, entry)}</span>
                <span className="group-path">Group: {group.name}</span>
            </span>
            {badge && <span className="breach-info">{badge}</span>}
        </button>
    );

    const renderBreachedEntry = ({ entry, group, count }: BreachedEntry) => renderRow(entry, group,
        <span className="breach-count">
            Found in {count.toLocaleString()} {count === 1 ? 'breach' : 'breaches'}
        </span>
    );

    const renderWeakEntry = ({ entry, group, strength }: BreachedEntry) => renderRow(entry, group,
        strength && (
            <span
                className="strength-indicator"
                style={{ color: getStrengthColor(strength.score) }}
            >
                {getStrengthLabel(strength.score)}
            </span>
        )
    );

    const renderEmailEntry = ({ entry, group, breaches }: BreachedEmailEntry) => renderRow(entry, group,
        <span className="strength-indicator" style={{ color: getStrengthColor(2) }}>
            Found in {breaches.length} {breaches.length === 1 ? 'breach' : 'breaches'}
        </span>
    );

    const renderReusedCluster = (cluster: ReusedPasswordGroup) => (
        <div key={cluster.entries[0].entry.id} className="reused-cluster">
            <div className="reused-cluster-header">
                Shared by {cluster.count} entries
            </div>
            <div className="breached-entries">
                {cluster.entries.map(({ entry, group }) => renderRow(entry, group))}
            </div>
        </div>
    );

    const renderExpiredEntry = ({ entry, group }: { entry: Entry; group: Group }) => renderRow(entry, group,
        <span className="strength-indicator" style={{ color: getStrengthColor(0) }}>
            Expired {entry.expiryTime?.toLocaleDateString()}
        </span>
    );

    return (
        <Modal overlayClassName="breach-report-overlay" className="breach-report" labelledBy="breach-report-title" onClose={onClose} initialFocus="container" quietInitialFocus={autoOpened}>
                <div className="breach-report-header">
                    <h2 id="breach-report-title">Security Report</h2>
                    <button className="report-close-button" onClick={onClose} aria-label="Close security report">
                        <CloseActionIcon />
                    </button>
                </div>
                <TabStrip<TabType>
                    idPrefix="report"
                    label="Report sections"
                    tabs={tabs}
                    active={activeTab}
                    onChange={setActiveTab}
                    className="breach-report-tabs"
                    tabClassName="tab-button"
                />
                <div className="breach-report-content" {...tabPanelProps('report', activeTab)} tabIndex={0}>
                    {waiting && (
                        <div className="breach-summary neutral">
                            <div className="breach-count">
                                <SpinnerIcon className="spinner" />
                            </div>
                            <p className="breach-warning">
                                {activeTab === 'emails' ? 'Checking emails for breaches...' : 'Checking passwords for breaches...'}
                            </p>
                        </div>
                    )}

                    {!waiting && activeTab === 'breached' && hasBreachedPasswords && (
                        <>
                            <div className="breach-summary">
                                <div className="breach-count">
                                    <span className="count">{breachedEntries.length}</span>
                                    <span className="label">Compromised {breachedEntries.length === 1 ? 'Password' : 'Passwords'}</span>
                                </div>
                                <p className="breach-warning">
                                    These passwords have appeared in known data breaches. It's recommended to change them as soon as possible.
                                </p>
                            </div>
                            <VirtualList
                                className="breached-entries"
                                items={breachedEntries}
                                renderItem={renderBreachedEntry}
                            />
                        </>
                    )}

                    {!waiting && activeTab === 'weak' && hasWeakPasswords && (
                        <>
                            <div className="weak-passwords-summary">
                                <div className="weak-count">
                                    <span className="count">{weakEntries.length}</span>
                                    <span className="label">Weak {weakEntries.length === 1 ? 'Password' : 'Passwords'}</span>
                                </div>
                                <p className="weak-warning">
                                    These passwords are weak and should be strengthened.
                                </p>
                            </div>
                            <VirtualList
                                className="breached-entries"
                                items={weakEntries}
                                renderItem={renderWeakEntry}
                            />
                        </>
                    )}

                    {!waiting && activeTab === 'emails' && hasBreachedEmails && (
                        <>
                            <div className="weak-passwords-summary">
                                <div className="weak-count">
                                    <span className="count">{breachedEmailEntries.length}</span>
                                    <span className="label">Exposed {breachedEmailEntries.length === 1 ? 'Account' : 'Accounts'}</span>
                                </div>
                                <p className="weak-warning">
                                    These email addresses have appeared in data breaches since their passwords were last changed. It's recommended to update their passwords.
                                </p>
                            </div>
                            <VirtualList
                                className="breached-entries"
                                items={breachedEmailEntries}
                                renderItem={renderEmailEntry}
                            />
                        </>
                    )}

                    {!waiting && activeTab === 'reused' && hasReusedPasswords && (
                        <>
                            <div className="weak-passwords-summary">
                                <div className="weak-count">
                                    <span className="count">{reusedEntryCount}</span>
                                    <span className="label">Reused {reusedEntryCount === 1 ? 'Password' : 'Passwords'}</span>
                                </div>
                                <p className="weak-warning">
                                    These entries share a password with at least one other entry. One breach exposes every account in the group, so give each of them its own password.
                                </p>
                            </div>
                            <VirtualList
                                className="reused-clusters"
                                items={reusedPasswords}
                                renderItem={renderReusedCluster}
                                itemUnits={cluster => cluster.entries.length}
                                unitSelector=".breached-entry"
                            />
                        </>
                    )}

                    {!waiting && activeTab === 'expired' && hasExpiredEntries && (
                        <>
                            <div className="weak-passwords-summary">
                                <div className="weak-count">
                                    <span className="count">{expiredEntries.length}</span>
                                    <span className="label">Expired {expiredEntries.length === 1 ? 'Entry' : 'Entries'}</span>
                                </div>
                                <p className="weak-warning">
                                    These entries are past their expiry date. Rotate the credentials and set a new expiry.
                                </p>
                            </div>
                            <VirtualList
                                className="breached-entries"
                                items={expiredEntries}
                                renderItem={renderExpiredEntry}
                            />
                        </>
                    )}

                    {!waiting && ((activeTab === 'breached' && !hasBreachedPasswords) ||
                      (activeTab === 'reused' && !hasReusedPasswords) ||
                      (activeTab === 'weak' && !hasWeakPasswords) ||
                      (activeTab === 'emails' && !hasBreachedEmails) ||
                      (activeTab === 'expired' && !hasExpiredEntries)) && (
                        <div className="breach-summary neutral">
                            <p className="breach-warning">
                                No {activeTab === 'breached' ? 'compromised passwords' :
                                   activeTab === 'reused' ? 'reused passwords' :
                                   activeTab === 'weak' ? 'weak passwords' :
                                   activeTab === 'emails' ? 'exposed emails' :
                                   'expired entries'} found.
                            </p>
                        </div>
                    )}
                </div>
        </Modal>
    );
};