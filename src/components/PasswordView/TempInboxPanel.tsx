import { useEffect, useRef, useState } from 'react';
import type { TempInboxCredentials, TempInboxMessage, TempInboxMessageSummary } from '../../types/electron';
import { MAIL_TM_URL, splitLinks } from '../../services/TempInboxService';
import { MailActionIcon, RefreshActionIcon } from '../../icons/actions/ActionIcons';
import { confirmDialog } from '../../services/Dialogs';
import './TempInboxPanel.css';

interface TempInboxPanelProps {
	creds: TempInboxCredentials;
	// Called once the mailbox is gone at mail.tm; the caller drops the fields
	onDeleted: () => void;
}

const when = (iso: string): string => {
	const date = new Date(iso);
	return Number.isNaN(date.getTime()) ? '' : date.toLocaleString();
};

const openLink = (url: string) => { void window.electron!.openExternal(url); };

// Nothing is fetched until the user opens the inbox: viewing an entry does
// not tell mail.tm anything
export const TempInboxPanel = ({ creds, onDeleted }: TempInboxPanelProps) => {
	const [open, setOpen] = useState(false);
	const [messages, setMessages] = useState<TempInboxMessageSummary[] | null>(null);
	const [message, setMessage] = useState<TempInboxMessage | null>(null);
	const [loading, setLoading] = useState(false);
	const [error, setError] = useState('');
	const [deleting, setDeleting] = useState(false);
	const credsRef = useRef(creds);
	credsRef.current = creds;
	const mailbox = `${creds.address}\n${creds.password}`;
	const refreshRef = useRef<() => void>(() => {});

	useEffect(() => {
		setOpen(false);
		setMessages(null);
		setMessage(null);
		setError('');
	}, [mailbox]);

	useEffect(() => {
		if (!open) return;
		let alive = true;
		const refresh = async () => {
			setLoading(true);
			const result = await window.electron!.tempInboxList(credsRef.current);
			if (!alive) return;
			setLoading(false);
			if (result.success) {
				setMessages(result.messages);
				setError('');
			} else {
				setError(result.error);
			}
		};
		refreshRef.current = () => { void refresh(); };
		void refresh();
		void window.electron!.tempInboxWatch(credsRef.current);
		const off = window.electron!.on('temp-inbox-changed', () => { void refresh(); });
		return () => {
			alive = false;
			off();
			void window.electron!.tempInboxUnwatch();
		};
	}, [open, mailbox]);

	const showMessage = async (id: string) => {
		setLoading(true);
		const result = await window.electron!.tempInboxRead(credsRef.current, id);
		setLoading(false);
		if (result.success) {
			setMessage(result.message);
			setMessages(list => list?.map(m => m.id === id ? { ...m, seen: true } : m) ?? list);
			setError('');
		} else {
			setError(result.error);
		}
	};

	const handleDelete = async () => {
		if (!(await confirmDialog(
			'Delete this inbox and its messages? This cannot be undone.',
			'Delete Inbox'
		))) return;
		setDeleting(true);
		const result = await window.electron!.tempInboxDelete(credsRef.current);
		setDeleting(false);
		if (result.success) onDeleted();
		else setError(result.error);
	};

	return (
		<div className="field-group">
			<label>Temporary Inbox</label>
			<div className="temp-inbox">
				<div className="temp-inbox-header">
					<MailActionIcon className="temp-inbox-icon" />
					<span className="temp-inbox-address monospace">{creds.address}</span>
					{open && (
						<button
							className="temp-inbox-icon-button"
							onClick={() => refreshRef.current()}
							disabled={loading}
							title="Refresh" aria-label="Refresh"
							type="button"
						>
							<RefreshActionIcon />
						</button>
					)}
					<button className="temp-inbox-button" onClick={() => setOpen(!open)} type="button" aria-expanded={open}>
						{open ? 'Hide' : 'Open'}
					</button>
				</div>

				{open && (
					<div className="temp-inbox-body">
						<div className="temp-inbox-status" role="status" aria-live="polite">
							{error || (loading && !messages ? 'Loading...' : '')}
						</div>

						{message ? (
							<div className="temp-inbox-message">
								<button className="temp-inbox-button" onClick={() => setMessage(null)} type="button">Back</button>
								<div className="temp-inbox-message-subject">{message.subject || '(no subject)'}</div>
								<div className="temp-inbox-message-meta">{message.from} · {when(message.createdAt)}</div>
								<div className="temp-inbox-message-text">
									{splitLinks(message.text).map((part, i) => part.kind === 'link' ? (
										<button key={i} className="temp-inbox-link" onClick={() => openLink(part.value)} type="button" title="Open link">
											{part.value}
										</button>
									) : (
										<span key={i}>{part.value}</span>
									))}
								</div>
							</div>
						) : messages && messages.length === 0 ? (
							<div className="temp-inbox-empty">No mail yet</div>
						) : (
							<ul className="temp-inbox-list">
								{messages?.map(m => (
									<li key={m.id}>
										<button className={`temp-inbox-item ${m.seen ? '' : 'unseen'}`} onClick={() => void showMessage(m.id)} type="button">
											<span className="temp-inbox-item-top">
												<span className="temp-inbox-item-from">{m.from}</span>
												<span className="temp-inbox-item-date">{when(m.createdAt)}</span>
											</span>
											<span className="temp-inbox-item-subject">{m.subject || '(no subject)'}</span>
											{m.intro && <span className="temp-inbox-item-intro">{m.intro}</span>}
										</button>
									</li>
								))}
							</ul>
						)}

						<div className="temp-inbox-footer">
							<span>
								Kept 7 days · by{' '}
								<button className="temp-inbox-link" onClick={() => openLink(MAIL_TM_URL)} type="button">mail.tm</button>
							</span>
							<button className="temp-inbox-button danger" onClick={() => void handleDelete()} disabled={deleting} type="button">
								Delete inbox
							</button>
						</div>
					</div>
				)}
			</div>
		</div>
	);
};
