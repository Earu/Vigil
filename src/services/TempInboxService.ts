import * as kdbxweb from 'kdbxweb';
import { CustomField } from '../types/database';
import type { TempInboxCredentials } from '../types/electron';

// A mail.tm mailbox tied to an entry. The address and the mailbox password
// live in custom fields, so the inbox can be reopened from any machine that
// opens the vault. The address is kept apart from the username, which the
// user may change without losing the mailbox.

const ADDRESS_KEY = 'VIGIL_TEMP_INBOX_ADDRESS';
const PASSWORD_KEY = 'VIGIL_TEMP_INBOX_PASSWORD';

export const MAIL_TM_URL = 'https://mail.tm';

const text = (value: string | kdbxweb.ProtectedValue | undefined): string =>
    value === undefined ? '' : typeof value === 'string' ? value : value.getText();

export class TempInboxService {
    static isInboxFieldKey(key: string): boolean {
        return key === ADDRESS_KEY || key === PASSWORD_KEY;
    }

    static credentialsFromFields(fields: CustomField[]): TempInboxCredentials | null {
        const address = text(fields.find(f => f.key === ADDRESS_KEY)?.value).trim();
        const password = text(fields.find(f => f.key === PASSWORD_KEY)?.value);
        return address && password ? { address, password } : null;
    }

    static withInbox(fields: CustomField[], creds: TempInboxCredentials): CustomField[] {
        return [
            ...this.withoutInbox(fields),
            { key: ADDRESS_KEY, value: creds.address, protected: false },
            { key: PASSWORD_KEY, value: creds.password, protected: true },
        ];
    }

    static withoutInbox(fields: CustomField[]): CustomField[] {
        return fields.filter(f => !this.isInboxFieldKey(f.key));
    }
}

const URL_PATTERN = /\bhttps?:\/\/[^\s<>"'()[\]]+[^\s<>"'()[\].,;:!?]/gi;

export type TextPart = { kind: 'text'; value: string } | { kind: 'link'; value: string };

// Splits a message body so links can be shown as links. The text itself is
// rendered as text by React; nothing here produces markup
export function splitLinks(body: string): TextPart[] {
    const parts: TextPart[] = [];
    let last = 0;
    for (const match of body.matchAll(URL_PATTERN)) {
        const start = match.index ?? 0;
        if (start > last) parts.push({ kind: 'text', value: body.slice(last, start) });
        parts.push({ kind: 'link', value: match[0] });
        last = start + match[0].length;
    }
    if (last < body.length) parts.push({ kind: 'text', value: body.slice(last) });
    return parts;
}
