import { describe, it, expect } from 'vitest';
import * as kdbxweb from 'kdbxweb';
import { TempInboxService, splitLinks } from '../src/services/TempInboxService';

describe('inbox fields', () => {
    it('stores the address in the clear and the mailbox password protected', () => {
        const fields = TempInboxService.withInbox([{ key: 'Other', value: 'x', protected: false }], { address: 'a@b.test', password: 'pw' });
        expect(fields).toEqual([
            { key: 'Other', value: 'x', protected: false },
            { key: 'VIGIL_TEMP_INBOX_ADDRESS', value: 'a@b.test', protected: false },
            { key: 'VIGIL_TEMP_INBOX_PASSWORD', value: 'pw', protected: true },
        ]);
    });

    it('reads credentials back from a saved entry, protected value included', () => {
        const fields = [
            { key: 'VIGIL_TEMP_INBOX_ADDRESS', value: 'a@b.test', protected: false },
            { key: 'VIGIL_TEMP_INBOX_PASSWORD', value: kdbxweb.ProtectedValue.fromString('pw'), protected: true },
        ];
        expect(TempInboxService.credentialsFromFields(fields)).toEqual({ address: 'a@b.test', password: 'pw' });
    });

    it('has no inbox when either half is missing', () => {
        expect(TempInboxService.credentialsFromFields([{ key: 'VIGIL_TEMP_INBOX_ADDRESS', value: 'a@b.test', protected: false }])).toBeNull();
    });

    it('removes both fields and nothing else', () => {
        const fields = TempInboxService.withInbox([{ key: 'Other', value: 'x', protected: false }], { address: 'a@b.test', password: 'pw' });
        expect(TempInboxService.withoutInbox(fields)).toEqual([{ key: 'Other', value: 'x', protected: false }]);
    });
});

describe('splitLinks', () => {
    it('separates web links from the text around them', () => {
        expect(splitLinks('Open https://site.test/v?a=1. Thanks')).toEqual([
            { kind: 'text', value: 'Open ' },
            { kind: 'link', value: 'https://site.test/v?a=1' },
            { kind: 'text', value: '. Thanks' },
        ]);
    });

    it('leaves other schemes as text', () => {
        expect(splitLinks('javascript:alert(1) file:///etc/passwd')).toEqual([
            { kind: 'text', value: 'javascript:alert(1) file:///etc/passwd' },
        ]);
    });

    it('handles a link in parentheses, as htmlToText writes them', () => {
        expect(splitLinks('verify (https://site.test/x)')).toEqual([
            { kind: 'text', value: 'verify (' },
            { kind: 'link', value: 'https://site.test/x' },
            { kind: 'text', value: ')' },
        ]);
    });
});
