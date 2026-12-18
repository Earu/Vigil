// @vitest-environment jsdom
import { describe, it, expect, afterEach, vi } from 'vitest';
import { render, cleanup, act, within } from '@testing-library/react';
import React, { useState } from 'react';
import { Database, Entry, Group } from '../src/types/database';

(globalThis as any).IS_REACT_ACT_ENVIRONMENT = true;
(globalThis as any).ResizeObserver = class {
    observe() {}
    unobserve() {}
    disconnect() {}
};

vi.mock('../src/services/Dialogs', () => ({
    confirmDialog: async () => true,
    alertDialog: async () => {},
    promptDialog: async () => null,
}));

import { PasswordView } from '../src/components/PasswordView';
import { userSettingsService } from '../src/services/UserSettingsService';
import { BreachCheckService } from '../src/services/BreachCheckService';
import { HaveIBeenPwnedService } from '../src/services/HaveIBeenPwnedService';

afterEach(() => {
    cleanup();
    BreachCheckService.cancelChecks();
    vi.restoreAllMocks();
    userSettingsService.setCheckPasswordBreaches(true);
    delete (window as any).electron;
});

function makeEntry(id: string, title: string, password: string): Entry {
    return {
        id, title, username: 'user@example.com', password,
        created: new Date(), modified: new Date(),
        attachments: [], history: [], expires: false,
        customFields: [], tags: [],
    };
}

function makeModel(): Database {
    const root: Group = {
        id: 'root', name: 'Root', groups: [],
        entries: [makeEntry('e1', 'Alpha', 'shared-pw-1'), makeEntry('e2', 'Beta', 'shared-pw-1')],
    };
    return { name: 'db', groups: [], root };
}

const Host = ({ database }: { database: Database }) => (
    <PasswordView
        database={database}
        searchQuery=""
        onDatabaseChange={async () => true}
        showInitialBreachReport
        entryDirty={{ current: false }}
        saveFailed={{ current: false }}
        savesInFlight={{ current: 0 }}
    />
);

const renderReport = async (hasKey: boolean, database: Database = makeModel()) => {
    (window as any).electron = { hasHibpApiKey: async () => hasKey, setUnsavedChanges: async () => {} };
    const utils = render(<Host database={database} />);
    await act(async () => {});
    return within(utils.getByRole('dialog'));
};

describe('security report HIBP gating', () => {
    it('does not wait on the password sweep when it is turned off', async () => {
        userSettingsService.setCheckPasswordBreaches(false);
        const report = await renderReport(false);

        expect(report.queryByText(/Checking passwords for breaches/)).toBeNull();
        expect(report.queryByRole('tab', { name: /Compromised/ })).toBeNull();
        expect(report.getByRole('tab', { name: /Reused/ }).getAttribute('aria-selected')).toBe('true');
    });

    it('hides the Exposed tab without an API key', async () => {
        const report = await renderReport(false);

        expect(report.queryByRole('tab', { name: /Exposed/ })).toBeNull();
        expect(report.getByRole('tab', { name: /Compromised/ })).not.toBeNull();
    });

    it('stops waiting once no sweep runs, even with entries left uncached', async () => {
        const report = await renderReport(true);

        expect(report.getByRole('tab', { name: /Exposed/ })).not.toBeNull();
        expect(report.queryByText(/Checking/)).toBeNull();
        expect(report.getByText('No compromised passwords found.')).not.toBeNull();
    });

    it('waits while the password sweep runs', async () => {
        vi.spyOn(HaveIBeenPwnedService, 'checkPassword').mockImplementation(() => new Promise(() => {}));
        const database = makeModel();
        void BreachCheckService.checkGroup('/db.kdbx', database.root);
        const report = await renderReport(false, database);

        expect(report.getByText(/Checking passwords for breaches/)).not.toBeNull();

        await act(async () => { BreachCheckService.cancelChecks(); });
        expect(report.queryByText(/Checking passwords for breaches/)).toBeNull();
    });
});
