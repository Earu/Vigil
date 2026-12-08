import { describe, it, expect, beforeAll, afterAll, beforeEach, vi } from 'vitest';
import { EventEmitter } from 'events';

let owner = 'system';
const pipeOwner = vi.fn(() => owner);
const connect = vi.fn(() => {
    const socket = Object.assign(new EventEmitter(), {
        write: () => socket.emit('data', Buffer.from([0, 0, 0, 1, 6])),
        destroy: () => {},
    });
    setImmediate(() => socket.emit('connect'));
    return socket;
});

vi.mock('electron', () => ({ BrowserWindow: class {} }));
vi.mock('net', () => ({ default: { connect } }));
vi.mock('../electron/native/pipe', () => ({ isLoaded: () => true, pipeOwner }));

const { addIdentity, setSocketPathOverride } = await import('../electron/src/ssh-agent');

const key = () => ({ type: 'ssh-ed25519', privateParts: Buffer.alloc(16, 7) }) as any;
const platform = process.platform;

describe('sending a key to the Windows agent pipe', () => {
    beforeAll(() => Object.defineProperty(process, 'platform', { value: 'win32', configurable: true }));
    afterAll(() => Object.defineProperty(process, 'platform', { value: platform, configurable: true }));
    beforeEach(() => {
        connect.mockClear();
        pipeOwner.mockClear();
        setSocketPathOverride(null);
    });

    it.each(['system', 'administrators', 'user'])('sends it when the pipe belongs to %s', async value => {
        owner = value;
        await addIdentity(key(), { comment: '' });
        expect(pipeOwner).toHaveBeenCalledWith('\\\\.\\pipe\\openssh-ssh-agent');
        expect(connect).toHaveBeenCalledOnce();
    });

    it.each([
        ['other', /another account/],
        ['error', /Could not check/],
        ['unavailable', /Could not check/],
        ['absent', /No SSH agent/],
    ])('connects to nothing when the pipe owner is %s', async (value, message) => {
        owner = value;
        await expect(addIdentity(key(), { comment: '' })).rejects.toThrow(message);
        expect(connect).not.toHaveBeenCalled();
    });

    it('leaves a socket chosen by path alone', async () => {
        owner = 'other';
        setSocketPathOverride('/tmp/agent.sock');
        await addIdentity(key(), { comment: '' });
        expect(pipeOwner).not.toHaveBeenCalled();
        expect(connect).toHaveBeenCalledOnce();
    });
});
