export interface BusCall {
    id: number;
    method: 'create' | 'get';
    requestJson: string;
    clientDataHash: Buffer;
    origin: string;
    uid: number;
    exe: string;
}

export interface BusSignal {
    method: 'signal';
    path: string;
}

export interface BusRefusal {
    method: 'refused';
    exe: string;
}

export type BusEvent = BusCall | BusSignal | BusRefusal;

export interface SignalWatch {
    sender: string;
    interface: string;
    member: string;
    pathPrefix: string;
}

export type ReplyField = [string, Buffer | string];

export function isLoaded(): boolean;
export function start(
    name: string,
    objectPath: string,
    iface: string,
    trustedCallers: string[],
    onEvent: (event: BusEvent) => void,
    watch?: SignalWatch,
): { ok: true; watching: boolean } | { error: string; nameTaken?: boolean };
export function reply(id: number, fields: ReplyField[]): boolean;
export function replyError(id: number, name: string, message: string): boolean;
export function stop(): void;
export function isRunning(): boolean;
