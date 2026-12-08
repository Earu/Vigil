export type PipeOwner = 'system' | 'administrators' | 'user' | 'other' | 'absent' | 'error' | 'unavailable';

export function isLoaded(): boolean;
export function pipeOwner(pipePath: string): PipeOwner;
