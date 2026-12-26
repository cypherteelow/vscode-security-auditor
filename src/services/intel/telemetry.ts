export type IntelSource = 'osv' | 'nvd' | 'marketplace' | 'github';
export type IntelEvent = 'request' | 'cache-hit' | 'error' | 'rate-limited' | 'skipped';

export type IntelRecorder = (source: IntelSource, event: IntelEvent, detail?: string) => void;

export const noopRecorder: IntelRecorder = () => undefined;
