import { getMeta } from './api';

export const meta = $state<{ version: string | null; victoriaMetrics: boolean }>({
  version: null,
  victoriaMetrics: false,
});

let requested = false;

export async function loadMeta(): Promise<void> {
  if (requested) return;
  requested = true;
  try {
    const res = await getMeta();
    if (res?.version) meta.version = res.version;
    meta.victoriaMetrics = Boolean(res?.victoria_metrics);
  } catch {
    // Silent fallback: footer still renders "outline-ui" without version if unreachable.
  }
}

export function resetMeta() {
  meta.version = null;
  meta.victoriaMetrics = false;
  requested = false;
}
