const CJK_RE = /[\u4e00-\u9fff\u3000-\u303f\uff00-\uffef]/;

/**
 * Resolve display locale ('en' | 'zh') for human-facing approval modals and outcome receipts.
 * Priority:
 *  1. Explicit locale option ('en' | 'zh')
 *  2. WEBGRAFT_LANG environment variable
 *  3. Detected language of caller-provided business text (CJK -> 'zh', non-empty Latin -> 'en')
 *  4. System locale (LC_ALL / LC_MESSAGES / LANG / Intl)
 */
export function resolveLocale({ locale = '', text = '' } = {}) {
  const explicit = String(locale || '').trim().toLowerCase();
  if (explicit.startsWith('zh')) return 'zh';
  if (explicit.startsWith('en')) return 'en';

  const envLang = String(process.env.WEBGRAFT_LANG || '').trim().toLowerCase();
  if (envLang.startsWith('zh')) return 'zh';
  if (envLang.startsWith('en')) return 'en';

  const sample = String(text || '').trim();
  if (sample) {
    if (CJK_RE.test(sample)) return 'zh';
    if (/[a-zA-Z]{2,}/.test(sample)) return 'en';
  }

  const sysLocale = String(
    process.env.LC_ALL ||
      process.env.LC_MESSAGES ||
      process.env.LANG ||
      (() => {
        try {
          return Intl.DateTimeFormat().resolvedOptions().locale;
        } catch {
          return '';
        }
      })() ||
      ''
  )
    .trim()
    .toLowerCase();
  if (sysLocale.startsWith('zh')) return 'zh';
  return 'en';
}
