const HTML_ESCAPE_MAP: Record<string, string> = {
  '&': '&amp;',
  '<': '&lt;',
  '>': '&gt;',
  '"': '&quot;',
  "'": '&#39;',
  '`': '&#96;',
};

export function escapeHtml(input: string): string {
  return input.replace(/[&<>"'`]/g, (ch) => HTML_ESCAPE_MAP[ch] ?? ch);
}

/**
 * Safely encodes JSON inside a `<script type="application/json">` block by
 * escaping `<`, `>`, `&`, and line separators so untrusted metadata cannot break
 * out of the script element.
 */
export function safeJsonForHtmlScript(value: unknown): string {
  return JSON.stringify(value)
    .replace(/</g, '\\u003c')
    .replace(/>/g, '\\u003e')
    .replace(/&/g, '\\u0026')
    .replace(/\u2028/g, '\\u2028')
    .replace(/\u2029/g, '\\u2029');
}

export function sanitizeUrl(rawUrl: string | undefined | null): string | null {
  if (!rawUrl) return null;
  const trimmed = rawUrl.trim();
  // Normalize git+https:// or ssh://github.com forms
  const normalized = trimmed
    .replace(/^git\+/, '')
    .replace(/^git:\/\//, 'https://')
    .replace(/^ssh:\/\/git@github\.com\//, 'https://github.com/')
    .replace(/\.git$/, '');
  try {
    const parsed = new URL(normalized);
    if (parsed.protocol === 'https:' || parsed.protocol === 'http:') {
      return parsed.toString();
    }
    return null;
  } catch {
    return null;
  }
}

export function stripControlChars(input: string): string {
  // Keep tabs, LF, CR; remove C0/C1 control chars
  // eslint-disable-next-line no-control-regex
  return input.replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F-\u009F]/g, '');
}

export function sanitizeExternalText(input: unknown, maxLength = 2000): string {
  if (typeof input !== 'string') return '';
  const cleaned = stripControlChars(input).trim();
  if (cleaned.length <= maxLength) return cleaned;
  return `${cleaned.slice(0, maxLength)}…`;
}

export function trimTrailingSlashes(input: string): string {
  let end = input.length;
  while (end > 0 && input[end - 1] === '/') {
    end--;
  }
  return end === input.length ? input : input.slice(0, end);
}

/**
 * Strips trailing `/`, `/*`, or `/**` suffixes in O(n) without backtracking regexes.
 */
export function stripTrailingGlobSuffix(input: string): string {
  let out = trimTrailingSlashes(input);
  if (out.endsWith('*')) {
    let idx = out.length;
    while (idx > 0 && out[idx - 1] === '*') {
      idx--;
    }
    if (idx > 0 && out[idx - 1] === '/') {
      out = trimTrailingSlashes(out.slice(0, idx));
    }
  }
  return out;
}

function consumeQuotedString(src: string, startIdx: number, out: string[]): number {
  out.push(src[startIdx]!);
  let idx = startIdx + 1;
  const len = src.length;
  while (idx < len) {
    const ch = src[idx]!;
    out.push(ch);
    idx++;
    if (ch === '\\' && idx < len) {
      out.push(src[idx]!);
      idx++;
    } else if (ch === '"') {
      break;
    }
  }
  return idx;
}

function isAsciiWhitespace(ch: string): boolean {
  return ch === ' ' || ch === '\t' || ch === '\n' || ch === '\r' || ch === '\f' || ch === '\v';
}

/**
 * Strips // and /* comments plus trailing commas before `}` or `]` from JSONC
 * text in linear O(n) time while keeping quoted string contents (e.g. URLs) intact.
 */
export function stripJsonCommentsAndTrailingCommas(input: string): string {
  const withoutComments: string[] = [];
  let i = 0;
  const len = input.length;

  while (i < len) {
    const ch = input[i]!;
    const next = i + 1 < len ? input[i + 1] : '';

    if (ch === '"') {
      i = consumeQuotedString(input, i, withoutComments);
      continue;
    }
    if (ch === '/' && next === '/') {
      i += 2;
      while (i < len && input[i] !== '\n' && input[i] !== '\r') {
        i++;
      }
      continue;
    }
    if (ch === '/' && next === '*') {
      i += 2;
      while (i + 1 < len && !(input[i] === '*' && input[i + 1] === '/')) {
        i++;
      }
      i = i + 1 < len ? i + 2 : len;
      continue;
    }

    withoutComments.push(ch);
    i++;
  }

  const cleaned = withoutComments.join('');
  const result: string[] = [];
  let j = 0;
  const cLen = cleaned.length;

  while (j < cLen) {
    const ch = cleaned[j]!;
    if (ch === '"') {
      j = consumeQuotedString(cleaned, j, result);
      continue;
    }
    if (ch === ',') {
      let look = j + 1;
      while (look < cLen && isAsciiWhitespace(cleaned[look]!)) {
        look++;
      }
      if (look < cLen && (cleaned[look] === '}' || cleaned[look] === ']')) {
        j++;
        continue;
      }
    }
    result.push(ch);
    j++;
  }

  return result.join('');
}
