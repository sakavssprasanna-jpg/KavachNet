/**
 * Computes real SHA-256 digest via Web Crypto API when available,
 * with a deterministic fallback for non-secure contexts.
 */
export async function generateSha256(payload: string): Promise<string> {
  if (typeof window !== 'undefined' && window.crypto?.subtle) {
    try {
      const encoder = new TextEncoder();
      const data = encoder.encode(payload);
      const hashBuffer = await window.crypto.subtle.digest('SHA-256', data);
      const hashArray = Array.from(new Uint8Array(hashBuffer));
      return hashArray.map((b) => b.toString(16).padStart(2, '0')).join('');
    } catch {
      // Fallback below
    }
  }

  // Deterministic 64-hex fallback
  let h1 = 0x811c9dc5;
  let h2 = 0x9e3779b9;
  for (let i = 0; i < payload.length; i++) {
    const ch = payload.charCodeAt(i);
    h1 = Math.imul(h1 ^ ch, 0x01000193);
    h2 = Math.imul(h2 ^ (ch + i), 0x85ebca6b);
  }
  const part = (n: number) => (n >>> 0).toString(16).padStart(8, '0');
  return (
    part(h1) +
    part(h2) +
    part(h1 ^ 0xa5a5a5a5) +
    part(h2 ^ 0x5a5a5a5a) +
    part(h1 + h2) +
    part(h1 ^ h2) +
    part((h1 << 3) ^ h2) +
    part((h2 << 5) ^ h1)
  );
}

/**
 * Computes Shannon entropy (bits per character) of a URL or string.
 */
export function calculateShannonEntropy(input: string): number {
  const clean = input.trim();
  if (!clean) return 0;

  const freq: Record<string, number> = {};
  for (const ch of clean) {
    freq[ch] = (freq[ch] || 0) + 1;
  }

  const len = clean.length;
  let entropy = 0;
  for (const count of Object.values(freq)) {
    const p = count / len;
    entropy -= p * Math.log2(p);
  }
  return Number(entropy.toFixed(2));
}

export function extractIndicators(text: string): {
  urls: string[];
  upiIds: string[];
  phones: string[];
} {
  const urlRegex = /(https?:\/\/[^\s]+|(?:[a-zA-Z0-9-]+\.)+(?:com|in|org|net|top|xyz|tk|ml|info|click|vip|co)(?:\/[^\s]*)?)/gi;
  const upiRegex = /[a-zA-Z0-9._-]+@(?:okaxis|okicici|okhdfcbank|oksbi|ybl|paytm|ibl|axl|upi|icici|sbi)/gi;
  const phoneRegex = /(?:\+91[\s-]?)?[6-9]\d{9}/g;

  const urls = Array.from(new Set(text.match(urlRegex) || []));
  const upiIds = Array.from(new Set(text.match(upiRegex) || []));
  const phones = Array.from(new Set(text.match(phoneRegex) || []));

  return { urls, upiIds, phones };
}

export function formatUtcTimestamp(date = new Date()): string {
  return date.toISOString().replace('T', ' ').slice(0, 19) + ' UTC';
}
