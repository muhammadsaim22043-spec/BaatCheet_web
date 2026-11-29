/**
 * Centralized Security, Input Validation, Sanitization & Rate-Limiting Module
 * Protects against SQL/NoSQL injection, XSS/script injection, prototype pollution,
 * oversized payloads, malicious executables, and spam/flooding.
 */

export const LIMITS = {
  USERNAME_MIN: 3,
  USERNAME_MAX: 20,
  DISPLAY_NAME_MIN: 1,
  DISPLAY_NAME_MAX: 40,
  PASSWORD_MIN: 6,
  PASSWORD_MAX: 64,
  BIO_MAX: 160,
  EMAIL_MAX: 100,
  COMMUNITY_NAME_MIN: 2,
  COMMUNITY_NAME_MAX: 40,
  SEARCH_QUERY_MAX: 60,
  MESSAGE_TEXT_MAX: 2000,
  MAX_FILE_SIZE_BYTES: 5 * 1024 * 1024, // Strictly less than 5 MB (5,242,880 bytes)
  MAX_SHARES_PER_MINUTE: 10,
  RATE_LIMIT_WINDOW_MS: 60 * 1000,
} as const;

const FORBIDDEN_EXTENSIONS = new Set([
  '.exe',
  '.bat',
  '.cmd',
  '.sh',
  '.msi',
  '.vbs',
  '.ps1',
  '.scr',
  '.com',
  '.dll',
  '.hta',
]);

// Patterns indicative of SQL injection, NoSQL operator injection, XSS, or prototype pollution
const DANGEROUS_PATTERNS: RegExp[] = [
  /<\s*script\b/i,
  /<\s*\/\s*script\s*>/i,
  /<\s*iframe\b/i,
  /<\s*object\b/i,
  /<\s*embed\b/i,
  /\bjavascript\s*:/i,
  /\bon(error|load|click|mouseover|focus|blur)\s*=/i,
  /(\bunion\s+select\b|\bdrop\s+table\b|\bdelete\s+from\b|\binsert\s+into\b|\bupdate\s+\w+\s+set\b)/i,
  /('\s*(or|and)\s*'?\d+'?\s*=\s*'?\d+'?|--\s*$|;\s*(drop|delete|alter|truncate|exec)\b)/i,
  /(\$(?:gt|gte|lt|lte|ne|in|nin|where|regex|expr|exists)\b)/i,
  /(__proto__|constructor\.prototype|\bprototype\b\s*\[)/i,
];

/**
 * Strips invisible control characters & null bytes that can crash parsers or spoof text
 */
export function stripControlChars(input: string): string {
  // Preserve newline (\n) and tab (\t) for messages, remove other C0/C1 control chars
  // eslint-disable-next-line no-control-regex
  return input.replace(/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/g, '');
}

/**
 * Detects potentially malicious injection / XSS / prototype-pollution strings
 */
export function containsDangerousPayload(input: string): boolean {
  return DANGEROUS_PATTERNS.some((pattern) => pattern.test(input));
}

/**
 * Validates and sanitizes any plain-text field with length bounds & injection rejection
 */
export function validateSafeText(
  value: string,
  fieldName: string,
  options: { min?: number; max: number; allowEmpty?: boolean }
): string {
  const cleaned = stripControlChars(value).trim();

  if (!options.allowEmpty && cleaned.length === 0) {
    throw new Error(`${fieldName} is required.`);
  }

  if (options.min && cleaned.length > 0 && cleaned.length < options.min) {
    throw new Error(`${fieldName} must be at least ${options.min} characters.`);
  }

  if (cleaned.length > options.max) {
    throw new Error(`${fieldName} must not exceed ${options.max} characters.`);
  }

  if (cleaned.length > 0 && containsDangerousPayload(cleaned)) {
    throw new Error(`${fieldName} contains disallowed or unsafe characters/patterns.`);
  }

  return cleaned;
}

export function validateUsername(raw: string): string {
  const cleaned = stripControlChars(raw).trim().toLowerCase().replace(/^@/, '');
  if (cleaned.length < LIMITS.USERNAME_MIN || cleaned.length > LIMITS.USERNAME_MAX) {
    throw new Error(
      `Username must be between ${LIMITS.USERNAME_MIN} and ${LIMITS.USERNAME_MAX} characters.`
    );
  }
  if (!/^[a-z0-9_]+$/.test(cleaned)) {
    throw new Error('Username can only contain lowercase letters, numbers, and underscores.');
  }
  if (cleaned === '__proto__' || cleaned === 'constructor' || cleaned === 'prototype') {
    throw new Error('This username is reserved.');
  }
  return cleaned;
}

export function validateDisplayName(raw: string): string {
  return validateSafeText(raw, 'Display name', {
    min: LIMITS.DISPLAY_NAME_MIN,
    max: LIMITS.DISPLAY_NAME_MAX,
  });
}

export function validateBio(raw: string): string {
  return validateSafeText(raw, 'Bio', {
    min: 0,
    max: LIMITS.BIO_MAX,
    allowEmpty: true,
  });
}

export function validatePassword(raw: string): string {
  const cleaned = stripControlChars(raw);
  if (cleaned.length < LIMITS.PASSWORD_MIN || cleaned.length > LIMITS.PASSWORD_MAX) {
    throw new Error(
      `Password must be between ${LIMITS.PASSWORD_MIN} and ${LIMITS.PASSWORD_MAX} characters.`
    );
  }
  if (containsDangerousPayload(cleaned)) {
    throw new Error('Password contains disallowed script or injection sequences.');
  }
  return cleaned;
}

export function validateGmail(raw: string): string {
  const cleaned = stripControlChars(raw).trim().toLowerCase();
  if (cleaned.length > LIMITS.EMAIL_MAX) {
    throw new Error(`Email must not exceed ${LIMITS.EMAIL_MAX} characters.`);
  }
  if (containsDangerousPayload(cleaned)) {
    throw new Error('Email contains unsafe characters.');
  }
  if (!/^[a-z0-9._%+-]+@gmail\.com$/.test(cleaned)) {
    throw new Error('Please enter a valid @gmail.com address.');
  }
  return cleaned;
}

export function validateCommunityName(raw: string): string {
  return validateSafeText(raw, 'Community name', {
    min: LIMITS.COMMUNITY_NAME_MIN,
    max: LIMITS.COMMUNITY_NAME_MAX,
  });
}

export function validateSearchQuery(raw: string): string {
  const cleaned = stripControlChars(raw).slice(0, LIMITS.SEARCH_QUERY_MAX);
  if (containsDangerousPayload(cleaned)) {
    return '';
  }
  return cleaned;
}

export function validateMessageText(raw: string): string {
  const cleaned = stripControlChars(raw).trim();
  if (cleaned.length > LIMITS.MESSAGE_TEXT_MAX) {
    throw new Error(`Message cannot exceed ${LIMITS.MESSAGE_TEXT_MAX} characters.`);
  }
  if (cleaned.length > 0 && containsDangerousPayload(cleaned)) {
    throw new Error('Message blocked: contains unsafe script or database injection syntax.');
  }
  return cleaned;
}

/**
 * Validates file/image size (strictly < 5 MB) and blocks dangerous executable extensions
 */
export function validateFileUpload(file: { name: string; size: number; type?: string }): void {
  if (!file || !file.name) {
    throw new Error('Invalid file selected.');
  }

  if (file.size >= LIMITS.MAX_FILE_SIZE_BYTES) {
    const sizeMb = (file.size / (1024 * 1024)).toFixed(2);
    throw new Error(
      `File "${file.name}" (${sizeMb} MB) exceeds the limit. Files must be under 5 MB.`
    );
  }

  const lowerName = file.name.toLowerCase();
  const dotIdx = lowerName.lastIndexOf('.');
  if (dotIdx !== -1) {
    const ext = lowerName.slice(dotIdx);
    if (FORBIDDEN_EXTENSIONS.has(ext)) {
      throw new Error(`File type "${ext}" is blocked for security reasons.`);
    }
  }

  if (containsDangerousPayload(file.name)) {
    throw new Error('Filename contains unsafe characters.');
  }
}

/**
 * Sliding-window rate limiter: max 10 text/image/file shares per 60 seconds per user
 */
export function checkAndRecordShareRateLimit(
  timestamps: number[],
  now = Date.now()
): { allowed: boolean; updatedTimestamps: number[]; retryAfterSeconds: number } {
  const windowStart = now - LIMITS.RATE_LIMIT_WINDOW_MS;
  const recent = timestamps.filter((ts) => ts > windowStart);

  if (recent.length >= LIMITS.MAX_SHARES_PER_MINUTE) {
    const oldestInWindow = recent[0];
    const retryAfterMs = Math.max(1000, oldestInWindow + LIMITS.RATE_LIMIT_WINDOW_MS - now);
    return {
      allowed: false,
      updatedTimestamps: recent,
      retryAfterSeconds: Math.ceil(retryAfterMs / 1000),
    };
  }

  return {
    allowed: true,
    updatedTimestamps: [...recent, now],
    retryAfterSeconds: 0,
  };
}
