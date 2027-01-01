import fs from 'fs';
import path from 'path';
import crypto from 'crypto';

export type ParentRelationship = 'Ayah' | 'Ibu' | 'Wali';
export type ParentLinkStatus = 'pending' | 'verified' | 'revoked';
export type ParentVerificationMethod = 'code' | 'admin_approval';

export interface ParentAccountRecord {
  uid: string;
  email: string;
  displayName: string;
  registeredAt: string;
  updatedAt: string;
}

export interface ParentLinkingCodeRecord {
  codeId: string;
  codeHash: string;
  codeHint: string; // e.g. "****-2345" (never plaintext)
  studentUid: string;
  studentName: string;
  schoolId: string;
  schoolName: string;
  className: string;
  createdByUid: string;
  createdAt: string;
  expiresAt: string;
  usedAt?: string;
  usedByParentUid?: string;
  revokedAt?: string;
}

export interface ParentLinkRecord {
  linkId: string;
  parentUid: string;
  parentEmail: string;
  parentName: string;
  relationship: ParentRelationship;
  studentUid: string; // '' while pending admin approval if matched later
  studentIdentifier: string; // email/UID provided for admin review (never name alone)
  studentName: string;
  schoolId: string;
  schoolName: string;
  className: string;
  status: ParentLinkStatus;
  verificationMethod: ParentVerificationMethod;
  allowPdfDownload: boolean;
  createdAt: string;
  verifiedAt?: string;
  verifiedByUid?: string;
  verifiedByRole?: string;
  revokedAt?: string;
  revokedByUid?: string;
  note?: string;
}

export interface SnapshotAmaliyahItem {
  id: string;
  date: string;
  category: string;
  title: string;
  completed: boolean;
  time: string;
  location: string;
  notes: string;
  docUrl: string;
}

export interface StudentSnapshotRecord {
  studentUid: string;
  studentName: string;
  schoolId: string;
  schoolName: string;
  className: string;
  updatedAt: string;
  records: SnapshotAmaliyahItem[];
  stats: {
    total: number;
    completed: number;
    pending: number;
    withPhoto: number;
    activeDays: number;
    byCategory: Record<string, number>;
  };
}

export const SAFE_UID_RE = /^[a-zA-Z0-9_-]{1,128}$/;
export const LINK_ID_RE = /^pl_[a-f0-9]{24}$/;
export const CODE_ID_RE = /^pc_[a-f0-9]{20}$/;
export const CODE_ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
export const CODE_TTL_MS = 7 * 24 * 60 * 60 * 1000; // 7 days
export const MAX_ACTIVE_CODES_PER_STUDENT = 3;
export const MAX_SNAPSHOT_RECORDS = 500;
const ALLOWED_CATEGORIES = new Set([
  'shalat_wajib',
  'tarawih',
  'dhuha',
  'puasa',
  'tadarus',
  'ziswaf',
  'doa',
  'lainnya',
]);
const DATE_RE = /^\d{4}-\d{2}-\d{2}$/;

// Sliding-window rate limit for linking code redemption (anti brute-force)
const redeemAttempts = new Map<string, number[]>();
const RATE_LIMIT_WINDOW_MS = 15 * 60 * 1000;
const RATE_LIMIT_MAX_FAILURES = 5;

export function createParentStore(baseDir: string) {
  const storeDir = path.resolve(baseDir);
  const snapshotsDir = path.resolve(storeDir, 'snapshots');
  const accountsFile = path.resolve(storeDir, 'accounts.json');
  const codesFile = path.resolve(storeDir, 'linking_codes.json');
  const linksFile = path.resolve(storeDir, 'parent_links.json');

  function ensureDirs() {
    fs.mkdirSync(snapshotsDir, { recursive: true });
  }

  function safeReadJson<T>(filePath: string, fallback: T): T {
    try {
      if (!fs.existsSync(filePath)) return fallback;
      const raw = fs.readFileSync(filePath, 'utf8');
      return JSON.parse(raw) as T;
    } catch {
      return fallback;
    }
  }

  function atomicWriteJson(filePath: string, data: unknown) {
    ensureDirs();
    const tmpPath = `${filePath}.${crypto.randomBytes(6).toString('hex')}.tmp`;
    fs.writeFileSync(tmpPath, JSON.stringify(data, null, 2), { mode: 0o600 });
    fs.renameSync(tmpPath, filePath);
  }

  function resolveSnapshotPath(studentUid: string): string | null {
    if (!SAFE_UID_RE.test(studentUid)) return null;
    const resolved = path.resolve(snapshotsDir, `${studentUid}.json`);
    if (!resolved.startsWith(snapshotsDir + path.sep)) return null;
    return resolved;
  }

  return {
    getAccounts(): Record<string, ParentAccountRecord> {
      return safeReadJson<Record<string, ParentAccountRecord>>(accountsFile, {});
    },
    saveAccounts(accounts: Record<string, ParentAccountRecord>) {
      atomicWriteJson(accountsFile, accounts);
    },
    getCodes(): ParentLinkingCodeRecord[] {
      return safeReadJson<ParentLinkingCodeRecord[]>(codesFile, []);
    },
    saveCodes(codes: ParentLinkingCodeRecord[]) {
      atomicWriteJson(codesFile, codes);
    },
    getLinks(): ParentLinkRecord[] {
      return safeReadJson<ParentLinkRecord[]>(linksFile, []);
    },
    saveLinks(links: ParentLinkRecord[]) {
      atomicWriteJson(linksFile, links);
    },
    getSnapshot(studentUid: string): StudentSnapshotRecord | null {
      const target = resolveSnapshotPath(studentUid);
      if (!target || !fs.existsSync(target)) return null;
      return safeReadJson<StudentSnapshotRecord | null>(target, null);
    },
    saveSnapshot(snapshot: StudentSnapshotRecord): boolean {
      const target = resolveSnapshotPath(snapshot.studentUid);
      if (!target) return false;
      atomicWriteJson(target, snapshot);
      return true;
    },
    isVerifiedParentOfStudent(parentUid: string, studentUid: string): boolean {
      if (!parentUid || !studentUid) return false;
      const links = this.getLinks();
      return links.some(
        (l) =>
          l.status === 'verified' &&
          l.parentUid === parentUid &&
          l.studentUid === studentUid
      );
    },
  };
}

export function normalizeLinkingCode(raw: string): string {
  return String(raw || '')
    .toUpperCase()
    .replace(/[^A-Z0-9]/g, '');
}

export function generateRawLinkingCode(): string {
  const bytes = crypto.randomBytes(8);
  let chars = '';
  for (let i = 0; i < 8; i += 1) {
    chars += CODE_ALPHABET[bytes[i] % CODE_ALPHABET.length];
  }
  return `${chars.slice(0, 4)}-${chars.slice(4, 8)}`;
}

export function hashLinkingCode(normalizedCode: string): string {
  return crypto
    .createHash('sha256')
    .update(`digiku_parent_code_v1:${normalizedCode}`)
    .digest('hex');
}

export function safeCompareHex(a: string, b: string): boolean {
  if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) return false;
  try {
    return crypto.timingSafeEqual(Buffer.from(a, 'hex'), Buffer.from(b, 'hex'));
  } catch {
    return false;
  }
}

export function isRateLimitedForCodeRedeem(uid: string): boolean {
  const now = Date.now();
  const list = (redeemAttempts.get(uid) || []).filter((ts) => now - ts < RATE_LIMIT_WINDOW_MS);
  redeemAttempts.set(uid, list);
  return list.length >= RATE_LIMIT_MAX_FAILURES;
}

export function recordFailedCodeRedeem(uid: string) {
  const now = Date.now();
  const list = (redeemAttempts.get(uid) || []).filter((ts) => now - ts < RATE_LIMIT_WINDOW_MS);
  list.push(now);
  redeemAttempts.set(uid, list);
}

export function clearFailedCodeRedeem(uid: string) {
  redeemAttempts.delete(uid);
}

export function sanitizeRelationship(val: unknown): ParentRelationship {
  if (val === 'Ayah' || val === 'Ibu' || val === 'Wali') return val;
  return 'Wali';
}

export function sanitizeDocUrl(val: unknown): string {
  const s = typeof val === 'string' ? val.trim().slice(0, 400) : '';
  if (!s) return '';
  if (/^https?:\/\//i.test(s)) return s;
  return '';
}

export function sanitizeSnapshotRecords(raw: unknown): SnapshotAmaliyahItem[] {
  if (!Array.isArray(raw)) return [];
  const out: SnapshotAmaliyahItem[] = [];
  for (const item of raw.slice(0, MAX_SNAPSHOT_RECORDS)) {
    if (!item || typeof item !== 'object') continue;
    const r = item as Record<string, unknown>;
    const id = typeof r.id === 'string' && SAFE_UID_RE.test(r.id) ? r.id : '';
    const date = typeof r.date === 'string' && DATE_RE.test(r.date) ? r.date : '';
    const category =
      typeof r.category === 'string' && ALLOWED_CATEGORIES.has(r.category)
        ? r.category
        : 'lainnya';
    const title = typeof r.title === 'string' ? r.title.trim().slice(0, 120) : '';
    if (!id || !date || !title) continue;
    out.push({
      id,
      date,
      category,
      title,
      completed: Boolean(r.completed),
      time: typeof r.time === 'string' ? r.time.trim().slice(0, 32) : '',
      location: typeof r.location === 'string' ? r.location.trim().slice(0, 120) : '',
      notes: typeof r.notes === 'string' ? r.notes.trim().slice(0, 800) : '',
      docUrl: sanitizeDocUrl(r.docUrl),
    });
  }
  out.sort((a, b) => (a.date < b.date ? 1 : a.date > b.date ? -1 : 0));
  return out;
}

export function computeSnapshotStats(records: SnapshotAmaliyahItem[]) {
  const byCategory: Record<string, number> = {};
  const daySet = new Set<string>();
  let completed = 0;
  let withPhoto = 0;

  for (const r of records) {
    if (r.completed) completed += 1;
    if (r.docUrl) withPhoto += 1;
    daySet.add(r.date);
    byCategory[r.category] = (byCategory[r.category] || 0) + 1;
  }

  return {
    total: records.length,
    completed,
    pending: records.length - completed,
    withPhoto,
    activeDays: daySet.size,
    byCategory,
  };
}

export function maskEmailHint(email: string): string {
  const clean = String(email || '').trim();
  const at = clean.indexOf('@');
  if (at <= 0) return '';
  const local = clean.slice(0, at);
  const domain = clean.slice(at);
  return `${local.slice(0, Math.min(2, local.length))}***${domain}`;
}
