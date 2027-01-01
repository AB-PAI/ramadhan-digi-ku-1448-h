import dotenv from 'dotenv';
dotenv.config();

import express from 'express';
import path from 'path';
import fs from 'fs';
import crypto from 'crypto';
import { fileURLToPath } from 'url';
import { createServer as createViteServer } from 'vite';
import { GoogleGenAI } from '@google/genai';
import {
  createParentStore,
  SAFE_UID_RE,
  LINK_ID_RE,
  CODE_ID_RE,
  CODE_TTL_MS,
  MAX_ACTIVE_CODES_PER_STUDENT,
  normalizeLinkingCode,
  generateRawLinkingCode,
  hashLinkingCode,
  safeCompareHex,
  isRateLimitedForCodeRedeem,
  recordFailedCodeRedeem,
  clearFailedCodeRedeem,
  sanitizeRelationship,
  sanitizeSnapshotRecords,
  computeSnapshotStats,
  maskEmailHint,
  type ParentLinkRecord,
  type ParentLinkingCodeRecord,
} from './server/parentMonitoring.ts';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const PORT = Number(process.env.PORT) || 3000;
const app = express();
const defaultJsonParser = express.json({ limit: '2mb' });
app.use((req, res, next) => {
  if (req.path === '/api/amaliyah-photos' && req.method === 'POST') {
    next();
    return;
  }
  defaultJsonParser(req, res, next);
});

// Load public Firebase project identifiers (no secret keys)
const firebaseCfgPath = path.join(__dirname, 'firebase-applet-config.json');
const firebaseCfg = JSON.parse(fs.readFileSync(firebaseCfgPath, 'utf-8')) as {
  projectId: string;
  firestoreDatabaseId: string;
  apiKey: string;
};
const SUPER_ADMIN_EMAIL = 'abpai74@gmail.com';
const PHOTOS_DIR = path.resolve(__dirname, 'data', 'amaliyah_photos');
const parentStore = createParentStore(path.resolve(__dirname, 'data', 'parent_monitoring'));
const MAX_PHOTO_BYTES = 2 * 1024 * 1024; // 2 MB decoded binary max
const PHOTO_ID_RE = /^am_[a-f0-9]{24}$/;

interface VerifiedToken {
  uid: string;
  email: string;
  emailVerified: boolean;
}

interface ServerUserProfile {
  displayName: string;
  role: string;
  schoolId: string;
  schoolName: string;
  className: string;
  isSchoolManager: boolean;
}

interface PhotoMeta {
  photoId: string;
  ownerId: string;
  ownerEmail: string;
  schoolId: string;
  className: string;
  mimeType: 'image/jpeg' | 'image/png';
  ext: '.jpg' | '.png';
  sizeBytes: number;
  createdAt: string;
}

const googleCertsCache: { certs: Record<string, string>; expiresAt: number } = {
  certs: {},
  expiresAt: 0,
};

async function getGoogleCerts(): Promise<Record<string, string>> {
  if (Date.now() < googleCertsCache.expiresAt && Object.keys(googleCertsCache.certs).length > 0) {
    return googleCertsCache.certs;
  }
  const res = await fetch(
    'https://www.googleapis.com/robot/v1/metadata/x509/securetoken@system.gserviceaccount.com',
    { signal: AbortSignal.timeout(8000) }
  );
  if (!res.ok) {
    throw new Error(`Gagal memuat sertifikat verifikasi Firebase (${res.status})`);
  }
  const certs = (await res.json()) as Record<string, string>;
  const cc = res.headers.get('cache-control') || '';
  const maxAgeMatch = cc.match(/max-age=(\d+)/i);
  const ttlMs = maxAgeMatch ? Number(maxAgeMatch[1]) * 1000 : 3600 * 1000;
  googleCertsCache.certs = certs;
  googleCertsCache.expiresAt = Date.now() + Math.min(Math.max(ttlMs, 60_000), 6 * 3600_000);
  return certs;
}

function decodeBase64Url(str: string): Buffer {
  const padded = str.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((str.length + 3) % 4);
  return Buffer.from(padded, 'base64');
}

async function verifyFirebaseBearerToken(authHeader?: string): Promise<VerifiedToken | null> {
  if (!authHeader || !authHeader.startsWith('Bearer ')) return null;
  const token = authHeader.slice(7).trim();
  const parts = token.split('.');
  if (parts.length !== 3) return null;

  try {
    const header = JSON.parse(decodeBase64Url(parts[0]).toString('utf8')) as {
      alg?: string;
      kid?: string;
    };
    const payload = JSON.parse(decodeBase64Url(parts[1]).toString('utf8')) as {
      aud?: string;
      iss?: string;
      sub?: string;
      exp?: number;
      iat?: number;
      email?: string;
      email_verified?: boolean;
    };
    if (header.alg !== 'RS256' || !header.kid) return null;
    const expectedIss = `https://securetoken.google.com/${firebaseCfg.projectId}`;
    const nowSec = Math.floor(Date.now() / 1000);
    if (
      payload.aud !== firebaseCfg.projectId ||
      payload.iss !== expectedIss ||
      typeof payload.sub !== 'string' ||
      !payload.sub ||
      payload.sub.length > 128 ||
      typeof payload.exp !== 'number' ||
      payload.exp < nowSec - 30 ||
      typeof payload.iat !== 'number' ||
      payload.iat > nowSec + 300
    ) {
      return null;
    }

    const certs = await getGoogleCerts();
    const cert = certs[header.kid];
    if (!cert) return null;

    const verifier = crypto.createVerify('RSA-SHA256');
    verifier.update(`${parts[0]}.${parts[1]}`);
    verifier.end();
    const signatureOk = verifier.verify(cert, decodeBase64Url(parts[2]));
    if (!signatureOk) return null;

    return {
      uid: payload.sub,
      email: typeof payload.email === 'string' ? payload.email : '',
      emailVerified: payload.email_verified === true,
    };
  } catch {
    return null;
  }
}

async function fetchUserProfileFromFirestore(
  uid: string,
  bearerToken: string
): Promise<ServerUserProfile> {
  const url = `https://firestore.googleapis.com/v1/projects/${firebaseCfg.projectId}/databases/${firebaseCfg.firestoreDatabaseId}/documents/users/${encodeURIComponent(uid)}?key=${firebaseCfg.apiKey}`;
  const res = await fetch(url, {
    headers: { Authorization: `Bearer ${bearerToken}` },
    signal: AbortSignal.timeout(8000),
  });
  if (!res.ok) {
    return { displayName: '', role: 'murid', schoolId: '', schoolName: '', className: '', isSchoolManager: false };
  }
  const doc = (await res.json()) as {
    fields?: Record<string, { stringValue?: string; booleanValue?: boolean }>;
  };
  const f = doc.fields || {};
  return {
    displayName: f.displayName?.stringValue || '',
    role: f.role?.stringValue || 'murid',
    schoolId: f.schoolId?.stringValue || '',
    schoolName: f.schoolName?.stringValue || '',
    className: f.className?.stringValue || '',
    isSchoolManager: f.isSchoolManager?.booleanValue === true,
  };
}

async function fetchUserProfileDocStrict(
  uid: string,
  bearerToken: string
): Promise<ServerUserProfile | null> {
  if (!SAFE_UID_RE.test(uid)) return null;
  const url = `https://firestore.googleapis.com/v1/projects/${firebaseCfg.projectId}/databases/${firebaseCfg.firestoreDatabaseId}/documents/users/${encodeURIComponent(uid)}?key=${firebaseCfg.apiKey}`;
  const res = await fetch(url, {
    headers: { Authorization: `Bearer ${bearerToken}` },
    signal: AbortSignal.timeout(8000),
  });
  if (!res.ok) return null;
  const doc = (await res.json()) as {
    fields?: Record<string, { stringValue?: string; booleanValue?: boolean }>;
  };
  const f = doc.fields || {};
  return {
    displayName: f.displayName?.stringValue || '',
    role: f.role?.stringValue || 'murid',
    schoolId: f.schoolId?.stringValue || '',
    schoolName: f.schoolName?.stringValue || '',
    className: f.className?.stringValue || '',
    isSchoolManager: f.isSchoolManager?.booleanValue === true,
  };
}

async function fetchSchoolByJoinCodeFromFirestore(
  rawJoinCode: string,
  bearerToken: string
): Promise<{ schoolId: string; schoolName: string; joinCode: string } | null> {
  const code = String(rawJoinCode || '').trim().toUpperCase();
  if (!/^[A-Z0-9_-]{4,24}$/.test(code)) return null;
  const runQueryUrl = `https://firestore.googleapis.com/v1/projects/${firebaseCfg.projectId}/databases/${firebaseCfg.firestoreDatabaseId}/documents:runQuery?key=${firebaseCfg.apiKey}`;
  const res = await fetch(runQueryUrl, {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${bearerToken}`,
      'Content-Type': 'application/json',
    },
    body: JSON.stringify({
      structuredQuery: {
        from: [{ collectionId: 'schools' }],
        where: {
          fieldFilter: {
            field: { fieldPath: 'joinCode' },
            op: 'EQUAL',
            value: { stringValue: code },
          },
        },
        limit: 1,
      },
    }),
    signal: AbortSignal.timeout(8000),
  });
  if (!res.ok) return null;
  const rows = (await res.json()) as Array<{
    document?: { name?: string; fields?: Record<string, { stringValue?: string }> };
  }>;
  const doc = rows.find((r) => r.document?.name)?.document;
  if (!doc?.name) return null;
  const schoolId = doc.name.split('/').pop() || '';
  if (!SAFE_UID_RE.test(schoolId)) return null;
  return {
    schoolId,
    schoolName: doc.fields?.name?.stringValue || '',
    joinCode: doc.fields?.joinCode?.stringValue || code,
  };
}

function isCallerSuperAdmin(caller: VerifiedToken, profile: ServerUserProfile): boolean {
  return (
    caller.emailVerified &&
    (caller.email.toLowerCase() === SUPER_ADMIN_EMAIL || profile.role === 'super_admin')
  );
}

function isCallerSchoolAdminOrManager(
  caller: VerifiedToken,
  profile: ServerUserProfile,
  schoolId: string
): boolean {
  if (isCallerSuperAdmin(caller, profile)) return true;
  if (!caller.emailVerified || !schoolId || !profile.schoolId || profile.schoolId !== schoolId) {
    return false;
  }
  if (profile.role === 'admin_sekolah') return true;
  if (
    profile.role === 'guru' &&
    (profile.isSchoolManager || profile.className === 'Pengelola Sistem')
  ) {
    return true;
  }
  return false;
}

function isStaffRole(caller: VerifiedToken, profile: ServerUserProfile): boolean {
  return (
    caller.email.toLowerCase() === SUPER_ADMIN_EMAIL ||
    profile.role === 'super_admin' ||
    profile.role === 'admin_sekolah' ||
    profile.role === 'guru'
  );
}

function isAuthorizedToViewPhoto(
  caller: VerifiedToken,
  profile: ServerUserProfile,
  meta: PhotoMeta
): boolean {
  if (caller.uid === meta.ownerId) return true;
  if (!caller.emailVerified) return false;
  if (isCallerSuperAdmin(caller, profile)) return true;
  // Verified parent/guardian: strictly read-only for linked child's photos
  if (parentStore.isVerifiedParentOfStudent(caller.uid, meta.ownerId)) {
    return true;
  }
  if (!meta.schoolId || !profile.schoolId || profile.schoolId !== meta.schoolId) {
    return false;
  }
  if (profile.role === 'admin_sekolah') return true;
  if (profile.role === 'guru') {
    if (profile.isSchoolManager || profile.className === 'Pengelola Sistem') return true;
    return Boolean(profile.className) && profile.className === meta.className;
  }
  return false;
}

function detectImageMagic(buf: Buffer): { mime: 'image/jpeg' | 'image/png'; ext: '.jpg' | '.png' } | null {
  if (buf.length >= 3 && buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff) {
    return { mime: 'image/jpeg', ext: '.jpg' };
  }
  if (
    buf.length >= 8 &&
    buf[0] === 0x89 &&
    buf[1] === 0x50 &&
    buf[2] === 0x4e &&
    buf[3] === 0x47 &&
    buf[4] === 0x0d &&
    buf[5] === 0x0a &&
    buf[6] === 0x1a &&
    buf[7] === 0x0a
  ) {
    return { mime: 'image/png', ext: '.png' };
  }
  return null;
}

function resolvePhotoFilePath(filename: string): string | null {
  const resolved = path.resolve(PHOTOS_DIR, filename);
  if (!resolved.startsWith(PHOTOS_DIR + path.sep)) return null;
  return resolved;
}

// Shared Gemini client (server-side only)
function getGeminiClient(): GoogleGenAI | null {
  const apiKey = process.env.GEMINI_API_KEY;
  if (!apiKey) return null;
  return new GoogleGenAI({
    apiKey,
    httpOptions: { headers: { 'User-Agent': 'aistudio-build' } },
  });
}

// Simple in-memory caches for Quran & Prayer APIs
const surahListCache: { data: unknown | null; ts: number } = { data: null, ts: 0 };
const surahDetailCache = new Map<number, { data: unknown; ts: number }>();
const tafsirCache = new Map<number, { data: unknown; ts: number }>();
const prayerCache = new Map<string, { data: unknown; ts: number }>();

const CACHE_TTL_QURAN = 1000 * 60 * 60 * 12; // 12 hours
const CACHE_TTL_PRAYER = 1000 * 60 * 30; // 30 minutes
const CACHE_TTL_REGIONS = 1000 * 60 * 60 * 24; // 24 hours
const CACHE_TTL_GEOCODE = 1000 * 60 * 60 * 24; // 24 hours
const CACHE_TTL_REVERSE_GEO = 1000 * 60 * 30; // 30 minutes

interface RegionItem {
  code: string;
  name: string;
}

const regionProvincesCache: { data: { source: string; items: RegionItem[] } | null; ts: number } = {
  data: null,
  ts: 0,
};
const regionRegenciesCache = new Map<string, { data: { source: string; items: RegionItem[] }; ts: number }>();
const regionDistrictsCache = new Map<string, { data: { source: string; items: RegionItem[] }; ts: number }>();
const geocodeCache = new Map<string, { data: unknown; ts: number }>();
const reverseGeocodeCache = new Map<string, { data: unknown; ts: number }>();

const PROV_CODE_RE = /^\d{2}$/;
const REGENCY_CODE_RE = /^\d{2}\.\d{2}$/;

function toTitleCaseRegion(raw: string): string {
  return raw
    .trim()
    .replace(/\s+/g, ' ')
    .toLowerCase()
    .replace(/\b([a-z])/g, (m) => m.toUpperCase())
    .replace(/\bDki\b/g, 'DKI')
    .replace(/\bDi\b/g, 'DI')
    .replace(/\bNtt\b/g, 'NTT')
    .replace(/\bNtb\b/g, 'NTB')
    .replace(/\bAdm\.\b/g, 'Administrasi');
}

function formatEmsifaCode(rawId: string, level: 'province' | 'regency' | 'district'): string {
  const digits = String(rawId || '').replace(/\D/g, '');
  if (level === 'province') return digits.slice(0, 2);
  if (level === 'regency' && digits.length >= 4) return `${digits.slice(0, 2)}.${digits.slice(2, 4)}`;
  if (level === 'district' && digits.length >= 6) {
    return `${digits.slice(0, 2)}.${digits.slice(2, 4)}.${digits.slice(4, 6)}`;
  }
  return digits;
}

function parseWilayahItems(payload: unknown): RegionItem[] {
  const rows = (payload as { data?: unknown })?.data;
  if (!Array.isArray(rows)) return [];
  const out: RegionItem[] = [];
  for (const row of rows) {
    const code = typeof (row as { code?: unknown })?.code === 'string' ? (row as { code: string }).code.trim() : '';
    const name = typeof (row as { name?: unknown })?.name === 'string' ? (row as { name: string }).name.trim().replace(/\s+/g, ' ') : '';
    if (code && name) out.push({ code, name });
  }
  return out;
}

function parseEmsifaItems(payload: unknown, level: 'province' | 'regency' | 'district'): RegionItem[] {
  if (!Array.isArray(payload)) return [];
  const out: RegionItem[] = [];
  for (const row of payload) {
    const rawId = typeof (row as { id?: unknown })?.id === 'string' ? (row as { id: string }).id.trim() : '';
    const rawName = typeof (row as { name?: unknown })?.name === 'string' ? (row as { name: string }).name.trim() : '';
    if (rawId && rawName) {
      out.push({
        code: formatEmsifaCode(rawId, level),
        name: toTitleCaseRegion(rawName),
      });
    }
  }
  return out;
}

function setBoundedCache<T>(map: Map<string, T>, key: string, value: T, maxEntries = 500): void {
  if (map.size >= maxEntries) {
    const oldestKey = map.keys().next().value;
    if (oldestKey !== undefined) map.delete(oldestKey);
  }
  map.set(key, value);
}

const AI_KU_MODE_PROMPTS: Record<string, string> = {
  qa_pai:
    'Mode: Tanya Jawab Keislaman & Pembelajaran PAI. Jawab pertanyaan seputar Islam, fiqih ibadah Ramadhan, akidah, akhlak, dan sejarah peradaban Islam dengan bahasa Indonesia yang jelas, ramah untuk pelajar maupun guru, berlandaskan Al-Qur\'an, hadits sahih, dan rujukan ulama muktabar (seperti Kemenag RI). Hindari fatwa keras yang memecah belah; sajikan perbedaan pendapat ulama dengan arif bila relevan.',
  amaliyah_refleksi:
    'Mode: Asisten Amaliyah & Refleksi Ibadah. Bantu pengguna merencanakan target ibadah Ramadhan (shalat wajib, tarawih, dhuha, puasa, tadarus, ZISWAF, doa), memberikan muhasabah/refleksi harian yang menyentuh hati, praktis, dan realistis untuk lingkungan sekolah dan rumah.',
  materi_pesantren:
    'Mode: Pembuatan Materi Pesantren Ramadhan. Susun rancangan materi/modul Pesantren Ramadhan yang terstruktur: Judul, Tujuan Pembelajaran, Dalil Utama (Arab & terjemahan singkat bila yakin benar), Pokok Pembahasan, Aktivitas/Ice Breaking Islami, Pesan Penutup, dan Estimasi Waktu.',
  kuis_evaluasi:
    'Mode: Pembuatan Kuis & Soal Evaluasi. Buatkan soal pilihan ganda atau uraian Pendidikan Agama Islam / Ramadhan lengkap dengan pilihan jawaban (A–D), kunci jawaban, dan pembahasan singkat yang jelas. Pastikan tingkat kesulitan sesuai permintaan pengguna (SD/SMP/SMA/SMK).',
  ringkasan_literasi:
    'Mode: Ringkasan Literasi Ramadhan. Rangkum teks, kisah inspiratif, atau topik Islami menjadi poin-poin inti, nilai keteladanan, hikmah praktis bagi pelajar, dan 1 pertanyaan refleksi.',
  asisten_guru:
    'Mode: Asisten Guru PAI. Bantu guru merancang modul ajar/RPP Ramadhan, rubrik penilaian amaliyah, jadwal pembinaan akhlak, umpan balik konstruktif untuk murid, dan strategi pembelajaran aktif bernuansa Islami.',
  quran_tafsir:
    'Mode: Bantuan Memahami Al-Qur\'an & Tafsir. Bantu menjelaskan makna ayat atau surah Al-Qur\'an dengan rujukan yang jelas (nama surah, nomor ayat, serta rujukan Tafsir Kemenag RI / Tafsir Al-Jalalayn / Ibnu Katsir secara jujur dan akurat). Jika tidak yakin nomor ayat persis, nyatakan dengan hati-hati dan sarankan verifikasi di menu Al-Qur\'an Digital.',
  ide_kreativitas:
    'Mode: Ide Kegiatan & Kreativitas Ramadhan. Berikan ide program kreatif sekolah, lomba Islami, konten dakwah digital, aksi sosial ZISWAF/berbagi takjil, dan kegiatan buka bersama yang edukatif, inklusif, dan mudah diterapkan.',
};

app.get('/api/health', (_req, res) => {
  res.json({ ok: true, service: 'ramadhan-digiku-1448h' });
});

// Amaliyah student activity photo upload (authenticated, magic-byte checked, private storage)
app.post('/api/amaliyah-photos', express.json({ limit: '4mb' }), async (req, res) => {
  try {
    const authHeader = req.headers.authorization;
    const caller = await verifyFirebaseBearerToken(authHeader);
    if (!caller) {
      res.status(401).json({ error: 'Silakan masuk dengan akun Google sekolah terlebih dahulu.' });
      return;
    }
    if (!caller.emailVerified) {
      res.status(403).json({ error: 'Email akun Google harus terverifikasi untuk mengunggah foto.' });
      return;
    }

    const rawMime = typeof req.body?.mimeType === 'string' ? req.body.mimeType.trim().toLowerCase() : '';
    const rawBase64 = typeof req.body?.dataBase64 === 'string' ? req.body.dataBase64.trim() : '';
    if (rawMime !== 'image/jpeg' && rawMime !== 'image/png') {
      res.status(400).json({ error: 'Format foto tidak didukung. Gunakan JPG, JPEG, atau PNG.' });
      return;
    }
    if (!rawBase64) {
      res.status(400).json({ error: 'Berkas foto kosong.' });
      return;
    }

    const cleanedBase64 = rawBase64.replace(/^data:image\/(jpeg|jpg|png);base64,/i, '');
    if (!/^[A-Za-z0-9+/=]+$/.test(cleanedBase64)) {
      res.status(400).json({ error: 'Format data foto tidak valid.' });
      return;
    }

    const buf = Buffer.from(cleanedBase64, 'base64');
    if (buf.length === 0) {
      res.status(400).json({ error: 'Berkas foto tidak valid.' });
      return;
    }
    if (buf.length > MAX_PHOTO_BYTES) {
      res.status(413).json({ error: 'Ukuran foto setelah kompresi melebihi batas 2 MB.' });
      return;
    }

    const detected = detectImageMagic(buf);
    if (!detected) {
      res.status(400).json({ error: 'Isi berkas bukan gambar JPG atau PNG yang sah.' });
      return;
    }

    const bearerToken = (authHeader || '').slice(7).trim();
    const profile = await fetchUserProfileFromFirestore(caller.uid, bearerToken);

    const photoId = `am_${crypto.randomBytes(12).toString('hex')}`;
    const imgPath = resolvePhotoFilePath(`${photoId}${detected.ext}`);
    const metaPath = resolvePhotoFilePath(`${photoId}.meta.json`);
    if (!imgPath || !metaPath) {
      res.status(500).json({ error: 'Gagal menyiapkan lokasi penyimpanan foto.' });
      return;
    }

    fs.mkdirSync(PHOTOS_DIR, { recursive: true });
    const meta: PhotoMeta = {
      photoId,
      ownerId: caller.uid,
      ownerEmail: caller.email,
      schoolId: profile.schoolId.slice(0, 128),
      className: profile.className.slice(0, 60),
      mimeType: detected.mime,
      ext: detected.ext,
      sizeBytes: buf.length,
      createdAt: new Date().toISOString(),
    };
    fs.writeFileSync(imgPath, buf, { mode: 0o600 });
    fs.writeFileSync(metaPath, JSON.stringify(meta), { mode: 0o600 });

    res.status(201).json({
      photoId,
      url: `/api/amaliyah-photos/${photoId}`,
      mimeType: detected.mime,
      sizeBytes: buf.length,
    });
  } catch (err) {
    console.error('Upload amaliyah photo failed:', err);
    res.status(500).json({ error: 'Terjadi gangguan saat menyimpan foto bukti kegiatan.' });
  }
});

// Serve protected Amaliyah photo strictly to authorized roles
app.get('/api/amaliyah-photos/:photoId', async (req, res) => {
  const photoId = String(req.params.photoId || '').trim();
  if (!PHOTO_ID_RE.test(photoId)) {
    res.status(400).json({ error: 'ID foto tidak valid.' });
    return;
  }

  const authHeader = req.headers.authorization;
  const caller = await verifyFirebaseBearerToken(authHeader);
  if (!caller) {
    res.status(401).json({ error: 'Akses foto memerlukan login akun sekolah yang valid.' });
    return;
  }

  const metaPath = resolvePhotoFilePath(`${photoId}.meta.json`);
  if (!metaPath || !fs.existsSync(metaPath)) {
    res.status(404).json({ error: 'Foto bukti kegiatan tidak ditemukan.' });
    return;
  }

  try {
    const meta = JSON.parse(fs.readFileSync(metaPath, 'utf8')) as PhotoMeta;
    const bearerToken = (authHeader || '').slice(7).trim();
    const profile = await fetchUserProfileFromFirestore(caller.uid, bearerToken);

    if (!isAuthorizedToViewPhoto(caller, profile, meta)) {
      res.status(403).json({ error: 'Anda tidak memiliki hak akses untuk melihat foto ini.' });
      return;
    }

    const imgPath = resolvePhotoFilePath(`${photoId}${meta.ext}`);
    if (!imgPath || !fs.existsSync(imgPath)) {
      res.status(404).json({ error: 'Berkas foto tidak ditemukan.' });
      return;
    }

    res.setHeader('Content-Type', meta.mimeType);
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Content-Disposition', 'inline');
    res.setHeader('Cache-Control', 'private, max-age=300');
    res.sendFile(imgPath);
  } catch (err) {
    console.error('Serve amaliyah photo failed:', err);
    res.status(500).json({ error: 'Gagal membaca foto bukti kegiatan.' });
  }
});

// Delete protected Amaliyah photo (owner student or Super Admin only)
app.delete('/api/amaliyah-photos/:photoId', async (req, res) => {
  const photoId = String(req.params.photoId || '').trim();
  if (!PHOTO_ID_RE.test(photoId)) {
    res.status(400).json({ error: 'ID foto tidak valid.' });
    return;
  }

  const authHeader = req.headers.authorization;
  const caller = await verifyFirebaseBearerToken(authHeader);
  if (!caller) {
    res.status(401).json({ error: 'Login diperlukan untuk menghapus foto.' });
    return;
  }

  const metaPath = resolvePhotoFilePath(`${photoId}.meta.json`);
  if (!metaPath || !fs.existsSync(metaPath)) {
    res.status(404).json({ error: 'Foto tidak ditemukan.' });
    return;
  }

  try {
    const meta = JSON.parse(fs.readFileSync(metaPath, 'utf8')) as PhotoMeta;
    const bearerToken = (authHeader || '').slice(7).trim();
    const profile = await fetchUserProfileFromFirestore(caller.uid, bearerToken);
    const isSuper =
      caller.emailVerified &&
      (caller.email.toLowerCase() === SUPER_ADMIN_EMAIL || profile.role === 'super_admin');

    if (caller.uid !== meta.ownerId && !isSuper) {
      res.status(403).json({ error: 'Hanya pemilik laporan atau Super Admin yang dapat menghapus foto.' });
      return;
    }

    const imgPath = resolvePhotoFilePath(`${photoId}${meta.ext}`);
    if (imgPath && fs.existsSync(imgPath)) fs.unlinkSync(imgPath);
    fs.unlinkSync(metaPath);
    res.json({ ok: true, photoId });
  } catch (err) {
    console.error('Delete amaliyah photo failed:', err);
    res.status(500).json({ error: 'Gagal menghapus berkas foto.' });
  }
});

// ============================================================================
// Parent / Guardian Monitoring Endpoints (Tahap 4) — strictly server-enforced
// ============================================================================

app.get('/api/parent/me', async (req, res) => {
  const authHeader = req.headers.authorization;
  const caller = await verifyFirebaseBearerToken(authHeader);
  if (!caller) {
    res.status(401).json({ error: 'Silakan masuk dengan akun Google terlebih dahulu.' });
    return;
  }
  const bearerToken = (authHeader || '').slice(7).trim();
  const profile = await fetchUserProfileFromFirestore(caller.uid, bearerToken);
  const accounts = parentStore.getAccounts();
  const account = accounts[caller.uid] || null;
  const links = parentStore
    .getLinks()
    .filter((l) => l.parentUid === caller.uid && l.status !== 'revoked')
    .sort((a, b) => (a.createdAt < b.createdAt ? 1 : -1));

  res.json({
    isParent: Boolean(account),
    staffRoleBlocked: isStaffRole(caller, profile),
    account,
    links: links.map((l) => ({
      linkId: l.linkId,
      parentUid: l.parentUid,
      relationship: l.relationship,
      studentUid: l.status === 'verified' ? l.studentUid : '',
      studentIdentifier: l.studentIdentifier,
      studentName: l.studentName,
      schoolId: l.schoolId,
      schoolName: l.schoolName,
      className: l.status === 'verified' ? l.className : '',
      status: l.status,
      verificationMethod: l.verificationMethod,
      allowPdfDownload: l.allowPdfDownload,
      createdAt: l.createdAt,
      verifiedAt: l.verifiedAt || null,
      note: l.note || '',
    })),
  });
});

app.post('/api/parent/register', async (req, res) => {
  const authHeader = req.headers.authorization;
  const caller = await verifyFirebaseBearerToken(authHeader);
  if (!caller) {
    res.status(401).json({ error: 'Silakan masuk dengan akun Google terlebih dahulu.' });
    return;
  }
  if (!caller.emailVerified) {
    res.status(403).json({ error: 'Email akun Google harus terverifikasi untuk mendaftar sebagai Orang Tua/Wali.' });
    return;
  }
  const bearerToken = (authHeader || '').slice(7).trim();
  const profile = await fetchUserProfileFromFirestore(caller.uid, bearerToken);
  if (isStaffRole(caller, profile)) {
    res.status(403).json({
      error: 'Akun Guru PAI, Admin Sekolah, atau Super Admin tidak dapat diubah menjadi akun Orang Tua/Wali. Gunakan akun Google pribadi orang tua.',
    });
    return;
  }

  const displayNameInput =
    typeof req.body?.displayName === 'string' ? req.body.displayName.trim().slice(0, 100) : '';
  const now = new Date().toISOString();
  const accounts = parentStore.getAccounts();
  const existing = accounts[caller.uid];
  const record = {
    uid: caller.uid,
    email: caller.email,
    displayName: displayNameInput || existing?.displayName || profile.displayName || 'Orang Tua / Wali',
    registeredAt: existing?.registeredAt || now,
    updatedAt: now,
  };
  accounts[caller.uid] = record;
  parentStore.saveAccounts(accounts);

  res.status(existing ? 200 : 201).json({ ok: true, isParent: true, account: record });
});

app.get('/api/parent/my-linking-state', async (req, res) => {
  const authHeader = req.headers.authorization;
  const caller = await verifyFirebaseBearerToken(authHeader);
  if (!caller) {
    res.status(401).json({ error: 'Login diperlukan.' });
    return;
  }
  const nowMs = Date.now();
  const codes = parentStore
    .getCodes()
    .filter((c) => c.studentUid === caller.uid && !c.revokedAt && !c.usedAt && Date.parse(c.expiresAt) > nowMs)
    .map((c) => ({
      codeId: c.codeId,
      codeHint: c.codeHint,
      createdAt: c.createdAt,
      expiresAt: c.expiresAt,
    }));

  const linkedParents = parentStore
    .getLinks()
    .filter((l) => l.studentUid === caller.uid && l.status !== 'revoked')
    .map((l) => ({
      linkId: l.linkId,
      parentName: l.parentName,
      parentEmailHint: maskEmailHint(l.parentEmail),
      relationship: l.relationship,
      status: l.status,
      verificationMethod: l.verificationMethod,
      allowPdfDownload: l.allowPdfDownload,
      verifiedAt: l.verifiedAt || null,
      createdAt: l.createdAt,
    }));

  const snapshot = parentStore.getSnapshot(caller.uid);
  res.json({
    activeCodes: codes,
    linkedParents,
    snapshotUpdatedAt: snapshot?.updatedAt || null,
    snapshotCount: snapshot?.stats.total || 0,
  });
});

app.post('/api/parent/linking-codes', async (req, res) => {
  const authHeader = req.headers.authorization;
  const caller = await verifyFirebaseBearerToken(authHeader);
  if (!caller) {
    res.status(401).json({ error: 'Login diperlukan untuk membuat kode pengaitan.' });
    return;
  }
  if (!caller.emailVerified) {
    res.status(403).json({ error: 'Email akun Google harus terverifikasi.' });
    return;
  }
  const bearerToken = (authHeader || '').slice(7).trim();
  const callerProfile = await fetchUserProfileFromFirestore(caller.uid, bearerToken);

  const requestedStudentUid =
    typeof req.body?.studentUid === 'string' && req.body.studentUid.trim()
      ? req.body.studentUid.trim()
      : caller.uid;
  if (!SAFE_UID_RE.test(requestedStudentUid)) {
    res.status(400).json({ error: 'ID siswa tidak valid.' });
    return;
  }

  let targetProfile = callerProfile;
  if (requestedStudentUid !== caller.uid) {
    const fetched = await fetchUserProfileDocStrict(requestedStudentUid, bearerToken);
    if (!fetched) {
      res.status(404).json({ error: 'Profil siswa tidak ditemukan atau di luar hak akses Anda.' });
      return;
    }
    if (!isCallerSchoolAdminOrManager(caller, callerProfile, fetched.schoolId)) {
      res.status(403).json({ error: 'Hanya siswa pemilik, Admin Sekolah, atau Super Admin yang dapat membuat kode untuk siswa ini.' });
      return;
    }
    if (fetched.role !== 'murid') {
      res.status(400).json({ error: 'Kode pengaitan hanya dapat dibuat untuk akun Murid.' });
      return;
    }
    targetProfile = fetched;
  } else {
    if (isStaffRole(caller, callerProfile)) {
      res.status(400).json({ error: 'Kode pengaitan dibuat dari akun Murid atau oleh Admin Sekolah untuk murid tertentu.' });
      return;
    }
  }

  if (!targetProfile.schoolId) {
    res.status(400).json({ error: 'Akun murid harus terhubung ke sekolah terlebih dahulu sebelum membuat kode pengaitan.' });
    return;
  }

  const nowMs = Date.now();
  const allCodes = parentStore.getCodes();
  const activeCount = allCodes.filter(
    (c) =>
      c.studentUid === requestedStudentUid &&
      !c.revokedAt &&
      !c.usedAt &&
      Date.parse(c.expiresAt) > nowMs
  ).length;
  if (activeCount >= MAX_ACTIVE_CODES_PER_STUDENT) {
    res.status(429).json({
      error: `Maksimal ${MAX_ACTIVE_CODES_PER_STUDENT} kode pengaitan aktif per siswa. Hapus kode lama terlebih dahulu jika ingin membuat kode baru.`,
    });
    return;
  }

  const rawCode = generateRawLinkingCode();
  const normalized = normalizeLinkingCode(rawCode);
  const codeId = `pc_${crypto.randomBytes(10).toString('hex')}`;
  const entry: ParentLinkingCodeRecord = {
    codeId,
    codeHash: hashLinkingCode(normalized),
    codeHint: `****-${rawCode.slice(-4)}`,
    studentUid: requestedStudentUid,
    studentName: (targetProfile.displayName || 'Murid').slice(0, 100),
    schoolId: targetProfile.schoolId.slice(0, 128),
    schoolName: (targetProfile.schoolName || '').slice(0, 140),
    className: (targetProfile.className || 'Umum').slice(0, 60),
    createdByUid: caller.uid,
    createdAt: new Date(nowMs).toISOString(),
    expiresAt: new Date(nowMs + CODE_TTL_MS).toISOString(),
  };

  allCodes.push(entry);
  parentStore.saveCodes(allCodes);

  res.status(201).json({
    codeId,
    code: rawCode, // Returned once only; stored hashed on server
    codeHint: entry.codeHint,
    studentUid: entry.studentUid,
    studentName: entry.studentName,
    className: entry.className,
    expiresAt: entry.expiresAt,
  });
});

app.delete('/api/parent/linking-codes/:codeId', async (req, res) => {
  const codeId = String(req.params.codeId || '').trim();
  if (!CODE_ID_RE.test(codeId)) {
    res.status(400).json({ error: 'ID kode tidak valid.' });
    return;
  }
  const authHeader = req.headers.authorization;
  const caller = await verifyFirebaseBearerToken(authHeader);
  if (!caller) {
    res.status(401).json({ error: 'Login diperlukan.' });
    return;
  }
  const bearerToken = (authHeader || '').slice(7).trim();
  const callerProfile = await fetchUserProfileFromFirestore(caller.uid, bearerToken);

  const codes = parentStore.getCodes();
  const idx = codes.findIndex((c) => c.codeId === codeId);
  if (idx === -1) {
    res.status(404).json({ error: 'Kode pengaitan tidak ditemukan.' });
    return;
  }
  const code = codes[idx];
  if (
    caller.uid !== code.studentUid &&
    !isCallerSchoolAdminOrManager(caller, callerProfile, code.schoolId)
  ) {
    res.status(403).json({ error: 'Tidak berhak mencabut kode pengaitan ini.' });
    return;
  }
  codes[idx] = { ...code, revokedAt: new Date().toISOString() };
  parentStore.saveCodes(codes);
  res.json({ ok: true, codeId });
});

app.post('/api/parent/links/redeem-code', async (req, res) => {
  const authHeader = req.headers.authorization;
  const caller = await verifyFirebaseBearerToken(authHeader);
  if (!caller) {
    res.status(401).json({ error: 'Silakan masuk dengan akun Google terlebih dahulu.' });
    return;
  }
  if (!caller.emailVerified) {
    res.status(403).json({ error: 'Email akun Google harus terverifikasi.' });
    return;
  }
  const accounts = parentStore.getAccounts();
  const parentAcc = accounts[caller.uid];
  if (!parentAcc) {
    res.status(403).json({ error: 'Aktifkan akun Orang Tua/Wali terlebih dahulu sebelum menautkan anak.' });
    return;
  }

  if (isRateLimitedForCodeRedeem(caller.uid)) {
    res.status(429).json({
      error: 'Terlalu banyak percobaan kode gagal. Tunggu 15 menit lalu coba kembali.',
    });
    return;
  }

  const normalized = normalizeLinkingCode(typeof req.body?.code === 'string' ? req.body.code : '');
  if (normalized.length !== 8) {
    recordFailedCodeRedeem(caller.uid);
    res.status(400).json({ error: 'Format kode pengaitan harus 8 karakter huruf/angka.' });
    return;
  }

  const candidateHash = hashLinkingCode(normalized);
  const nowMs = Date.now();
  const codes = parentStore.getCodes();
  const matchIdx = codes.findIndex(
    (c) =>
      !c.revokedAt &&
      !c.usedAt &&
      Date.parse(c.expiresAt) > nowMs &&
      safeCompareHex(c.codeHash, candidateHash)
  );

  if (matchIdx === -1) {
    recordFailedCodeRedeem(caller.uid);
    res.status(404).json({ error: 'Kode pengaitan tidak ditemukan, sudah digunakan, atau telah kedaluwarsa.' });
    return;
  }

  const matched = codes[matchIdx];
  if (matched.studentUid === caller.uid) {
    res.status(400).json({ error: 'Akun orang tua tidak dapat dikaitkan ke akun sendiri.' });
    return;
  }

  clearFailedCodeRedeem(caller.uid);
  const links = parentStore.getLinks();
  const alreadyLinked = links.find(
    (l) =>
      l.parentUid === caller.uid &&
      l.studentUid === matched.studentUid &&
      l.status === 'verified'
  );
  if (alreadyLinked) {
    res.status(409).json({ error: 'Akun anak tersebut sudah terhubung dan terverifikasi pada akun Anda.' });
    return;
  }

  const nowIso = new Date(nowMs).toISOString();
  codes[matchIdx] = { ...matched, usedAt: nowIso, usedByParentUid: caller.uid };
  parentStore.saveCodes(codes);

  const link: ParentLinkRecord = {
    linkId: `pl_${crypto.randomBytes(12).toString('hex')}`,
    parentUid: caller.uid,
    parentEmail: caller.email,
    parentName: parentAcc.displayName,
    relationship: sanitizeRelationship(req.body?.relationship),
    studentUid: matched.studentUid,
    studentIdentifier: matched.codeHint,
    studentName: matched.studentName,
    schoolId: matched.schoolId,
    schoolName: matched.schoolName,
    className: matched.className,
    status: 'verified',
    verificationMethod: 'code',
    allowPdfDownload: true,
    createdAt: nowIso,
    verifiedAt: nowIso,
    verifiedByUid: matched.createdByUid,
    verifiedByRole: 'kode_pengaitan',
  };

  links.push(link);
  parentStore.saveLinks(links);

  res.status(201).json({ ok: true, link });
});

app.post('/api/parent/links/request-approval', async (req, res) => {
  const authHeader = req.headers.authorization;
  const caller = await verifyFirebaseBearerToken(authHeader);
  if (!caller) {
    res.status(401).json({ error: 'Silakan masuk dengan akun Google terlebih dahulu.' });
    return;
  }
  if (!caller.emailVerified) {
    res.status(403).json({ error: 'Email akun Google harus terverifikasi.' });
    return;
  }
  const accounts = parentStore.getAccounts();
  const parentAcc = accounts[caller.uid];
  if (!parentAcc) {
    res.status(403).json({ error: 'Aktifkan akun Orang Tua/Wali terlebih dahulu.' });
    return;
  }

  const schoolJoinCode = typeof req.body?.schoolJoinCode === 'string' ? req.body.schoolJoinCode.trim() : '';
  const studentIdentifier =
    typeof req.body?.studentIdentifier === 'string' ? req.body.studentIdentifier.trim().slice(0, 160) : '';
  const studentNameHint =
    typeof req.body?.studentName === 'string' ? req.body.studentName.trim().slice(0, 100) : '';
  const classHint =
    typeof req.body?.className === 'string' ? req.body.className.trim().slice(0, 60) : '';
  const note = typeof req.body?.note === 'string' ? req.body.note.trim().slice(0, 240) : '';

  if (!schoolJoinCode || !studentIdentifier) {
    res.status(400).json({
      error: 'Kode gabung sekolah dan email akun Google / ID Siswa wajib diisi (tidak cukup hanya nama).',
    });
    return;
  }
  // Enforce identifier is email-like or UID-like (never plain name alone)
  const isEmailLike = /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(studentIdentifier);
  const isUidLike = SAFE_UID_RE.test(studentIdentifier) && studentIdentifier.length >= 8 && !/\s/.test(studentIdentifier);
  if (!isEmailLike && !isUidLike) {
    res.status(400).json({
      error: 'Identitas siswa harus berupa email akun Google siswa atau ID Siswa resmi (minimal 8 karakter tanpa spasi).',
    });
    return;
  }

  const bearerToken = (authHeader || '').slice(7).trim();
  const school = await fetchSchoolByJoinCodeFromFirestore(schoolJoinCode, bearerToken);
  if (!school) {
    res.status(404).json({ error: 'Kode gabung sekolah tidak ditemukan. Periksa kembali kode dari Admin Sekolah.' });
    return;
  }

  const links = parentStore.getLinks();
  const dup = links.find(
    (l) =>
      l.parentUid === caller.uid &&
      l.schoolId === school.schoolId &&
      l.studentIdentifier.toLowerCase() === studentIdentifier.toLowerCase() &&
      l.status !== 'revoked'
  );
  if (dup) {
    res.status(409).json({
      error: 'Permintaan pengaitan untuk identitas siswa tersebut sudah ada dan sedang menunggu / sudah disetujui.',
    });
    return;
  }

  const nowIso = new Date().toISOString();
  const link: ParentLinkRecord = {
    linkId: `pl_${crypto.randomBytes(12).toString('hex')}`,
    parentUid: caller.uid,
    parentEmail: caller.email,
    parentName: parentAcc.displayName,
    relationship: sanitizeRelationship(req.body?.relationship),
    studentUid: '',
    studentIdentifier,
    studentName: studentNameHint || 'Menunggu verifikasi admin',
    schoolId: school.schoolId,
    schoolName: school.schoolName,
    className: classHint,
    status: 'pending',
    verificationMethod: 'admin_approval',
    allowPdfDownload: true,
    createdAt: nowIso,
    note,
  };
  links.push(link);
  parentStore.saveLinks(links);

  res.status(201).json({
    ok: true,
    message: 'Permintaan dikirim. Akses data anak hanya terbuka setelah diverifikasi Admin Sekolah.',
    link: {
      linkId: link.linkId,
      schoolName: link.schoolName,
      studentName: link.studentName,
      studentIdentifier: link.studentIdentifier,
      status: link.status,
      relationship: link.relationship,
      createdAt: link.createdAt,
    },
  });
});

// STRICT READ-ONLY endpoint for verified parent to view ONLY their verified child's report
app.get('/api/parent/children/:studentUid/report', async (req, res) => {
  const studentUid = String(req.params.studentUid || '').trim();
  if (!SAFE_UID_RE.test(studentUid)) {
    res.status(400).json({ error: 'ID siswa tidak valid.' });
    return;
  }
  const authHeader = req.headers.authorization;
  const caller = await verifyFirebaseBearerToken(authHeader);
  if (!caller) {
    res.status(401).json({ error: 'Login diperlukan untuk melihat laporan anak.' });
    return;
  }
  if (!caller.emailVerified) {
    res.status(403).json({ error: 'Email akun Google harus terverifikasi.' });
    return;
  }

  const link = parentStore
    .getLinks()
    .find(
      (l) =>
        l.parentUid === caller.uid &&
        l.studentUid === studentUid &&
        l.status === 'verified'
    );

  if (!link) {
    res.status(403).json({
      error: 'Akses ditolak. Akun Anda belum terhubung dan terverifikasi untuk memantau siswa ini.',
    });
    return;
  }

  const snapshot = parentStore.getSnapshot(studentUid);
  res.json({
    readOnly: true,
    link: {
      linkId: link.linkId,
      relationship: link.relationship,
      verificationMethod: link.verificationMethod,
      allowPdfDownload: link.allowPdfDownload,
      verifiedAt: link.verifiedAt || null,
    },
    student: {
      studentUid,
      studentName: snapshot?.studentName || link.studentName,
      schoolId: snapshot?.schoolId || link.schoolId,
      schoolName: snapshot?.schoolName || link.schoolName,
      className: snapshot?.className || link.className,
    },
    syncedAt: snapshot?.updatedAt || null,
    stats: snapshot?.stats || {
      total: 0,
      completed: 0,
      pending: 0,
      withPhoto: 0,
      activeDays: 0,
      byCategory: {},
    },
    records: snapshot?.records || [],
  });
});

// Sync student's own read-only report snapshot (student owner OR school admin/manager/super admin)
app.post('/api/parent/sync-student-snapshot', async (req, res) => {
  const authHeader = req.headers.authorization;
  const caller = await verifyFirebaseBearerToken(authHeader);
  if (!caller) {
    res.status(401).json({ error: 'Login diperlukan untuk menyinkronkan laporan.' });
    return;
  }
  if (!caller.emailVerified) {
    res.status(403).json({ error: 'Email akun Google harus terverifikasi.' });
    return;
  }

  const targetStudentUid =
    typeof req.body?.studentUid === 'string' && req.body.studentUid.trim()
      ? req.body.studentUid.trim()
      : caller.uid;
  if (!SAFE_UID_RE.test(targetStudentUid)) {
    res.status(400).json({ error: 'ID siswa tidak valid.' });
    return;
  }

  const bearerToken = (authHeader || '').slice(7).trim();
  const callerProfile = await fetchUserProfileFromFirestore(caller.uid, bearerToken);
  let targetProfile = callerProfile;

  if (targetStudentUid !== caller.uid) {
    const fetched = await fetchUserProfileDocStrict(targetStudentUid, bearerToken);
    if (!fetched) {
      res.status(404).json({ error: 'Profil siswa tidak ditemukan.' });
      return;
    }
    if (!isCallerSchoolAdminOrManager(caller, callerProfile, fetched.schoolId)) {
      res.status(403).json({ error: 'Anda tidak berwenang menyinkronkan data siswa ini.' });
      return;
    }
    targetProfile = fetched;
  } else if (isStaffRole(caller, callerProfile)) {
    res.status(400).json({ error: 'Sinkronisasi snapshot orang tua hanya berlaku untuk data Murid.' });
    return;
  }

  const sanitizedRecords = sanitizeSnapshotRecords(req.body?.records);
  const stats = computeSnapshotStats(sanitizedRecords);
  const snapshot = {
    studentUid: targetStudentUid,
    studentName: (targetProfile.displayName || 'Murid').slice(0, 100),
    schoolId: (targetProfile.schoolId || '').slice(0, 128),
    schoolName: (targetProfile.schoolName || '').slice(0, 140),
    className: (targetProfile.className || 'Umum').slice(0, 60),
    updatedAt: new Date().toISOString(),
    records: sanitizedRecords,
    stats,
  };

  if (!parentStore.saveSnapshot(snapshot)) {
    res.status(500).json({ error: 'Gagal menyimpan ringkasan laporan untuk orang tua.' });
    return;
  }
  res.json({ ok: true, updatedAt: snapshot.updatedAt, stats });
});

// Admin Sekolah / Guru Pengelola / Super Admin: list parent links scoped to their school
app.get('/api/parent/admin/links', async (req, res) => {
  const authHeader = req.headers.authorization;
  const caller = await verifyFirebaseBearerToken(authHeader);
  if (!caller) {
    res.status(401).json({ error: 'Login diperlukan.' });
    return;
  }
  if (!caller.emailVerified) {
    res.status(403).json({ error: 'Email akun Google harus terverifikasi.' });
    return;
  }
  const bearerToken = (authHeader || '').slice(7).trim();
  const profile = await fetchUserProfileFromFirestore(caller.uid, bearerToken);
  const isSuper = isCallerSuperAdmin(caller, profile);
  const isSchoolAdmin = isCallerSchoolAdminOrManager(caller, profile, profile.schoolId);

  if (!isSuper && !isSchoolAdmin) {
    res.status(403).json({ error: 'Hanya Admin Sekolah, Guru Pengelola, atau Super Admin yang dapat mengelola tautan orang tua.' });
    return;
  }

  const links = parentStore
    .getLinks()
    .filter((l) => (isSuper ? true : l.schoolId === profile.schoolId))
    .sort((a, b) => (a.createdAt < b.createdAt ? 1 : -1));

  res.json({ links });
});

// Admin Sekolah / Guru Pengelola / Super Admin: approve, revoke, or toggle PDF download
app.patch('/api/parent/admin/links/:linkId', async (req, res) => {
  const linkId = String(req.params.linkId || '').trim();
  if (!LINK_ID_RE.test(linkId)) {
    res.status(400).json({ error: 'ID tautan tidak valid.' });
    return;
  }
  const authHeader = req.headers.authorization;
  const caller = await verifyFirebaseBearerToken(authHeader);
  if (!caller) {
    res.status(401).json({ error: 'Login diperlukan.' });
    return;
  }
  if (!caller.emailVerified) {
    res.status(403).json({ error: 'Email akun Google harus terverifikasi.' });
    return;
  }
  const bearerToken = (authHeader || '').slice(7).trim();
  const callerProfile = await fetchUserProfileFromFirestore(caller.uid, bearerToken);
  const links = parentStore.getLinks();
  const idx = links.findIndex((l) => l.linkId === linkId);
  if (idx === -1) {
    res.status(404).json({ error: 'Data tautan orang tua tidak ditemukan.' });
    return;
  }

  const current = links[idx];
  if (!isCallerSchoolAdminOrManager(caller, callerProfile, current.schoolId)) {
    res.status(403).json({ error: 'Anda tidak berwenang mengelola tautan untuk sekolah ini.' });
    return;
  }

  const action = typeof req.body?.action === 'string' ? req.body.action : '';
  const nowIso = new Date().toISOString();

  if (action === 'approve') {
    const studentUid = typeof req.body?.studentUid === 'string' ? req.body.studentUid.trim() : '';
    if (!SAFE_UID_RE.test(studentUid)) {
      res.status(400).json({ error: 'Pilih akun Murid yang valid sebelum menyetujui tautan.' });
      return;
    }
    const studentProfile = await fetchUserProfileDocStrict(studentUid, bearerToken);
    if (!studentProfile) {
      res.status(404).json({ error: 'Profil murid tidak ditemukan di database.' });
      return;
    }
    if (studentProfile.role !== 'murid') {
      res.status(400).json({ error: 'Tautan orang tua hanya dapat disetujui untuk akun Murid.' });
      return;
    }
    if (studentProfile.schoolId !== current.schoolId) {
      res.status(403).json({ error: 'Murid yang dipilih tidak berada di sekolah yang sama dengan permintaan ini.' });
      return;
    }
    const duplicate = links.find(
      (l, i) =>
        i !== idx &&
        l.parentUid === current.parentUid &&
        l.studentUid === studentUid &&
        l.status === 'verified'
    );
    if (duplicate) {
      res.status(409).json({ error: 'Orang tua ini sudah terhubung dengan murid tersebut.' });
      return;
    }
    links[idx] = {
      ...current,
      studentUid,
      studentName: studentProfile.displayName || current.studentName,
      className: studentProfile.className || current.className,
      schoolName: studentProfile.schoolName || current.schoolName,
      status: 'verified',
      verifiedAt: nowIso,
      verifiedByUid: caller.uid,
      verifiedByRole: isCallerSuperAdmin(caller, callerProfile) ? 'super_admin' : callerProfile.role,
      allowPdfDownload: typeof req.body?.allowPdfDownload === 'boolean' ? req.body.allowPdfDownload : current.allowPdfDownload,
    };
    parentStore.saveLinks(links);
    res.json({ ok: true, link: links[idx] });
    return;
  }

  if (action === 'revoke') {
    links[idx] = {
      ...current,
      status: 'revoked',
      revokedAt: nowIso,
      revokedByUid: caller.uid,
    };
    parentStore.saveLinks(links);
    res.json({ ok: true, link: links[idx] });
    return;
  }

  if (action === 'toggle_pdf') {
    links[idx] = {
      ...current,
      allowPdfDownload: Boolean(req.body?.allowPdfDownload),
    };
    parentStore.saveLinks(links);
    res.json({ ok: true, link: links[idx] });
    return;
  }

  res.status(400).json({ error: 'Aksi tidak dikenali.' });
});

// Revoke/disconnect a parent link (student owner, parent self-disconnect, school admin/manager, or super admin)
app.delete('/api/parent/links/:linkId', async (req, res) => {
  const linkId = String(req.params.linkId || '').trim();
  if (!LINK_ID_RE.test(linkId)) {
    res.status(400).json({ error: 'ID tautan tidak valid.' });
    return;
  }
  const authHeader = req.headers.authorization;
  const caller = await verifyFirebaseBearerToken(authHeader);
  if (!caller) {
    res.status(401).json({ error: 'Login diperlukan.' });
    return;
  }
  const bearerToken = (authHeader || '').slice(7).trim();
  const callerProfile = await fetchUserProfileFromFirestore(caller.uid, bearerToken);

  const links = parentStore.getLinks();
  const idx = links.findIndex((l) => l.linkId === linkId);
  if (idx === -1) {
    res.status(404).json({ error: 'Tautan tidak ditemukan.' });
    return;
  }
  const link = links[idx];
  const allowed =
    caller.uid === link.studentUid ||
    caller.uid === link.parentUid ||
    isCallerSchoolAdminOrManager(caller, callerProfile, link.schoolId);
  if (!allowed) {
    res.status(403).json({ error: 'Tidak memiliki izin memutus tautan ini.' });
    return;
  }

  links[idx] = {
    ...link,
    status: 'revoked',
    revokedAt: new Date().toISOString(),
    revokedByUid: caller.uid,
  };
  parentStore.saveLinks(links);
  res.json({ ok: true, linkId });
});

// AI-AB endpoint using Gemini Interactions API (gemini-helium)
app.post('/api/ai-ku', async (req, res) => {
  const ai = getGeminiClient();
  if (!ai) {
    res.status(503).json({
      error: 'GEMINI_API_KEY belum dikonfigurasi pada server.',
    });
    return;
  }

  const prompt = typeof req.body?.prompt === 'string' ? req.body.prompt.trim() : '';
  const mode = typeof req.body?.mode === 'string' ? req.body.mode : 'qa_pai';
  const context = typeof req.body?.context === 'string' ? req.body.context.slice(0, 1500) : '';
  const history = Array.isArray(req.body?.history) ? req.body.history.slice(-8) : [];

  if (!prompt || prompt.length > 4000) {
    res.status(400).json({ error: 'Pertanyaan harus diisi dan maksimal 4.000 karakter.' });
    return;
  }

  const modeInstruction = AI_KU_MODE_PROMPTS[mode] || AI_KU_MODE_PROMPTS.qa_pai;
  const systemInstruction = [
    'Anda adalah AI-AB (Asisten Inteligensi Artificial Ramadhan) di platform Ramadhan Digi-Ku 1448 H untuk sekolah-sekolah di Indonesia.',
    modeInstruction,
    'Gunakan Bahasa Indonesia yang santun, bersih, modern, mudah dipahami, dan terstruktur dengan rapi (gunakan subjudul singkat, poin-poin, atau penomoran yang enak dibaca). Jangan gunakan bahasa yang menggurui. Selalu utamakan rujukan yang sahih dan jelas.',
    context ? `Konteks pengguna saat ini: ${context}` : '',
  ]
    .filter(Boolean)
    .join('\n\n');

  const inputBlocks: Array<
    | { type: 'user_input'; content: Array<{ type: 'text'; text: string }> }
    | { type: 'model_output'; content: Array<{ type: 'text'; text: string }> }
  > = [];

  for (const item of history) {
    if (item && typeof item.text === 'string' && item.text.trim()) {
      const text = item.text.slice(0, 2000);
      if (item.role === 'user') {
        inputBlocks.push({ type: 'user_input', content: [{ type: 'text', text }] });
      } else if (item.role === 'assistant') {
        inputBlocks.push({ type: 'model_output', content: [{ type: 'text', text }] });
      }
    }
  }
  inputBlocks.push({ type: 'user_input', content: [{ type: 'text', text: prompt }] });

  try {
    const interaction = await ai.interactions.create({
      model: 'gemini-helium',
      input: inputBlocks.length > 1 ? inputBlocks : prompt,
      system_instruction: systemInstruction,
      store: false,
    });

    const text = interaction.output_text?.trim();
    if (!text) {
      res.status(502).json({ error: 'Asisten AI-AB tidak mengembalikan jawaban. Silakan coba lagi.' });
      return;
    }

    res.json({ reply: text, mode });
  } catch (err: unknown) {
    const message = err instanceof Error ? err.message : 'Terjadi kesalahan saat menghubungi layanan AI.';
    console.error('AI-AB error:', message);
    const status = message.includes('429') || message.includes('RESOURCE_EXHAUSTED')
      ? 429
      : message.includes('PERMISSION_DENIED') || message.includes('API_KEY_INVALID')
        ? 403
        : 500;
    res.status(status).json({ error: message });
  }
});

// Al-Quran: list of all 114 surahs
app.get('/api/quran/surahs', async (_req, res) => {
  try {
    if (surahListCache.data && Date.now() - surahListCache.ts < CACHE_TTL_QURAN) {
      res.json(surahListCache.data);
      return;
    }
    const response = await fetch('https://equran.id/api/v2/surat', {
      signal: AbortSignal.timeout(12000),
    });
    if (!response.ok) {
      throw new Error(`HTTP ${response.status}`);
    }
    const payload = await response.json();
    surahListCache.data = payload;
    surahListCache.ts = Date.now();
    res.json(payload);
  } catch (err) {
    console.error('Quran surahs fetch failed:', err);
    res.status(502).json({ error: 'Gagal memuat daftar surah dari server Al-Qur\'an.' });
  }
});

// Al-Quran: surah detail with ayat, Arabic, Latin, Indonesian translation & audio
app.get('/api/quran/surah/:nomor', async (req, res) => {
  const nomor = Number(req.params.nomor);
  if (!Number.isInteger(nomor) || nomor < 1 || nomor > 114) {
    res.status(400).json({ error: 'Nomor surah harus antara 1 sampai 114.' });
    return;
  }
  try {
    const cached = surahDetailCache.get(nomor);
    if (cached && Date.now() - cached.ts < CACHE_TTL_QURAN) {
      res.json(cached.data);
      return;
    }
    const response = await fetch(`https://equran.id/api/v2/surat/${nomor}`, {
      signal: AbortSignal.timeout(15000),
    });
    if (!response.ok) {
      throw new Error(`HTTP ${response.status}`);
    }
    const payload = await response.json();
    surahDetailCache.set(nomor, { data: payload, ts: Date.now() });
    res.json(payload);
  } catch (err) {
    console.error(`Quran surah ${nomor} fetch failed:`, err);
    res.status(502).json({ error: `Gagal memuat surah ke-${nomor}.` });
  }
});

// Al-Quran: Dual trusted Tafsir sources
// Source 1: Tafsir Tahlili Kemenag RI (equran.id)
// Source 2: Tafsir Wajiz / Ringkas Kemenag RI (api.quran.gading.dev / id.jalalayn fallback via alquran.cloud)
app.get('/api/quran/tafsir/:nomor', async (req, res) => {
  const nomor = Number(req.params.nomor);
  if (!Number.isInteger(nomor) || nomor < 1 || nomor > 114) {
    res.status(400).json({ error: 'Nomor surah harus antara 1 sampai 114.' });
    return;
  }
  try {
    const cached = tafsirCache.get(nomor);
    if (cached && Date.now() - cached.ts < CACHE_TTL_QURAN) {
      res.json(cached.data);
      return;
    }

    const [kemenagRes, secondRes] = await Promise.allSettled([
      fetch(`https://equran.id/api/v2/tafsir/${nomor}`, {
        signal: AbortSignal.timeout(15000),
      }).then((r) => (r.ok ? r.json() : Promise.reject(new Error(`equran HTTP ${r.status}`)))),
      fetch(`https://api.quran.gading.dev/surah/${nomor}`, {
        signal: AbortSignal.timeout(15000),
      }).then((r) => (r.ok ? r.json() : Promise.reject(new Error(`gading HTTP ${r.status}`)))),
    ]);

    const kemenagMap: Record<number, string> = {};
    if (kemenagRes.status === 'fulfilled' && Array.isArray(kemenagRes.value?.data?.tafsir)) {
      for (const item of kemenagRes.value.data.tafsir) {
        if (item && typeof item.ayat === 'number' && typeof item.teks === 'string') {
          kemenagMap[item.ayat] = item.teks;
        }
      }
    }

    const ringkasMap: Record<number, string> = {};
    let secondSourceName = 'Tafsir Ringkas Kemenag RI (Quraish Shihab / Lajnah Pentashihan)';
    let secondSourceLang: 'id' | 'ar' = 'id';

    if (secondRes.status === 'fulfilled' && Array.isArray(secondRes.value?.data?.verses)) {
      for (const v of secondRes.value.data.verses) {
        const ayahNum = v?.number?.inSurah;
        const shortId = v?.tafsir?.id?.short || v?.tafsir?.id?.long;
        if (typeof ayahNum === 'number' && typeof shortId === 'string' && shortId.trim()) {
          ringkasMap[ayahNum] = shortId.trim();
        }
      }
    }

    // Fallback for second tafsir: Tafsir Al-Jalalayn from alquran.cloud if gading.dev failed
    if (Object.keys(ringkasMap).length === 0) {
      try {
        const jalalaynRes = await fetch(`https://api.alquran.cloud/v1/surah/${nomor}/ar.jalalayn`, {
          signal: AbortSignal.timeout(12000),
        });
        if (jalalaynRes.ok) {
          const jalalaynData = await jalalaynRes.json();
          if (Array.isArray(jalalaynData?.data?.ayahs)) {
            secondSourceName = 'Tafsir Al-Jalalayn (Arab Klasik — alquran.cloud)';
            secondSourceLang = 'ar';
            for (const a of jalalaynData.data.ayahs) {
              if (typeof a?.numberInSurah === 'number' && typeof a?.text === 'string') {
                ringkasMap[a.numberInSurah] = a.text;
              }
            }
          }
        }
      } catch {
        // leave empty, client handles gracefully
      }
    }

    const result = {
      nomor,
      sources: {
        primary: {
          key: 'kemenag_tahlili',
          label: 'Tafsir Tahlili Kemenag RI',
          attribution: 'Kementerian Agama Republik Indonesia (via equran.id)',
          lang: 'id',
          ayat: kemenagMap,
        },
        secondary: {
          key: 'kemenag_wajiz',
          label: secondSourceLang === 'id' ? 'Tafsir Ringkas (Wajiz)' : 'Tafsir Al-Jalalayn',
          attribution: secondSourceName,
          lang: secondSourceLang,
          ayat: ringkasMap,
        },
      },
    };

    tafsirCache.set(nomor, { data: result, ts: Date.now() });
    res.json(result);
  } catch (err) {
    console.error(`Tafsir ${nomor} fetch failed:`, err);
    res.status(502).json({ error: `Gagal memuat tafsir surah ke-${nomor}.` });
  }
});

// Prayer Times / Jadwal Imsakiyah (Aladhan API with Method 20 = Kemenag RI)
app.get('/api/prayer-times', async (req, res) => {
  const lat = Number(req.query.lat);
  const lng = Number(req.query.lng);
  const city = typeof req.query.city === 'string' ? req.query.city.trim() : '';
  const dateStr =
    typeof req.query.date === 'string' && /^\d{2}-\d{2}-\d{4}$/.test(req.query.date)
      ? req.query.date
      : (() => {
          const d = new Date();
          const dd = String(d.getDate()).padStart(2, '0');
          const mm = String(d.getMonth() + 1).padStart(2, '0');
          const yyyy = d.getFullYear();
          return `${dd}-${mm}-${yyyy}`;
        })();

  const hasCoords = Number.isFinite(lat) && Number.isFinite(lng) && lat >= -90 && lat <= 90 && lng >= -180 && lng <= 180;
  const cacheKey = hasCoords ? `${lat.toFixed(2)}_${lng.toFixed(2)}_${dateStr}` : `city_${city || 'Jakarta'}_${dateStr}`;

  const cached = prayerCache.get(cacheKey);
  if (cached && Date.now() - cached.ts < CACHE_TTL_PRAYER) {
    res.json(cached.data);
    return;
  }

  try {
    const url = hasCoords
      ? `https://api.aladhan.com/v1/timings/${dateStr}?latitude=${lat}&longitude=${lng}&method=20`
      : `https://api.aladhan.com/v1/timingsByCity/${dateStr}?city=${encodeURIComponent(city || 'Jakarta')}&country=Indonesia&method=20`;

    const response = await fetch(url, { signal: AbortSignal.timeout(12000) });
    if (!response.ok) {
      throw new Error(`HTTP ${response.status}`);
    }
    const payload = await response.json();
    prayerCache.set(cacheKey, { data: payload, ts: Date.now() });
    res.json(payload);
  } catch (err) {
    console.error('Prayer times fetch failed:', err);
    res.status(502).json({ error: 'Gagal memuat jadwal imsakiyah dari server waktu shalat.' });
  }
});

// ============================================================================
// Indonesian Administrative Regions Proxy (Tahap 6)
// Primary: wilayah.id (Kepmendagri 38 provinces, complete regencies & districts)
// Backup:  emsifa.com/api-wilayah-indonesia (Kemendagri)
// ============================================================================

app.get('/api/regions/provinces', async (_req, res) => {
  if (regionProvincesCache.data && Date.now() - regionProvincesCache.ts < CACHE_TTL_REGIONS) {
    res.json(regionProvincesCache.data);
    return;
  }

  try {
    const primaryRes = await fetch('https://wilayah.id/api/provinces.json', {
      headers: { 'User-Agent': 'RamadhanDigiKu1448H/1.0' },
      signal: AbortSignal.timeout(8000),
    });
    if (primaryRes.ok) {
      const items = parseWilayahItems(await primaryRes.json());
      if (items.length > 0) {
        items.sort((a, b) => a.name.localeCompare(b.name, 'id'));
        const payload = { source: 'Kepmendagri (wilayah.id)', items };
        regionProvincesCache.data = payload;
        regionProvincesCache.ts = Date.now();
        res.json(payload);
        return;
      }
    }
  } catch {
    // Fallback to backup Kemendagri source
  }

  try {
    const backupRes = await fetch('https://www.emsifa.com/api-wilayah-indonesia/api/provinces.json', {
      headers: { 'User-Agent': 'RamadhanDigiKu1448H/1.0' },
      signal: AbortSignal.timeout(8000),
    });
    if (backupRes.ok) {
      const items = parseEmsifaItems(await backupRes.json(), 'province');
      if (items.length > 0) {
        items.sort((a, b) => a.name.localeCompare(b.name, 'id'));
        const payload = { source: 'Kemendagri (cadangan emsifa)', items };
        regionProvincesCache.data = payload;
        regionProvincesCache.ts = Date.now();
        res.json(payload);
        return;
      }
    }
  } catch {
    // Handled below
  }

  res.status(502).json({ error: 'Tidak dapat memuat daftar provinsi saat ini. Gunakan daftar lokal atau coba lagi.' });
});

app.get('/api/regions/regencies/:provinceCode', async (req, res) => {
  const provinceCode = String(req.params.provinceCode || '').trim();
  if (!PROV_CODE_RE.test(provinceCode)) {
    res.status(400).json({ error: 'Kode provinsi tidak valid.' });
    return;
  }

  const cached = regionRegenciesCache.get(provinceCode);
  if (cached && Date.now() - cached.ts < CACHE_TTL_REGIONS) {
    res.json(cached.data);
    return;
  }

  try {
    const primaryRes = await fetch(`https://wilayah.id/api/regencies/${provinceCode}.json`, {
      headers: { 'User-Agent': 'RamadhanDigiKu1448H/1.0' },
      signal: AbortSignal.timeout(8000),
    });
    if (primaryRes.ok) {
      const items = parseWilayahItems(await primaryRes.json());
      if (items.length > 0) {
        items.sort((a, b) => a.name.localeCompare(b.name, 'id'));
        const payload = { source: 'Kepmendagri (wilayah.id)', items };
        setBoundedCache(regionRegenciesCache, provinceCode, { data: payload, ts: Date.now() });
        res.json(payload);
        return;
      }
    }
  } catch {
    // Fallback below
  }

  try {
    const backupRes = await fetch(
      `https://www.emsifa.com/api-wilayah-indonesia/api/regencies/${provinceCode}.json`,
      {
        headers: { 'User-Agent': 'RamadhanDigiKu1448H/1.0' },
        signal: AbortSignal.timeout(8000),
      }
    );
    if (backupRes.ok) {
      const items = parseEmsifaItems(await backupRes.json(), 'regency');
      if (items.length > 0) {
        items.sort((a, b) => a.name.localeCompare(b.name, 'id'));
        const payload = { source: 'Kemendagri (cadangan emsifa)', items };
        setBoundedCache(regionRegenciesCache, provinceCode, { data: payload, ts: Date.now() });
        res.json(payload);
        return;
      }
    }
  } catch {
    // Handled below
  }

  res.status(502).json({ error: 'Tidak dapat memuat daftar kabupaten/kota saat ini.' });
});

app.get('/api/regions/districts/:regencyCode', async (req, res) => {
  const regencyCode = String(req.params.regencyCode || '').trim();
  if (!REGENCY_CODE_RE.test(regencyCode)) {
    res.status(400).json({ error: 'Kode kabupaten/kota tidak valid.' });
    return;
  }

  const cached = regionDistrictsCache.get(regencyCode);
  if (cached && Date.now() - cached.ts < CACHE_TTL_REGIONS) {
    res.json(cached.data);
    return;
  }

  try {
    const primaryRes = await fetch(`https://wilayah.id/api/districts/${regencyCode}.json`, {
      headers: { 'User-Agent': 'RamadhanDigiKu1448H/1.0' },
      signal: AbortSignal.timeout(8000),
    });
    if (primaryRes.ok) {
      const items = parseWilayahItems(await primaryRes.json());
      if (items.length > 0) {
        items.sort((a, b) => a.name.localeCompare(b.name, 'id'));
        const payload = { source: 'Kepmendagri (wilayah.id)', items };
        setBoundedCache(regionDistrictsCache, regencyCode, { data: payload, ts: Date.now() });
        res.json(payload);
        return;
      }
    }
  } catch {
    // Fallback below
  }

  const compactCode = regencyCode.replace('.', '');
  try {
    const backupRes = await fetch(
      `https://www.emsifa.com/api-wilayah-indonesia/api/districts/${compactCode}.json`,
      {
        headers: { 'User-Agent': 'RamadhanDigiKu1448H/1.0' },
        signal: AbortSignal.timeout(8000),
      }
    );
    if (backupRes.ok) {
      const items = parseEmsifaItems(await backupRes.json(), 'district');
      if (items.length > 0) {
        items.sort((a, b) => a.name.localeCompare(b.name, 'id'));
        const payload = { source: 'Kemendagri (cadangan emsifa)', items };
        setBoundedCache(regionDistrictsCache, regencyCode, { data: payload, ts: Date.now() });
        res.json(payload);
        return;
      }
    }
  } catch {
    // Handled below
  }

  res.status(502).json({ error: 'Tidak dapat memuat daftar kecamatan saat ini.' });
});

// Indonesia-scoped geocoding proxy (OpenStreetMap Nominatim, zero user storage)
app.get('/api/geocode', async (req, res) => {
  const rawQuery = typeof req.query.q === 'string' ? req.query.q.trim().replace(/\s+/g, ' ') : '';
  if (rawQuery.length < 2 || rawQuery.length > 160) {
    res.status(400).json({ error: 'Kata kunci lokasi harus antara 2 sampai 160 karakter.' });
    return;
  }

  const cacheKey = rawQuery.toLowerCase();
  const cached = geocodeCache.get(cacheKey);
  if (cached && Date.now() - cached.ts < CACHE_TTL_GEOCODE) {
    res.json(cached.data);
    return;
  }

  try {
    const params = new URLSearchParams({
      format: 'jsonv2',
      countrycodes: 'id',
      limit: '5',
      'accept-language': 'id',
      q: `${rawQuery}, Indonesia`,
    });
    const response = await fetch(`https://nominatim.openstreetmap.org/search?${params.toString()}`, {
      headers: { 'User-Agent': 'RamadhanDigiKu1448H/1.0 (Islamic Education App)' },
      signal: AbortSignal.timeout(9000),
    });
    if (!response.ok) {
      throw new Error(`HTTP ${response.status}`);
    }
    const rawRows = (await response.json()) as Array<{
      lat?: string;
      lon?: string;
      display_name?: string;
      name?: string;
      type?: string;
      addresstype?: string;
    }>;
    const results = (Array.isArray(rawRows) ? rawRows : [])
      .map((row) => {
        const lat = Number(row.lat);
        const lng = Number(row.lon);
        if (!Number.isFinite(lat) || !Number.isFinite(lng) || lat < -12 || lat > 8 || lng < 94 || lng > 142) {
          return null;
        }
        return {
          lat,
          lng,
          name: typeof row.name === 'string' ? row.name.slice(0, 120) : '',
          displayName: typeof row.display_name === 'string' ? row.display_name.slice(0, 240) : '',
          type: typeof row.addresstype === 'string' ? row.addresstype.slice(0, 40) : typeof row.type === 'string' ? row.type.slice(0, 40) : '',
        };
      })
      .filter((item): item is NonNullable<typeof item> => item !== null);

    const payload = { source: 'OpenStreetMap Nominatim', results };
    setBoundedCache(geocodeCache, cacheKey, { data: payload, ts: Date.now() }, 400);
    res.json(payload);
  } catch (err) {
    console.error('Geocode fetch failed:', err);
    res.status(502).json({ error: 'Gagal mencari koordinat wilayah. Silakan coba lagi atau masukkan koordinat manual.' });
  }
});

// Privacy-friendly reverse geocode proxy (rounds cache key to ~110m, zero persistent storage)
app.get('/api/reverse-geocode', async (req, res) => {
  const lat = Number(req.query.lat);
  const lng = Number(req.query.lng);
  if (!Number.isFinite(lat) || !Number.isFinite(lng) || lat < -90 || lat > 90 || lng < -180 || lng > 180) {
    res.status(400).json({ error: 'Koordinat tidak valid.' });
    return;
  }

  const cacheKey = `${lat.toFixed(3)}_${lng.toFixed(3)}`;
  const cached = reverseGeocodeCache.get(cacheKey);
  if (cached && Date.now() - cached.ts < CACHE_TTL_REVERSE_GEO) {
    res.json(cached.data);
    return;
  }

  try {
    const params = new URLSearchParams({
      format: 'jsonv2',
      lat: lat.toFixed(5),
      lon: lng.toFixed(5),
      zoom: '12',
      'accept-language': 'id',
    });
    const response = await fetch(`https://nominatim.openstreetmap.org/reverse?${params.toString()}`, {
      headers: { 'User-Agent': 'RamadhanDigiKu1448H/1.0 (Islamic Education App)' },
      signal: AbortSignal.timeout(8000),
    });
    if (!response.ok) {
      throw new Error(`HTTP ${response.status}`);
    }
    const raw = (await response.json()) as {
      address?: Record<string, string | undefined>;
      display_name?: string;
    };
    const addr = raw.address || {};
    const district = addr.suburb || addr.city_district || addr.district || addr.village || addr.town || '';
    const regency = addr.city || addr.regency || addr.county || addr.municipality || '';
    const province = addr.state || addr.region || '';
    const labelParts = [district, regency, province].filter((p) => Boolean(p && p.trim()));
    const label = labelParts.length > 0
      ? labelParts.slice(0, 3).join(', ')
      : `Lokasi GPS (${lat.toFixed(4)}, ${lng.toFixed(4)})`;

    const payload = {
      source: 'OpenStreetMap Nominatim',
      label: label.slice(0, 160),
      district: district.slice(0, 100),
      regency: regency.slice(0, 100),
      province: province.slice(0, 100),
    };
    setBoundedCache(reverseGeocodeCache, cacheKey, { data: payload, ts: Date.now() }, 300);
    res.json(payload);
  } catch {
    res.status(502).json({ error: 'Tidak dapat membaca nama wilayah dari koordinat GPS.' });
  }
});

async function startServer() {
  const isProd = process.env.NODE_ENV === 'production' || fs.existsSync(path.join(__dirname, 'dist', 'index.html')) && process.env.npm_lifecycle_event === 'start';

  // Explicitly block direct HTTP access to private server-side storage (/data) in both dev and prod
  app.use((req, res, next) => {
    let decoded = req.path || '';
    try {
      decoded = decodeURIComponent(decoded);
    } catch {
      res.status(400).end();
      return;
    }
    const normalized = path.posix.normalize(decoded).toLowerCase();
    if (normalized === '/data' || normalized.startsWith('/data/')) {
      res.status(404).end();
      return;
    }
    next();
  });

  if (isProd) {
    const distPath = path.join(__dirname, 'dist');
    app.use(express.static(distPath));
    app.get(/^(?!\/api).*/, (_req, res) => {
      res.sendFile(path.join(distPath, 'index.html'));
    });
  } else {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`Ramadhan Digi-Ku 1448 H server berjalan di port ${PORT}`);
  });
}

startServer().catch((err) => {
  console.error('Failed to start server:', err);
  process.exit(1);
});
