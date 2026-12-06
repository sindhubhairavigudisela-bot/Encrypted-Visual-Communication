/**
 * Cryptographic Utility for Encrypted Visual Communication (EVC)
 * Uses Browser Web Crypto API (window.crypto.subtle)
 * Supported Algorithms:
 *  - Symmetric: AES-GCM (128-bit, 192-bit, 256-bit) via PBKDF2 (SHA-256, 100,000 iterations)
 *  - Pixel Shuffle Mode: Password-derived reproducible block permutation with AES-GCM authenticated metadata
 *  - Full backward compatibility with existing .evc container formats
 */

import {
  chooseBlockSize,
  deriveShuffleSeed,
  scrambleImageDataBlocks,
  unscrambleImageDataBlocks,
  embedPNGTextChunk,
  extractPNGTextChunk,
  fileToImageData,
  imageDataToBlob,
} from './pixelShuffle.ts';

export type AESKeySize = 128 | 192 | 256;
export type EncryptionMethod = 'standard' | 'pixel-shuffle';

export interface EVCMetadata {
  originalName: string;
  mimeType: string;
  size: number;
  timestamp: number;
  // Versioning and algorithm identifiers
  version?: number; // 1 for legacy, 2 for enhanced
  method?: EncryptionMethod; // default 'standard'
  encryptionType?: 'symmetric' | 'asymmetric'; // preserved for legacy error detection
  algorithm?: string; // 'AES-GCM'
  keySize?: number; // 128 | 192 | 256
  pixelShuffle?: {
    enabled: boolean;
    protectedWithAES: boolean;
    width: number;
    height: number;
    blockSize?: number;
    shuffleSalt?: string; // Base64 salt used for block permutation
  };
}

export interface EncryptionResult {
  blob: Blob;
  evcFileName: string;
  originalName: string;
  encryptedSize: number;
}

export interface DecryptionResult {
  blob: Blob;
  originalName: string;
  mimeType: string;
  size: number;
  objectUrl: string;
}

export interface PixelShufflePNGResult {
  blob: Blob;
  fileName: string;
  objectUrl: string;
  width: number;
  height: number;
  blockSize: number;
}

interface PixelShufflePNGEnvelope {
  v: number;
  alg: 'EVC-BLOCK-SHUFFLE';
  salt: string;
  iv: string;
  ct: string;
}

interface PixelShuffleInnerMetadata {
  originalName: string;
  originalMimeType: string;
  width: number;
  height: number;
  blockSize: number;
  timestamp: number;
}

export interface PasswordStrength {
  score: 'weak' | 'medium' | 'strong' | 'very-strong';
  label: string;
  percentage: number;
  feedback?: string;
}

const MAGIC_BYTES = new Uint8Array([0x45, 0x56, 0x43, 0x31]); // "EVC1"
const SALT_SIZE = 16;
const IV_SIZE = 12;
const PBKDF2_ITERATIONS = 100000;
export const PIXEL_SHUFFLE_PNG_KEYWORD = 'EVC-Shuffle';

// Helper: Base64 encoding / decoding
export function arrayBufferToBase64(buffer: ArrayBuffer | Uint8Array): string {
  const bytes = buffer instanceof Uint8Array ? buffer : new Uint8Array(buffer);
  let binary = '';
  for (let i = 0; i < bytes.byteLength; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

export function base64ToArrayBuffer(base64: string): ArrayBuffer {
  const binary = atob(base64.replace(/\s+/g, ''));
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes.buffer as ArrayBuffer;
}

/**
 * Derives an AES-GCM key from a plain text password and salt using PBKDF2.
 * Supports keyLength: 128, 192, or 256 bits (default 256).
 */
export async function deriveKey(
  password: string,
  salt: Uint8Array,
  keyLength: AESKeySize = 256
): Promise<CryptoKey> {
  const encoder = new TextEncoder();
  const passwordBytes = encoder.encode(password);

  const cleanSalt = salt.byteOffset === 0 && salt.byteLength === salt.buffer.byteLength
    ? salt
    : salt.slice();

  const cryptoObj = (typeof window !== 'undefined' && window.crypto) || globalThis.crypto;

  const keyMaterial = await cryptoObj.subtle.importKey(
    "raw",
    passwordBytes,
    { name: "PBKDF2" },
    false,
    ["deriveKey"]
  );

  return cryptoObj.subtle.deriveKey(
    {
      name: "PBKDF2",
      salt: cleanSalt.buffer as ArrayBuffer,
      iterations: PBKDF2_ITERATIONS,
      hash: "SHA-256",
    },
    keyMaterial,
    { name: "AES-GCM", length: keyLength },
    false,
    ["encrypt", "decrypt"]
  );
}

/**
 * Encrypts an image File into a structured .evc binary container using Symmetric AES-GCM.
 * Supports AES-128, AES-192, and AES-256 (default).
 */
export async function encryptImage(
  file: File,
  password: string,
  onProgress?: (step: string) => void,
  keySize: AESKeySize = 256
): Promise<EncryptionResult> {
  onProgress?.("Preparing image...");
  const imageArrayBuffer = await file.arrayBuffer();

  const cryptoObj = (typeof window !== 'undefined' && window.crypto) || globalThis.crypto;

  onProgress?.("Generating secure key...");
  const salt = cryptoObj.getRandomValues(new Uint8Array(SALT_SIZE));
  const iv = cryptoObj.getRandomValues(new Uint8Array(IV_SIZE));

  const key = await deriveKey(password, salt, keySize);

  onProgress?.(`Encrypting image with AES-${keySize}-GCM...`);
  const ciphertextBuffer = await cryptoObj.subtle.encrypt(
    {
      name: "AES-GCM",
      iv: iv.buffer as ArrayBuffer,
    },
    key,
    imageArrayBuffer
  );

  onProgress?.("Creating EVC file...");
  const metadata: EVCMetadata = {
    version: 2,
    method: 'standard',
    encryptionType: 'symmetric',
    algorithm: 'AES-GCM',
    keySize: keySize,
    originalName: file.name,
    mimeType: file.type || "image/png",
    size: file.size,
    timestamp: Date.now(),
  };

  const metadataJson = JSON.stringify(metadata);
  const metadataBytes = new TextEncoder().encode(metadataJson);

  const containerSize =
    4 + 2 + SALT_SIZE + 2 + IV_SIZE + 4 + metadataBytes.byteLength + ciphertextBuffer.byteLength;

  const containerBuffer = new ArrayBuffer(containerSize);
  const view = new DataView(containerBuffer);
  const uint8View = new Uint8Array(containerBuffer);

  let offset = 0;
  uint8View.set(MAGIC_BYTES, offset); offset += 4;
  view.setUint16(offset, SALT_SIZE, false); offset += 2;
  uint8View.set(salt, offset); offset += SALT_SIZE;
  view.setUint16(offset, IV_SIZE, false); offset += 2;
  uint8View.set(iv, offset); offset += IV_SIZE;
  view.setUint32(offset, metadataBytes.byteLength, false); offset += 4;
  uint8View.set(metadataBytes, offset); offset += metadataBytes.byteLength;
  uint8View.set(new Uint8Array(ciphertextBuffer), offset);

  onProgress?.("Encryption complete");

  const evcBlob = new Blob([containerBuffer], { type: "application/octet-stream" });
  const evcFileName = file.name.replace(/\.[^/.]+$/, "") + ".evc";

  return {
    blob: evcBlob,
    evcFileName,
    originalName: file.name,
    encryptedSize: evcBlob.size,
  };
}

/**
 * Scrambles an image's blocks using a password-derived reproducible permutation
 * and embeds AES-GCM authenticated metadata into the output PNG file.
 */
export async function scrambleImageToPNG(
  imageData: ImageData,
  originalName: string,
  originalMimeType: string,
  password: string
): Promise<PixelShufflePNGResult> {
  const cryptoObj = (typeof window !== 'undefined' && window.crypto) || globalThis.crypto;
  const { width, height } = imageData;
  const blockSize = chooseBlockSize(width, height);

  const salt = cryptoObj.getRandomValues(new Uint8Array(SALT_SIZE));
  const iv = cryptoObj.getRandomValues(new Uint8Array(IV_SIZE));

  // Derive permutation seed and scramble image blocks
  const seed = await deriveShuffleSeed(password, salt, `${width}x${height}x${blockSize}`);
  const scrambledImageData = scrambleImageDataBlocks(imageData, seed, blockSize);
  const rawPngBlob = await imageDataToBlob(scrambledImageData);
  const rawPngBuffer = await rawPngBlob.arrayBuffer();

  // Encrypt & authenticate inner metadata with AES-256-GCM
  const innerMeta: PixelShuffleInnerMetadata = {
    originalName,
    originalMimeType: originalMimeType || 'image/png',
    width,
    height,
    blockSize,
    timestamp: Date.now(),
  };
  const innerBytes = new TextEncoder().encode(JSON.stringify(innerMeta));
  const metaKey = await deriveKey(password, salt, 256);
  const encryptedMeta = await cryptoObj.subtle.encrypt(
    { name: 'AES-GCM', iv: iv.buffer as ArrayBuffer },
    metaKey,
    innerBytes
  );

  const envelope: PixelShufflePNGEnvelope = {
    v: 2,
    alg: 'EVC-BLOCK-SHUFFLE',
    salt: arrayBufferToBase64(salt),
    iv: arrayBufferToBase64(iv),
    ct: arrayBufferToBase64(encryptedMeta),
  };

  const finalPngBuffer = embedPNGTextChunk(
    rawPngBuffer,
    PIXEL_SHUFFLE_PNG_KEYWORD,
    JSON.stringify(envelope)
  );

  const blob = new Blob([finalPngBuffer], { type: 'image/png' });
  const fileName = `shuffled_${originalName.replace(/\.[^/.]+$/, '')}.png`;
  const objectUrl = URL.createObjectURL(blob);

  return {
    blob,
    fileName,
    objectUrl,
    width,
    height,
    blockSize,
  };
}

/**
 * Inspects a PNG ArrayBuffer for valid EVC Block Shuffle metadata.
 */
export function inspectPixelShufflePNG(pngBuffer: ArrayBuffer): {
  valid: boolean;
  envelope?: PixelShufflePNGEnvelope;
  error?: string;
} {
  const text = extractPNGTextChunk(pngBuffer, PIXEL_SHUFFLE_PNG_KEYWORD);
  if (!text) {
    return {
      valid: false,
      error: 'This PNG image does not contain EVC Pixel Shuffle metadata. Please upload a scrambled PNG created by EVC or a .evc encrypted file.',
    };
  }

  try {
    const parsed = JSON.parse(text) as PixelShufflePNGEnvelope;
    if (
      parsed.v !== 2 ||
      parsed.alg !== 'EVC-BLOCK-SHUFFLE' ||
      typeof parsed.salt !== 'string' ||
      typeof parsed.iv !== 'string' ||
      typeof parsed.ct !== 'string'
    ) {
      return { valid: false, error: 'Corrupted or unsupported EVC Pixel Shuffle PNG metadata.' };
    }
    return { valid: true, envelope: parsed };
  } catch {
    return { valid: false, error: 'Unable to parse EVC Pixel Shuffle metadata from PNG.' };
  }
}

/**
 * Reverses block scrambling on a downloaded EVC scrambled PNG file after authenticating
 * the embedded metadata with the entered password.
 */
export async function decryptPixelShufflePNG(
  pngFile: File | Blob,
  pngBuffer: ArrayBuffer,
  password: string
): Promise<DecryptionResult> {
  const inspection = inspectPixelShufflePNG(pngBuffer);
  if (!inspection.valid || !inspection.envelope) {
    throw new Error(inspection.error || 'Invalid scrambled PNG file.');
  }

  const { salt: saltB64, iv: ivB64, ct: ctB64 } = inspection.envelope;
  const cryptoObj = (typeof window !== 'undefined' && window.crypto) || globalThis.crypto;

  let innerMeta: PixelShuffleInnerMetadata;
  let salt: Uint8Array;
  try {
    salt = new Uint8Array(base64ToArrayBuffer(saltB64));
    const iv = new Uint8Array(base64ToArrayBuffer(ivB64));
    const ct = base64ToArrayBuffer(ctB64);

    const metaKey = await deriveKey(password, salt, 256);
    const decryptedBytes = await cryptoObj.subtle.decrypt(
      { name: 'AES-GCM', iv: iv.buffer as ArrayBuffer },
      metaKey,
      ct
    );
    innerMeta = JSON.parse(new TextDecoder().decode(decryptedBytes)) as PixelShuffleInnerMetadata;
  } catch {
    throw new Error(
      'Unable to Decrypt — The secret key is incorrect or the scrambled PNG metadata has been corrupted.'
    );
  }

  const { imageData, width, height } = await fileToImageData(pngFile);
  if (width !== innerMeta.width || height !== innerMeta.height) {
    throw new Error(
      `Image dimensions (${width}×${height}) do not match the scrambled metadata (${innerMeta.width}×${innerMeta.height}).`
    );
  }

  const seed = await deriveShuffleSeed(
    password,
    salt,
    `${innerMeta.width}x${innerMeta.height}x${innerMeta.blockSize}`
  );
  const restoredData = unscrambleImageDataBlocks(imageData, seed, innerMeta.blockSize);
  const restoredBlob = await imageDataToBlob(restoredData);
  const objectUrl = URL.createObjectURL(restoredBlob);

  const baseName = innerMeta.originalName.replace(/\.[^/.]+$/, '');
  const restoredName = `${baseName}.png`;

  return {
    blob: restoredBlob,
    originalName: restoredName,
    mimeType: 'image/png',
    size: restoredBlob.size,
    objectUrl,
  };
}

/**
 * Encrypts a block-scrambled PNG blob into an authenticated .evc container for full pixel confidentiality.
 */
export async function encryptPixelShuffleEVC(
  scrambledBlob: Blob,
  originalFileName: string,
  width: number,
  height: number,
  blockSize: number,
  password: string,
  keySize: AESKeySize = 256,
  onProgress?: (step: string) => void
): Promise<EncryptionResult> {
  onProgress?.("Preparing scrambled image payload...");
  const imageArrayBuffer = await scrambledBlob.arrayBuffer();

  const cryptoObj = (typeof window !== 'undefined' && window.crypto) || globalThis.crypto;

  onProgress?.("Deriving AES key for container protection...");
  const salt = cryptoObj.getRandomValues(new Uint8Array(SALT_SIZE));
  const iv = cryptoObj.getRandomValues(new Uint8Array(IV_SIZE));
  const key = await deriveKey(password, salt, keySize);

  onProgress?.(`Encrypting scrambled payload with AES-${keySize}-GCM...`);
  const ciphertextBuffer = await cryptoObj.subtle.encrypt(
    { name: "AES-GCM", iv: iv.buffer as ArrayBuffer },
    key,
    imageArrayBuffer
  );

  onProgress?.("Creating protected .evc container...");
  const metadata: EVCMetadata = {
    version: 2,
    method: 'pixel-shuffle',
    encryptionType: 'symmetric',
    algorithm: 'AES-GCM',
    keySize: keySize,
    originalName: originalFileName,
    mimeType: scrambledBlob.type || 'image/png',
    size: scrambledBlob.size,
    timestamp: Date.now(),
    pixelShuffle: {
      enabled: true,
      protectedWithAES: true,
      width,
      height,
      blockSize,
    },
  };

  const metadataJson = JSON.stringify(metadata);
  const metadataBytes = new TextEncoder().encode(metadataJson);

  const containerSize =
    4 + 2 + SALT_SIZE + 2 + IV_SIZE + 4 + metadataBytes.byteLength + ciphertextBuffer.byteLength;

  const containerBuffer = new ArrayBuffer(containerSize);
  const view = new DataView(containerBuffer);
  const uint8View = new Uint8Array(containerBuffer);

  let offset = 0;
  uint8View.set(MAGIC_BYTES, offset); offset += 4;
  view.setUint16(offset, SALT_SIZE, false); offset += 2;
  uint8View.set(salt, offset); offset += SALT_SIZE;
  view.setUint16(offset, IV_SIZE, false); offset += 2;
  uint8View.set(iv, offset); offset += IV_SIZE;
  view.setUint32(offset, metadataBytes.byteLength, false); offset += 4;
  uint8View.set(metadataBytes, offset); offset += metadataBytes.byteLength;
  uint8View.set(new Uint8Array(ciphertextBuffer), offset);

  onProgress?.("Protection complete");

  const evcBlob = new Blob([containerBuffer], { type: "application/octet-stream" });
  const evcFileName = originalFileName.replace(/\.[^/.]+$/, "") + ".evc";

  return {
    blob: evcBlob,
    evcFileName,
    originalName: originalFileName,
    encryptedSize: evcBlob.size,
  };
}

/**
 * Inspects an .evc container file header to extract metadata without decrypting payload.
 */
export function inspectEVCHeader(arrayBuffer: ArrayBuffer): {
  valid: boolean;
  metadata?: EVCMetadata;
  error?: string;
} {
  try {
    if (arrayBuffer.byteLength < 4 + 2 + SALT_SIZE + 2 + IV_SIZE + 4) {
      return { valid: false, error: "File is too small to be a valid .EVC file." };
    }

    const view = new DataView(arrayBuffer);
    const uint8View = new Uint8Array(arrayBuffer);

    let offset = 0;

    // Check magic bytes
    for (let i = 0; i < 4; i++) {
      if (uint8View[i] !== MAGIC_BYTES[i]) {
        return { valid: false, error: "Invalid EVC header format. Magic bytes mismatch." };
      }
    }
    offset += 4;

    const saltLen = view.getUint16(offset, false);
    offset += 2 + saltLen;

    const ivLen = view.getUint16(offset, false);
    offset += 2 + ivLen;

    const metaLen = view.getUint32(offset, false);
    offset += 4;

    if (offset + metaLen > arrayBuffer.byteLength) {
      return { valid: false, error: "Corrupted EVC metadata length." };
    }

    const metaBytes = uint8View.slice(offset, offset + metaLen);
    const metaString = new TextDecoder().decode(metaBytes);
    const metadata: EVCMetadata = JSON.parse(metaString);

    return { valid: true, metadata };
  } catch {
    return { valid: false, error: "Unable to parse .EVC container header." };
  }
}

/**
 * Decrypts an .evc container buffer back into original image Blob.
 * Handles:
 *  - Legacy AES-256 .evc files (full backward compatibility)
 *  - Enhanced AES-128, AES-192, and AES-256 files
 *  - Protected Pixel Shuffle .evc files (AES-GCM decryption + block un-scrambling)
 */
export async function decryptEVC(
  evcArrayBuffer: ArrayBuffer,
  password: string
): Promise<DecryptionResult> {
  const header = inspectEVCHeader(evcArrayBuffer);
  if (!header.valid || !header.metadata) {
    throw new Error(header.error || "The selected file is not a valid .EVC encrypted file.");
  }

  const metadata = header.metadata;
  if (metadata.encryptionType === 'asymmetric') {
    throw new Error("Asymmetric encryption is no longer supported. Please use Symmetric AES encryption.");
  }

  const view = new DataView(evcArrayBuffer);
  const uint8View = new Uint8Array(evcArrayBuffer);

  let offset = 4; // Skip magic

  const saltLen = view.getUint16(offset, false);
  offset += 2;
  const salt = uint8View.slice(offset, offset + saltLen);
  offset += saltLen;

  const ivLen = view.getUint16(offset, false);
  offset += 2;
  const iv = uint8View.slice(offset, offset + ivLen);
  offset += ivLen;

  const metaLen = view.getUint32(offset, false);
  offset += 4 + metaLen;

  const ciphertext = uint8View.slice(offset);

  const cryptoObj = (typeof window !== 'undefined' && window.crypto) || globalThis.crypto;

  try {
    const keySize = (metadata.keySize as AESKeySize) || 256;
    const key = await deriveKey(password, salt, keySize);

    const decryptedArrayBuffer = await cryptoObj.subtle.decrypt(
      { name: "AES-GCM", iv: iv.buffer as ArrayBuffer },
      key,
      ciphertext.buffer as ArrayBuffer
    );

    // If Pixel Shuffle was applied inside the .evc container, unwrap & unscramble
    if (metadata.method === 'pixel-shuffle' && metadata.pixelShuffle?.enabled) {
      const scrambledBlob = new Blob([decryptedArrayBuffer], { type: metadata.mimeType || 'image/png' });
      const pngCheck = inspectPixelShufflePNG(decryptedArrayBuffer);
      if (pngCheck.valid) {
        return decryptPixelShufflePNG(scrambledBlob, decryptedArrayBuffer, password);
      }
    }

    const blob = new Blob([decryptedArrayBuffer], { type: metadata.mimeType });
    const objectUrl = URL.createObjectURL(blob);

    return {
      blob,
      originalName: metadata.originalName,
      mimeType: metadata.mimeType,
      size: metadata.size || blob.size,
      objectUrl,
    };
  } catch (err: unknown) {
    console.error("Decryption failed:", err);
    throw new Error(
      "Unable to Decrypt — The secret key is incorrect or the encrypted file has been corrupted."
    );
  }
}

/**
 * Common passwords and dictionary patterns to guard against predictable keys.
 */
const COMMON_PASSWORDS = new Set([
  'password', 'password1', 'password123', 'pass1234', '12345678', '123456789',
  '1234567890', '123456', '12345', 'qwerty', 'qwertyuiop', 'qwerty123',
  'admin', 'admin123', 'administrator', 'welcome', 'welcome1', 'welcome123',
  'letmein', 'letmein123', 'iloveyou', 'iloveyou1', 'secret', 'secret123',
  'monkey', 'monkey123', 'dragon', 'dragon123', 'master', 'master123',
  'football', 'baseball', 'default', 'default123', 'trustno1', 'changeme'
]);

function hasSequentialPattern(str: string, minLength: number = 4): boolean {
  const lower = str.toLowerCase();
  let forwardCount = 1;
  let backwardCount = 1;
  for (let i = 1; i < lower.length; i++) {
    const diff = lower.charCodeAt(i) - lower.charCodeAt(i - 1);
    if (diff === 1) {
      forwardCount++;
      if (forwardCount >= minLength) return true;
    } else {
      forwardCount = 1;
    }
    if (diff === -1) {
      backwardCount++;
      if (backwardCount >= minLength) return true;
    } else {
      backwardCount = 1;
    }
  }
  return false;
}

/**
 * Calculates password strength metrics across 4 levels: Weak, Medium, Strong, Very Strong.
 */
export function getPasswordStrength(password: string): PasswordStrength {
  if (!password) {
    return { score: 'weak', label: 'Empty', percentage: 0 };
  }

  const length = password.length;
  if (length < 8) {
    return {
      score: 'weak',
      label: 'Weak',
      percentage: 25,
      feedback: 'Password must be at least 8 characters long.'
    };
  }

  const lower = password.toLowerCase();

  if (COMMON_PASSWORDS.has(lower)) {
    return {
      score: 'weak',
      label: 'Weak',
      percentage: 25,
      feedback: 'This is an easily guessable common password.'
    };
  }

  const containsCommonWord = ['password', 'admin', 'qwerty', '123456', 'welcome', 'letmein'].some(
    (w) => lower.includes(w)
  );

  const hasLower = /[a-z]/.test(password);
  const hasUpper = /[A-Z]/.test(password);
  const hasDigit = /[0-9]/.test(password);
  const hasSymbol = /[^A-Za-z0-9]/.test(password);
  const varietyCount = [hasLower, hasUpper, hasDigit, hasSymbol].filter(Boolean).length;

  const hasRepeated = /(.)\1{2,}/.test(password);
  const isSequential = hasSequentialPattern(password, 4);

  if (containsCommonWord && length < 16) {
    return {
      score: 'weak',
      label: 'Weak',
      percentage: 30,
      feedback: 'Contains easily guessable dictionary words.'
    };
  }

  let points = 0;
  if (length >= 8 && length < 12) points += 25;
  else if (length >= 12 && length < 16) points += 45;
  else if (length >= 16 && length < 20) points += 65;
  else if (length >= 20) points += 80;

  points += varietyCount * 6;
  if (varietyCount === 4) points += 10;

  if (varietyCount === 1) points -= 25;
  if (hasRepeated) points -= 15;
  if (isSequential) points -= 15;
  if (containsCommonWord) points -= 20;

  points = Math.max(15, Math.min(100, points));

  if (length >= 20 && varietyCount === 4 && !hasRepeated && !isSequential && !containsCommonWord) {
    return {
      score: 'very-strong',
      label: 'Very Strong',
      percentage: 100,
      feedback: 'Cryptographically exceptional entropy. Highly resilient against brute-force attacks.'
    };
  } else if (points >= 70 && varietyCount >= 3 && length >= 12) {
    return {
      score: 'strong',
      label: 'Strong',
      percentage: 75,
      feedback: 'Strong passphrase with high character diversity.'
    };
  } else if (points >= 40 && length >= 8) {
    return {
      score: 'medium',
      label: 'Medium',
      percentage: 50,
      feedback: 'Moderate strength. Consider adding symbols, numbers, or increasing length.'
    };
  } else {
    return {
      score: 'weak',
      label: 'Weak',
      percentage: 25,
      feedback: 'Weak passphrase. Avoid predictable patterns and increase length.'
    };
  }
}

/**
 * Generates an automatic cryptographically secure random password of specified length (min 20, default 24).
 */
export function generateSecurePassword(length: number = 24): string {
  const targetLength = Math.max(20, length);

  const uppercase = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
  const lowercase = "abcdefghijklmnopqrstuvwxyz";
  const numbers = "0123456789";
  const symbols = "!@#$%^&*()_+-=[]{}|;:,.<>?";
  const allChars = uppercase + lowercase + numbers + symbols;

  const cryptoObj = (typeof window !== 'undefined' && window.crypto) || globalThis.crypto;

  if (!cryptoObj || typeof cryptoObj.getRandomValues !== 'function') {
    throw new Error('Cryptographically secure random number generator (crypto.getRandomValues) is not available.');
  }

  function getSecureRandomInt(max: number): number {
    const limit = Math.floor(0xffffffff / max) * max;
    const array = new Uint32Array(1);
    while (true) {
      cryptoObj.getRandomValues(array);
      if (array[0] < limit) {
        return array[0] % max;
      }
    }
  }

  const chars: string[] = [
    uppercase[getSecureRandomInt(uppercase.length)],
    uppercase[getSecureRandomInt(uppercase.length)],
    lowercase[getSecureRandomInt(lowercase.length)],
    lowercase[getSecureRandomInt(lowercase.length)],
    numbers[getSecureRandomInt(numbers.length)],
    numbers[getSecureRandomInt(numbers.length)],
    symbols[getSecureRandomInt(symbols.length)],
    symbols[getSecureRandomInt(symbols.length)],
  ];

  while (chars.length < targetLength) {
    chars.push(allChars[getSecureRandomInt(allChars.length)]);
  }

  for (let i = chars.length - 1; i > 0; i--) {
    const j = getSecureRandomInt(i + 1);
    const temp = chars[i];
    chars[i] = chars[j];
    chars[j] = temp;
  }

  return chars.join("");
}

/**
 * Formats bytes to readable string (e.g., 1.5 MB).
 */
export function formatBytes(bytes: number, decimals = 2): string {
  if (bytes === 0) return '0 Bytes';
  const k = 1024;
  const dm = decimals < 0 ? 0 : decimals;
  const sizes = ['Bytes', 'KB', 'MB', 'GB'];
  const i = Math.floor(Math.log(bytes) / Math.log(k));
  return parseFloat((bytes / Math.pow(k, i)).toFixed(dm)) + ' ' + sizes[i];
}
