/**
 * Pixel Shuffle Utility for Encrypted Visual Communication (EVC)
 * Performs deterministic, mathematically reversible block-based image scrambling.
 * Preserves original image dimensions, RGB color channels, and alpha transparency.
 * Includes standard PNG tEXt chunk embedding/extraction with CRC-32 validation.
 */

const PNG_SIGNATURE = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);

const CRC_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) {
      c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    }
    table[n] = c >>> 0;
  }
  return table;
})();

function crc32(bytes: Uint8Array): number {
  let c = 0xffffffff;
  for (let i = 0; i < bytes.length; i++) {
    c = CRC_TABLE[(c ^ bytes[i]) & 0xff] ^ (c >>> 8);
  }
  return (c ^ 0xffffffff) >>> 0;
}

/**
 * Deterministic PRNG based on SplitMix32.
 * Generates uniform 32-bit pseudo-random unsigned integers from a 32-bit seed state.
 */
class DeterministicPRNG {
  private state: number;

  constructor(seed: number) {
    this.state = seed >>> 0;
  }

  nextUint32(): number {
    this.state = (this.state + 0x9e3779b9) | 0;
    let z = this.state;
    z = Math.imul(z ^ (z >>> 16), 0x21f0aaad);
    z = Math.imul(z ^ (z >>> 15), 0x735a2d97);
    return (z ^ (z >>> 15)) >>> 0;
  }

  /**
   * Generates a uniform integer in [0, max - 1] using rejection sampling to eliminate modulo bias.
   */
  nextInt(max: number): number {
    if (max <= 1) return 0;
    const limit = Math.floor(0xffffffff / max) * max;
    while (true) {
      const val = this.nextUint32();
      if (val < limit) {
        return val % max;
      }
    }
  }
}

/**
 * Derives a deterministic 32-bit PRNG seed from password, random salt, and image context using PBKDF2-SHA256.
 */
export async function deriveShuffleSeed(
  password: string,
  salt: Uint8Array,
  context: string
): Promise<number> {
  const encoder = new TextEncoder();
  const passwordBytes = encoder.encode(password);
  const contextBytes = encoder.encode(context);

  const combinedSalt = new Uint8Array(salt.byteLength + contextBytes.byteLength);
  combinedSalt.set(salt, 0);
  combinedSalt.set(contextBytes, salt.byteLength);

  const cryptoObj = (typeof window !== 'undefined' && window.crypto) || globalThis.crypto;

  const keyMaterial = await cryptoObj.subtle.importKey(
    'raw',
    passwordBytes,
    { name: 'PBKDF2' },
    false,
    ['deriveBits']
  );

  const derivedBits = await cryptoObj.subtle.deriveBits(
    {
      name: 'PBKDF2',
      salt: combinedSalt.buffer as ArrayBuffer,
      iterations: 100000,
      hash: 'SHA-256',
    },
    keyMaterial,
    64
  );

  const view = new DataView(derivedBits);
  const s1 = view.getUint32(0, false);
  const s2 = view.getUint32(4, false);
  return (s1 ^ s2) >>> 0;
}

/**
 * Selects an appropriate block size so the scrambled image visibly shows
 * rearranged rectangular blocks of the original image while obscuring recognition.
 */
export function chooseBlockSize(width: number, height: number): number {
  const minDim = Math.min(width, height);
  if (minDim < 16) return Math.max(1, Math.floor(minDim / 2));
  if (minDim < 64) return 4;
  if (minDim < 160) return 8;
  if (minDim < 400) return 16;
  if (minDim < 900) return 24;
  return 32;
}

/**
 * Generates an explicit bijective permutation array P of length N.
 * P[i] represents the destination index of item i under forward permutation.
 */
export function generatePermutationMap(totalItems: number, seed: number): Uint32Array {
  const prng = new DeterministicPRNG(seed);
  const P = new Uint32Array(totalItems);

  for (let i = 0; i < totalItems; i++) {
    P[i] = i;
  }

  for (let i = totalItems - 1; i > 0; i--) {
    const j = prng.nextInt(i + 1);
    const temp = P[i];
    P[i] = P[j];
    P[j] = temp;
  }

  return P;
}

function copyRect32(
  src: Uint32Array,
  dst: Uint32Array,
  stride: number,
  srcX: number,
  srcY: number,
  dstX: number,
  dstY: number,
  bw: number,
  bh: number
): void {
  for (let dy = 0; dy < bh; dy++) {
    const srcRowStart = (srcY + dy) * stride + srcX;
    const dstRowStart = (dstY + dy) * stride + dstX;
    for (let dx = 0; dx < bw; dx++) {
      dst[dstRowStart + dx] = src[srcRowStart + dx];
    }
  }
}

/**
 * Rearranges rectangular blocks of a 32-bit RGBA pixel array using a reproducible permutation.
 * Handles arbitrary width/height (including non-multiples of blockSize) while preserving exact dimensions.
 */
export function scrambleBlocks32(
  src32: Uint32Array,
  width: number,
  height: number,
  blockSize: number,
  seed: number
): Uint32Array {
  const dst32 = new Uint32Array(src32.length);
  const cols = Math.floor(width / blockSize);
  const rows = Math.floor(height / blockSize);
  const remW = width % blockSize;
  const remH = height % blockSize;

  // 1. Main grid blocks (blockSize x blockSize)
  const totalMain = cols * rows;
  if (totalMain > 0) {
    const pMain = generatePermutationMap(totalMain, seed);
    for (let idx = 0; idx < totalMain; idx++) {
      const srcCol = idx % cols;
      const srcRow = Math.floor(idx / cols);
      const dstIdx = pMain[idx];
      const dstCol = dstIdx % cols;
      const dstRow = Math.floor(dstIdx / cols);
      copyRect32(
        src32,
        dst32,
        width,
        srcCol * blockSize,
        srcRow * blockSize,
        dstCol * blockSize,
        dstRow * blockSize,
        blockSize,
        blockSize
      );
    }
  }

  // 2. Right remainder strip blocks (remW x blockSize)
  if (remW > 0 && rows > 0) {
    const pRight = generatePermutationMap(rows, (seed ^ 0x9e3779b9) >>> 0);
    const stripX = cols * blockSize;
    for (let r = 0; r < rows; r++) {
      const dstR = pRight[r];
      copyRect32(src32, dst32, width, stripX, r * blockSize, stripX, dstR * blockSize, remW, blockSize);
    }
  }

  // 3. Bottom remainder strip blocks (blockSize x remH)
  if (remH > 0 && cols > 0) {
    const pBottom = generatePermutationMap(cols, (seed ^ 0x85ebca6b) >>> 0);
    const stripY = rows * blockSize;
    for (let c = 0; c < cols; c++) {
      const dstC = pBottom[c];
      copyRect32(src32, dst32, width, c * blockSize, stripY, dstC * blockSize, stripY, blockSize, remH);
    }
  }

  // 4. Bottom-right corner (remW x remH)
  if (remW > 0 && remH > 0) {
    const cornerCount = remW * remH;
    const pCorner = generatePermutationMap(cornerCount, (seed ^ 0xc2b2ae35) >>> 0);
    const startX = cols * blockSize;
    const startY = rows * blockSize;
    for (let k = 0; k < cornerCount; k++) {
      const sx = startX + (k % remW);
      const sy = startY + Math.floor(k / remW);
      const dk = pCorner[k];
      const dx = startX + (dk % remW);
      const dy = startY + Math.floor(dk / remW);
      dst32[dy * width + dx] = src32[sy * width + sx];
    }
  }

  return dst32;
}

/**
 * Reverses the exact block rearrangement produced by scrambleBlocks32.
 */
export function unscrambleBlocks32(
  src32: Uint32Array,
  width: number,
  height: number,
  blockSize: number,
  seed: number
): Uint32Array {
  const dst32 = new Uint32Array(src32.length);
  const cols = Math.floor(width / blockSize);
  const rows = Math.floor(height / blockSize);
  const remW = width % blockSize;
  const remH = height % blockSize;

  // 1. Inverse main grid blocks
  const totalMain = cols * rows;
  if (totalMain > 0) {
    const pMain = generatePermutationMap(totalMain, seed);
    for (let idx = 0; idx < totalMain; idx++) {
      const origCol = idx % cols;
      const origRow = Math.floor(idx / cols);
      const scrambledIdx = pMain[idx];
      const scrambledCol = scrambledIdx % cols;
      const scrambledRow = Math.floor(scrambledIdx / cols);
      copyRect32(
        src32,
        dst32,
        width,
        scrambledCol * blockSize,
        scrambledRow * blockSize,
        origCol * blockSize,
        origRow * blockSize,
        blockSize,
        blockSize
      );
    }
  }

  // 2. Inverse right remainder strip
  if (remW > 0 && rows > 0) {
    const pRight = generatePermutationMap(rows, (seed ^ 0x9e3779b9) >>> 0);
    const stripX = cols * blockSize;
    for (let r = 0; r < rows; r++) {
      const scrambledR = pRight[r];
      copyRect32(src32, dst32, width, stripX, scrambledR * blockSize, stripX, r * blockSize, remW, blockSize);
    }
  }

  // 3. Inverse bottom remainder strip
  if (remH > 0 && cols > 0) {
    const pBottom = generatePermutationMap(cols, (seed ^ 0x85ebca6b) >>> 0);
    const stripY = rows * blockSize;
    for (let c = 0; c < cols; c++) {
      const scrambledC = pBottom[c];
      copyRect32(src32, dst32, width, scrambledC * blockSize, stripY, c * blockSize, stripY, blockSize, remH);
    }
  }

  // 4. Inverse bottom-right corner
  if (remW > 0 && remH > 0) {
    const cornerCount = remW * remH;
    const pCorner = generatePermutationMap(cornerCount, (seed ^ 0xc2b2ae35) >>> 0);
    const startX = cols * blockSize;
    const startY = rows * blockSize;
    for (let k = 0; k < cornerCount; k++) {
      const sx = startX + (k % remW);
      const sy = startY + Math.floor(k / remW);
      const dk = pCorner[k];
      const dx = startX + (dk % remW);
      const dy = startY + Math.floor(dk / remW);
      dst32[sy * width + sx] = src32[dy * width + dx];
    }
  }

  return dst32;
}

/**
 * Scrambles an ImageData object by rearranging its blocks.
 */
export function scrambleImageDataBlocks(
  sourceData: ImageData,
  seed: number,
  blockSize: number
): ImageData {
  const src32 = new Uint32Array(sourceData.data.buffer);
  const dst32 = scrambleBlocks32(src32, sourceData.width, sourceData.height, blockSize, seed);
  const scrambledBytes = new Uint8ClampedArray(dst32.buffer as ArrayBuffer);
  return new ImageData(scrambledBytes, sourceData.width, sourceData.height);
}

/**
 * Restores an ImageData object by reversing the block rearrangement.
 */
export function unscrambleImageDataBlocks(
  scrambledData: ImageData,
  seed: number,
  blockSize: number
): ImageData {
  const src32 = new Uint32Array(scrambledData.data.buffer);
  const dst32 = unscrambleBlocks32(src32, scrambledData.width, scrambledData.height, blockSize, seed);
  const restoredBytes = new Uint8ClampedArray(dst32.buffer as ArrayBuffer);
  return new ImageData(restoredBytes, scrambledData.width, scrambledData.height);
}

/**
 * Checks whether an ArrayBuffer starts with the 8-byte PNG signature.
 */
export function isPNGFile(buffer: ArrayBuffer): boolean {
  if (buffer.byteLength < 8) return false;
  const u8 = new Uint8Array(buffer, 0, 8);
  for (let i = 0; i < 8; i++) {
    if (u8[i] !== PNG_SIGNATURE[i]) return false;
  }
  return true;
}

/**
 * Embeds a standard PNG ancillary tEXt chunk before the IEND chunk.
 */
export function embedPNGTextChunk(
  pngBuffer: ArrayBuffer,
  keyword: string,
  text: string
): ArrayBuffer {
  if (!isPNGFile(pngBuffer)) {
    throw new Error('Invalid PNG file signature.');
  }

  const u8 = new Uint8Array(pngBuffer);
  const view = new DataView(pngBuffer);

  // Locate IEND chunk
  let offset = 8;
  let iendOffset = -1;
  while (offset + 12 <= u8.length) {
    const chunkLen = view.getUint32(offset, false);
    if (offset + 12 + chunkLen > u8.length) break;
    const type = String.fromCharCode(u8[offset + 4], u8[offset + 5], u8[offset + 6], u8[offset + 7]);
    if (type === 'IEND') {
      iendOffset = offset;
      break;
    }
    offset += 12 + chunkLen;
  }

  if (iendOffset === -1) {
    throw new Error('Malformed PNG: missing IEND chunk.');
  }

  const encoder = new TextEncoder();
  const keyBytes = encoder.encode(keyword);
  const textBytes = encoder.encode(text);
  const dataLen = keyBytes.length + 1 + textBytes.length;

  // Chunk layout: [4B len][4B "tEXt"][dataLen B][4B CRC]
  const chunkBytes = new Uint8Array(12 + dataLen);
  const chunkView = new DataView(chunkBytes.buffer);
  chunkView.setUint32(0, dataLen, false);
  chunkBytes[4] = 0x74; // 't'
  chunkBytes[5] = 0x45; // 'E'
  chunkBytes[6] = 0x58; // 'X'
  chunkBytes[7] = 0x74; // 't'
  chunkBytes.set(keyBytes, 8);
  chunkBytes[8 + keyBytes.length] = 0x00;
  chunkBytes.set(textBytes, 8 + keyBytes.length + 1);

  const crcValue = crc32(chunkBytes.subarray(4, 8 + dataLen));
  chunkView.setUint32(8 + dataLen, crcValue, false);

  const outBytes = new Uint8Array(u8.length + chunkBytes.length);
  outBytes.set(u8.subarray(0, iendOffset), 0);
  outBytes.set(chunkBytes, iendOffset);
  outBytes.set(u8.subarray(iendOffset), iendOffset + chunkBytes.length);

  return outBytes.buffer;
}

/**
 * Extracts a PNG ancillary tEXt chunk matching the given keyword.
 */
export function extractPNGTextChunk(pngBuffer: ArrayBuffer, keyword: string): string | null {
  if (!isPNGFile(pngBuffer)) return null;

  const u8 = new Uint8Array(pngBuffer);
  const view = new DataView(pngBuffer);
  const decoder = new TextDecoder();

  let offset = 8;
  while (offset + 12 <= u8.length) {
    const chunkLen = view.getUint32(offset, false);
    if (offset + 12 + chunkLen > u8.length) break;

    const type = String.fromCharCode(u8[offset + 4], u8[offset + 5], u8[offset + 6], u8[offset + 7]);

    if (type === 'tEXt') {
      const dataStart = offset + 8;
      const data = u8.subarray(dataStart, dataStart + chunkLen);

      // Verify CRC-32
      const expectedCrc = view.getUint32(dataStart + chunkLen, false);
      const actualCrc = crc32(u8.subarray(offset + 4, dataStart + chunkLen));
      if (expectedCrc === actualCrc) {
        const nullIdx = data.indexOf(0x00);
        if (nullIdx !== -1) {
          const chunkKeyword = decoder.decode(data.subarray(0, nullIdx));
          if (chunkKeyword === keyword) {
            return decoder.decode(data.subarray(nullIdx + 1));
          }
        }
      }
    }

    if (type === 'IEND') break;
    offset += 12 + chunkLen;
  }

  return null;
}

/**
 * Helper to load an image File or Blob into an HTML5 ImageData object via offscreen canvas.
 */
export async function fileToImageData(file: File | Blob): Promise<{
  imageData: ImageData;
  width: number;
  height: number;
}> {
  return new Promise((resolve, reject) => {
    const img = new Image();
    const url = URL.createObjectURL(file);

    img.onload = () => {
      URL.revokeObjectURL(url);
      const canvas = document.createElement('canvas');
      canvas.width = img.naturalWidth;
      canvas.height = img.naturalHeight;
      const ctx = canvas.getContext('2d', { willReadFrequently: true });
      if (!ctx) {
        reject(new Error('Unable to create 2D canvas context for pixel processing.'));
        return;
      }
      ctx.drawImage(img, 0, 0);
      const imageData = ctx.getImageData(0, 0, img.naturalWidth, img.naturalHeight);
      resolve({ imageData, width: img.naturalWidth, height: img.naturalHeight });
    };

    img.onerror = () => {
      URL.revokeObjectURL(url);
      reject(new Error('Failed to load image file into canvas context.'));
    };

    img.src = url;
  });
}

/**
 * Converts an ImageData object into a lossless PNG Blob.
 */
export async function imageDataToBlob(imageData: ImageData): Promise<Blob> {
  return new Promise((resolve, reject) => {
    const canvas = document.createElement('canvas');
    canvas.width = imageData.width;
    canvas.height = imageData.height;
    const ctx = canvas.getContext('2d');
    if (!ctx) {
      reject(new Error('Unable to acquire canvas context.'));
      return;
    }
    ctx.putImageData(imageData, 0, 0);
    canvas.toBlob((blob) => {
      if (blob) resolve(blob);
      else reject(new Error('Canvas toBlob conversion failed.'));
    }, 'image/png');
  });
}

/**
 * Compares two ImageData objects byte-for-byte to verify exact pixel recovery.
 */
export function verifyExactPixelMatch(a: ImageData, b: ImageData): boolean {
  if (a.width !== b.width || a.height !== b.height) return false;
  if (a.data.length !== b.data.length) return false;
  const a32 = new Uint32Array(a.data.buffer);
  const b32 = new Uint32Array(b.data.buffer);
  for (let i = 0; i < a32.length; i++) {
    if (a32[i] !== b32[i]) return false;
  }
  return true;
}
