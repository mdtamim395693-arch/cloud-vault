export const V2_MAGIC = new TextEncoder().encode("SCVAULT2");
export const V2_DEFAULT_CHUNK_SIZE = 262144; // 256 KB
export const V2_SALT_LEN = 16;
export const V2_NONCE_PREFIX_LEN = 8;
export const V2_TAG_LEN = 16;
export const V2_FIXED_PREFIX_LEN = 48; // 8 + 4 + 16 + 8 + 8 + 4
export const V2_PBKDF2_ITERATIONS = 600000;
const HKDF_INFO = new TextEncoder().encode("scvault2-file");
const BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

function toBase64(bytes) {
  let binary = "";
  const arr = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  for (let i = 0; i < arr.length; i++) binary += String.fromCharCode(arr[i]);
  return btoa(binary);
}

function fromBase64(b64) {
  const binary = atob(b64);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i);
  return out;
}

export function isV2Bytes(bufferOrBytes) {
  const bytes = bufferOrBytes instanceof Uint8Array ? bufferOrBytes : new Uint8Array(bufferOrBytes);
  if (bytes.byteLength < V2_MAGIC.byteLength) return false;
  for (let i = 0; i < V2_MAGIC.byteLength; i++) {
    if (bytes[i] !== V2_MAGIC[i]) return false;
  }
  return true;
}

async function derivePasswordKEK(password, saltBytes, iterations) {
  const keyMaterial = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(password),
    "PBKDF2",
    false,
    ["deriveKey"]
  );
  return crypto.subtle.deriveKey(
    { name: "PBKDF2", salt: saltBytes, iterations, hash: "SHA-256" },
    keyMaterial,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"]
  );
}

async function deriveRecoveryKEK(recoveryKey) {
  const normalized = recoveryKey.toUpperCase().replace(/[^A-Z0-9]/g, "");
  const digest = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(`SCVAULT2-RECOVERY:${normalized}`)
  );
  return crypto.subtle.importKey("raw", digest, { name: "AES-GCM" }, false, ["encrypt", "decrypt"]);
}

function generateRecoveryKey() {
  const rnd = crypto.getRandomValues(new Uint8Array(32));
  let chars = "";
  for (let i = 0; i < 32; i++) chars += BASE32_ALPHABET[rnd[i] & 0x1f];
  const groups = [];
  for (let i = 0; i < 32; i += 4) groups.push(chars.slice(i, i + 4));
  return groups.join("-");
}

async function wrapMasterKey(masterKeyBytes, kek) {
  const nonce = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv: nonce, tagLength: 128 },
    kek,
    masterKeyBytes
  );
  return { nonce: toBase64(nonce), ciphertext: toBase64(new Uint8Array(ct)) };
}

async function unwrapMasterKeyBlob(blob, kek) {
  const nonce = fromBase64(blob.nonce);
  const ct = fromBase64(blob.ciphertext);
  try {
    const plain = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: nonce, tagLength: 128 },
      kek,
      ct
    );
    return new Uint8Array(plain);
  } catch {
    throw new Error("Wrong password or recovery key.");
  }
}

export async function createMasterKeyEnvelope(password, iterations = V2_PBKDF2_ITERATIONS) {
  if (!password || password.length < 6) {
    throw new Error("Password must be at least 6 characters.");
  }
  const masterKeyBytes = crypto.getRandomValues(new Uint8Array(32));
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const recoveryKey = generateRecoveryKey();

  const pwKek = await derivePasswordKEK(password, salt, iterations);
  const recKek = await deriveRecoveryKEK(recoveryKey);

  const passwordWrappedKey = await wrapMasterKey(masterKeyBytes, pwKek);
  const recoveryWrappedKey = await wrapMasterKey(masterKeyBytes, recKek);

  const envelope = {
    version: 2,
    kdf: "pbkdf2-sha256",
    iterations,
    salt: toBase64(salt),
    passwordWrappedKey,
    recoveryWrappedKey,
  };
  return { envelope, masterKeyBytes, recoveryKey };
}

export async function unwrapMasterKeyWithPassword(envelope, password) {
  if (!envelope || envelope.version !== 2) throw new Error("Invalid masterkey.scvault format.");
  const salt = fromBase64(envelope.salt);
  const pwKek = await derivePasswordKEK(password, salt, envelope.iterations || V2_PBKDF2_ITERATIONS);
  return unwrapMasterKeyBlob(envelope.passwordWrappedKey, pwKek);
}

export async function unwrapMasterKeyWithRecovery(envelope, recoveryKey) {
  if (!envelope || envelope.version !== 2) throw new Error("Invalid masterkey.scvault format.");
  const recKek = await deriveRecoveryKEK(recoveryKey);
  return unwrapMasterKeyBlob(envelope.recoveryWrappedKey, recKek);
}

export async function rewrapMasterKeyWithNewPassword(envelope, masterKeyBytes, newPassword) {
  if (!newPassword || newPassword.length < 6) {
    throw new Error("New password must be at least 6 characters.");
  }
  const newSalt = crypto.getRandomValues(new Uint8Array(16));
  const newKek = await derivePasswordKEK(newPassword, newSalt, V2_PBKDF2_ITERATIONS);
  const newWrapped = await wrapMasterKey(masterKeyBytes, newKek);
  return {
    version: 2,
    kdf: "pbkdf2-sha256",
    iterations: V2_PBKDF2_ITERATIONS,
    salt: toBase64(newSalt),
    passwordWrappedKey: newWrapped,
    recoveryWrappedKey: envelope.recoveryWrappedKey,
  };
}

export async function deriveV2FileKey(masterKeyBytes, fileSalt) {
  const ikm = await crypto.subtle.importKey("raw", masterKeyBytes, "HKDF", false, ["deriveKey"]);
  return crypto.subtle.deriveKey(
    { name: "HKDF", hash: "SHA-256", salt: fileSalt, info: HKDF_INFO },
    ikm,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"]
  );
}

function makeNonce(noncePrefix, indexUint32) {
  const out = new Uint8Array(12);
  out.set(noncePrefix, 0);
  const dv = new DataView(out.buffer);
  dv.setUint32(8, indexUint32 >>> 0, false);
  return out;
}

function makeChunkAAD(fileSalt, indexUint32) {
  const out = new Uint8Array(V2_SALT_LEN + 4);
  out.set(fileSalt, 0);
  const dv = new DataView(out.buffer);
  dv.setUint32(V2_SALT_LEN, indexUint32 >>> 0, false);
  return out;
}

export async function encryptV2Bytes(fileBytes, filename, mimeType, masterKeyBytes, chunkSize = V2_DEFAULT_CHUNK_SIZE) {
  const plain = fileBytes instanceof Uint8Array ? fileBytes : new Uint8Array(fileBytes);
  const fileSalt = crypto.getRandomValues(new Uint8Array(V2_SALT_LEN));
  const noncePrefix = crypto.getRandomValues(new Uint8Array(V2_NONCE_PREFIX_LEN));
  const fileKey = await deriveV2FileKey(masterKeyBytes, fileSalt);

  const metaJson = new TextEncoder().encode(
    JSON.stringify({ name: filename, mime: mimeType || "application/octet-stream" })
  );
  const metaNonce = makeNonce(noncePrefix, 0xffffffff);
  const encMetaBuf = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv: metaNonce, additionalData: V2_MAGIC, tagLength: 128 },
    fileKey,
    metaJson
  );
  const encMeta = new Uint8Array(encMetaBuf);

  const header = new Uint8Array(V2_FIXED_PREFIX_LEN + encMeta.byteLength);
  const hView = new DataView(header.buffer);
  header.set(V2_MAGIC, 0);
  hView.setUint32(8, chunkSize, false);
  header.set(fileSalt, 12);
  header.set(noncePrefix, 28);
  hView.setBigUint64(36, BigInt(plain.byteLength), false);
  hView.setUint32(44, encMeta.byteLength, false);
  header.set(encMeta, V2_FIXED_PREFIX_LEN);

  const chunks = [header];
  let totalLen = header.byteLength;
  let offset = 0;
  let chunkIndex = 0;

  while (offset < plain.byteLength) {
    const end = Math.min(offset + chunkSize, plain.byteLength);
    const slice = plain.subarray(offset, end);
    const nonce = makeNonce(noncePrefix, chunkIndex);
    const aad = makeChunkAAD(fileSalt, chunkIndex);
    const encChunkBuf = await crypto.subtle.encrypt(
      { name: "AES-GCM", iv: nonce, additionalData: aad, tagLength: 128 },
      fileKey,
      slice
    );
    const encChunk = new Uint8Array(encChunkBuf);
    chunks.push(encChunk);
    totalLen += encChunk.byteLength;
    offset = end;
    chunkIndex++;
  }

  const out = new Uint8Array(totalLen);
  let pos = 0;
  for (const c of chunks) {
    out.set(c, pos);
    pos += c.byteLength;
  }
  return out;
}

export async function parseV2Header(prefixBuffer, masterKeyBytes) {
  const bytes = prefixBuffer instanceof Uint8Array ? prefixBuffer : new Uint8Array(prefixBuffer);
  if (bytes.byteLength < V2_FIXED_PREFIX_LEN || !isV2Bytes(bytes)) {
    throw new Error("Invalid SCVAULT2 header.");
  }
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const chunkSize = view.getUint32(8, false);
  const fileSalt = bytes.slice(12, 28);
  const noncePrefix = bytes.slice(28, 36);
  const plaintextSize = Number(view.getBigUint64(36, false));
  const metaCipherLen = view.getUint32(44, false);
  const headerEndOffset = V2_FIXED_PREFIX_LEN + metaCipherLen;

  if (bytes.byteLength < headerEndOffset) {
    throw new Error("Incomplete SCVAULT2 header prefix.");
  }

  const encMeta = bytes.slice(V2_FIXED_PREFIX_LEN, headerEndOffset);
  const fileKey = await deriveV2FileKey(masterKeyBytes, fileSalt);
  const metaNonce = makeNonce(noncePrefix, 0xffffffff);

  let metaPlainBuf;
  try {
    metaPlainBuf = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: metaNonce, additionalData: V2_MAGIC, tagLength: 128 },
      fileKey,
      encMeta
    );
  } catch {
    throw new Error("Wrong Master Key or corrupted SCVAULT2 metadata.");
  }

  const meta = JSON.parse(new TextDecoder().decode(metaPlainBuf));
  return {
    chunkSize,
    fileSalt,
    noncePrefix,
    plaintextSize,
    filename: meta.name,
    mimeType: meta.mime || "application/octet-stream",
    headerEndOffset,
    fileKey,
  };
}

export async function decryptV2Chunk(encChunkBytes, chunkIndex, header) {
  const nonce = makeNonce(header.noncePrefix, chunkIndex);
  const aad = makeChunkAAD(header.fileSalt, chunkIndex);
  const plainBuf = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: nonce, additionalData: aad, tagLength: 128 },
    header.fileKey,
    encChunkBytes
  );
  return new Uint8Array(plainBuf);
}

export async function decryptV2Full(vaultBuffer, masterKeyBytes) {
  const bytes = vaultBuffer instanceof Uint8Array ? vaultBuffer : new Uint8Array(vaultBuffer);
  const header = await parseV2Header(bytes, masterKeyBytes);
  if (header.plaintextSize === 0) {
    return { filename: header.filename, mimeType: header.mimeType, data: new Uint8Array(0) };
  }

  const out = new Uint8Array(header.plaintextSize);
  const stride = header.chunkSize + V2_TAG_LEN;
  const chunkCount = Math.ceil(header.plaintextSize / header.chunkSize);

  for (let i = 0; i < chunkCount; i++) {
    const plainStart = i * header.chunkSize;
    const plainLen = Math.min(header.chunkSize, header.plaintextSize - plainStart);
    const encStart = header.headerEndOffset + i * stride;
    const encEnd = encStart + plainLen + V2_TAG_LEN;
    const encChunk = bytes.subarray(encStart, encEnd);
    const plainChunk = await decryptV2Chunk(encChunk, i, header);
    out.set(plainChunk, plainStart);
  }

  return { filename: header.filename, mimeType: header.mimeType, data: out };
}
