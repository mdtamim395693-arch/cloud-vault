const MAGIC = new TextEncoder().encode("SCVAULT1");
const SALT_LEN = 16;
const NONCE_LEN = 12;
const TAG_LEN = 16;
const PBKDF2_ITERATIONS = 200000;

async function deriveKey(password, salt) {
  const keyMaterial = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(password),
    "PBKDF2",
    false,
    ["deriveKey"]
  );
  return crypto.subtle.deriveKey(
    {
      name: "PBKDF2",
      salt,
      iterations: PBKDF2_ITERATIONS,
      hash: "SHA-256",
    },
    keyMaterial,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"]
  );
}

export async function encryptVaultBytes(fileBytes, filename, mimeType, password) {
  if (!password || password.length < 6) {
    throw new Error("Password must be at least 6 characters.");
  }

  const salt = crypto.getRandomValues(new Uint8Array(SALT_LEN));
  const nonce = crypto.getRandomValues(new Uint8Array(NONCE_LEN));
  const key = await deriveKey(password, salt);

  const metaJson = new TextEncoder().encode(
    JSON.stringify({
      name: filename,
      mime: mimeType || "application/octet-stream",
      size: fileBytes.byteLength,
    })
  );

  const plaintext = new Uint8Array(4 + metaJson.byteLength + fileBytes.byteLength);
  const view = new DataView(plaintext.buffer);
  view.setUint32(0, metaJson.byteLength, false); // big-endian
  plaintext.set(metaJson, 4);
  plaintext.set(new Uint8Array(fileBytes), 4 + metaJson.byteLength);

  const encryptedBuffer = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv: nonce, tagLength: TAG_LEN * 8 },
    key,
    plaintext
  );
  const encryptedBytes = new Uint8Array(encryptedBuffer);

  const output = new Uint8Array(MAGIC.byteLength + SALT_LEN + NONCE_LEN + encryptedBytes.byteLength);
  let offset = 0;
  output.set(MAGIC, offset); offset += MAGIC.byteLength;
  output.set(salt, offset); offset += SALT_LEN;
  output.set(nonce, offset); offset += NONCE_LEN;
  output.set(encryptedBytes, offset);
  return output;
}

export async function decryptVaultBytes(vaultBuffer, password) {
  const bytes = new Uint8Array(vaultBuffer);
  const headerLen = MAGIC.byteLength + SALT_LEN + NONCE_LEN;
  if (bytes.byteLength <= headerLen + TAG_LEN) {
    throw new Error("Not a valid .scvault file.");
  }

  for (let i = 0; i < MAGIC.byteLength; i++) {
    if (bytes[i] !== MAGIC[i]) {
      throw new Error("Not a valid .scvault file.");
    }
  }

  const salt = bytes.slice(MAGIC.byteLength, MAGIC.byteLength + SALT_LEN);
  const nonce = bytes.slice(MAGIC.byteLength + SALT_LEN, headerLen);
  const cipherAndTag = bytes.slice(headerLen);

  const key = await deriveKey(password, salt);
  let plainBuffer;
  try {
    plainBuffer = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: nonce, tagLength: TAG_LEN * 8 },
      key,
      cipherAndTag
    );
  } catch {
    throw new Error("Wrong password or corrupted file.");
  }

  const plain = new Uint8Array(plainBuffer);
  if (plain.byteLength < 4) {
    throw new Error("Corrupted vault payload.");
  }
  const view = new DataView(plain.buffer, plain.byteOffset, plain.byteLength);
  const metaLen = view.getUint32(0, false);
  if (metaLen <= 0 || plain.byteLength < 4 + metaLen) {
    throw new Error("Corrupted vault metadata.");
  }

  const metaBytes = plain.slice(4, 4 + metaLen);
  const fileData = plain.slice(4 + metaLen);
  const meta = JSON.parse(new TextDecoder().decode(metaBytes));

  return {
    filename: meta.name,
    mimeType: meta.mime || "application/octet-stream",
    data: fileData,
  };
}

export function randomVaultFilename() {
  const bytes = crypto.getRandomValues(new Uint8Array(8));
  const hex = Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
  return `${hex}.scvault`;
}
