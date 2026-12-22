const DRIVE_API = "https://www.googleapis.com/drive/v3";
const DRIVE_UPLOAD_API = "https://www.googleapis.com/upload/drive/v3";
const FOLDER_NAME = "CloudVault";
const MASTER_KEY_FILENAME = "masterkey.scvault";
const SCOPE = "https://www.googleapis.com/auth/drive.file";

let tokenClient = null;
let accessToken = null;
let folderIdCache = null;

export function isSignedIn() {
  return Boolean(accessToken);
}

export function getAccessToken() {
  return accessToken;
}

export function clearSession() {
  accessToken = null;
  folderIdCache = null;
}

export function requestDriveAccess(clientId) {
  return new Promise((resolve, reject) => {
    if (!window.google || !window.google.accounts || !window.google.accounts.oauth2) {
      reject(new Error("Google Sign-In library failed to load. Check your internet connection."));
      return;
    }
    if (!clientId || !clientId.includes(".apps.googleusercontent.com")) {
      reject(new Error("Please enter a valid Google OAuth Client ID first."));
      return;
    }

    tokenClient = window.google.accounts.oauth2.initTokenClient({
      client_id: clientId.trim(),
      scope: SCOPE,
      callback: (response) => {
        if (response.error) {
          reject(new Error(response.error_description || response.error));
          return;
        }
        accessToken = response.access_token;
        folderIdCache = null;
        resolve(accessToken);
      },
      error_callback: (err) => {
        reject(new Error(err?.message || "Google sign-in was cancelled."));
      },
    });

    tokenClient.requestAccessToken({ prompt: "" });
  });
}

async function driveFetch(url, options = {}) {
  if (!accessToken) {
    throw new Error("Not connected to Google Drive.");
  }
  const headers = new Headers(options.headers || {});
  headers.set("Authorization", `Bearer ${accessToken}`);
  const res = await fetch(url, { ...options, headers });
  if (res.status === 401) {
    accessToken = null;
    throw new Error("Google session expired. Tap Connect Google Drive again.");
  }
  if (!res.ok) {
    const text = await res.text().catch(() => "");
    throw new Error(`Google Drive error (${res.status}): ${text.slice(0, 140)}`);
  }
  return res;
}

export async function ensureVaultFolder() {
  if (folderIdCache) return folderIdCache;

  const q = encodeURIComponent(
    `name='${FOLDER_NAME}' and mimeType='application/vnd.google-apps.folder' and trashed=false`
  );
  const res = await driveFetch(`${DRIVE_API}/files?q=${q}&fields=files(id,name)&spaces=drive`);
  const data = await res.json();
  if (data.files && data.files.length > 0) {
    folderIdCache = data.files[0].id;
    return folderIdCache;
  }

  const createRes = await driveFetch(`${DRIVE_API}/files?fields=id`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      name: FOLDER_NAME,
      mimeType: "application/vnd.google-apps.folder",
    }),
  });
  const created = await createRes.json();
  folderIdCache = created.id;
  return folderIdCache;
}

export async function downloadMasterKeyEnvelope() {
  const folderId = await ensureVaultFolder();
  const q = encodeURIComponent(`name='${MASTER_KEY_FILENAME}' and '${folderId}' in parents and trashed=false`);
  const res = await driveFetch(`${DRIVE_API}/files?q=${q}&fields=files(id,name)`);
  const data = await res.json();
  if (!data.files || !data.files.length) return null;

  const fileId = data.files[0].id;
  const contentRes = await driveFetch(`${DRIVE_API}/files/${encodeURIComponent(fileId)}?alt=media`);
  const envelope = await contentRes.json();
  return { fileId, envelope };
}

export async function saveMasterKeyEnvelope(envelope, existingFileId = null) {
  const bytes = new TextEncoder().encode(JSON.stringify(envelope, null, 2));
  if (existingFileId) {
    await driveFetch(`${DRIVE_UPLOAD_API}/files/${encodeURIComponent(existingFileId)}?uploadType=media`, {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: bytes,
    });
    return existingFileId;
  }
  const created = await uploadVaultFile(MASTER_KEY_FILENAME, bytes);
  return created.id;
}

export async function listVaultFiles() {
  const folderId = await ensureVaultFolder();
  const q = encodeURIComponent(`'${folderId}' in parents and trashed=false`);
  const url = `${DRIVE_API}/files?q=${q}&fields=files(id,name,size,modifiedTime)&orderBy=modifiedTime desc&pageSize=400`;
  const res = await driveFetch(url);
  const data = await res.json();
  const all = data.files || [];
  const thumbsByBase = {};
  for (const f of all) {
    if (f.name.toLowerCase().endsWith(".scthumb")) {
      const base = f.name.slice(0, -8);
      thumbsByBase[base] = f.id;
    }
  }
  return all
    .filter((f) => {
      const lower = f.name.toLowerCase();
      return lower.endsWith(".scvault") && lower !== MASTER_KEY_FILENAME;
    })
    .map((f) => {
      const base = f.name.slice(0, -8);
      return { ...f, thumbId: thumbsByBase[base] || null };
    });
}

export async function downloadVaultByteRange(fileId, start, end) {
  const res = await driveFetch(`${DRIVE_API}/files/${encodeURIComponent(fileId)}?alt=media`, {
    headers: { Range: `bytes=${start}-${end}` },
  });
  return res.arrayBuffer();
}

export async function downloadVaultFile(fileId, onProgress = null) {
  const res = await driveFetch(`${DRIVE_API}/files/${encodeURIComponent(fileId)}?alt=media`);
  if (!onProgress || !res.body) {
    return res.arrayBuffer();
  }
  const total = Number(res.headers.get("Content-Length") || 0);
  const reader = res.body.getReader();
  const chunks = [];
  let received = 0;
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    chunks.push(value);
    received += value.byteLength;
    onProgress(received, total);
  }
  const out = new Uint8Array(received);
  let offset = 0;
  for (const c of chunks) {
    out.set(c, offset);
    offset += c.byteLength;
  }
  return out.buffer;
}

export async function uploadVaultFile(vaultFilename, encryptedUint8Array) {
  const folderId = await ensureVaultFolder();
  const boundary = "-------scvault-" + Math.random().toString(36).slice(2);
  const metadata = JSON.stringify({
    name: vaultFilename,
    parents: [folderId],
    mimeType: "application/octet-stream",
  });

  const encoder = new TextEncoder();
  const part1 = encoder.encode(
    `--${boundary}\r\nContent-Type: application/json; charset=UTF-8\r\n\r\n${metadata}\r\n` +
      `--${boundary}\r\nContent-Type: application/octet-stream\r\n\r\n`
  );
  const part3 = encoder.encode(`\r\n--${boundary}--`);

  const body = new Uint8Array(part1.byteLength + encryptedUint8Array.byteLength + part3.byteLength);
  body.set(part1, 0);
  body.set(encryptedUint8Array, part1.byteLength);
  body.set(part3, part1.byteLength + encryptedUint8Array.byteLength);

  const res = await driveFetch(`${DRIVE_UPLOAD_API}/files?uploadType=multipart&fields=id,name,size,modifiedTime`, {
    method: "POST",
    headers: {
      "Content-Type": `multipart/related; boundary=${boundary}`,
    },
    body,
  });
  return res.json();
}

export async function deleteVaultFile(fileId) {
  await driveFetch(`${DRIVE_API}/files/${encodeURIComponent(fileId)}`, {
    method: "DELETE",
  });
}
