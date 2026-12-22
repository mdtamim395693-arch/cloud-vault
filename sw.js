const CACHE_NAME = "cloud-vault-v10";
const SW_STREAM_VERSION = 10;
const ASSETS = [
  "./",
  "./index.html",
  "./vault-crypto.js",
  "./vault-crypto-v2.js",
  "./drive-client.js",
  "./manifest.webmanifest",
];

// In-memory streaming session (NEVER persisted to disk; wiped on Lock)
let swSession = null; // { accessToken: string, masterKeyBytes: Uint8Array }
const headerCache = new Map(); // fileId -> parsed SCVAULT2 header + derived CryptoKey

const V2_MAGIC = new TextEncoder().encode("SCVAULT2");
const HKDF_INFO = new TextEncoder().encode("scvault2-file");
const V2_TAG_LEN = 16;
const V2_FIXED_PREFIX_LEN = 48;

self.addEventListener("install", (event) => {
  event.waitUntil(
    caches.open(CACHE_NAME).then((cache) => cache.addAll(ASSETS))
  );
  self.skipWaiting();
});

self.addEventListener("activate", (event) => {
  event.waitUntil(
    caches.keys().then((keys) =>
      Promise.all(keys.filter((k) => k !== CACHE_NAME).map((k) => caches.delete(k)))
    )
  );
  self.clients.claim();
});

self.addEventListener("message", (event) => {
  const msg = event.data;
  if (!msg || !msg.type) return;
  if (msg.type === "SET_SESSION") {
    swSession = {
      accessToken: msg.accessToken,
      masterKeyBytes: new Uint8Array(msg.masterKeyBytes),
    };
    headerCache.clear();
    if (event.ports && event.ports[0]) {
      event.ports[0].postMessage({ ok: true, version: SW_STREAM_VERSION });
    }
  } else if (msg.type === "CLEAR_SESSION") {
    swSession = null;
    headerCache.clear();
    if (event.ports && event.ports[0]) {
      event.ports[0].postMessage({ ok: true });
    }
  }
});

function makeNonce(prefix, indexUint32) {
  const out = new Uint8Array(12);
  out.set(prefix, 0);
  new DataView(out.buffer).setUint32(8, indexUint32 >>> 0, false);
  return out;
}

function makeChunkAAD(fileSalt, indexUint32) {
  const out = new Uint8Array(20);
  out.set(fileSalt, 0);
  new DataView(out.buffer).setUint32(16, indexUint32 >>> 0, false);
  return out;
}

async function fetchDriveRange(fileId, start, end) {
  const url = `https://www.googleapis.com/drive/v3/files/${encodeURIComponent(fileId)}?alt=media`;
  const res = await fetch(url, {
    headers: {
      Authorization: `Bearer ${swSession.accessToken}`,
      Range: `bytes=${start}-${end}`,
    },
  });
  if (!res.ok && res.status !== 206) {
    throw new Error(`Drive range fetch failed (${res.status})`);
  }
  return new Uint8Array(await res.arrayBuffer());
}

async function getOrLoadV2Header(fileId) {
  if (headerCache.has(fileId)) return headerCache.get(fileId);

  const prefix = await fetchDriveRange(fileId, 0, 4095);
  if (prefix.byteLength < V2_FIXED_PREFIX_LEN) throw new Error("Header too short");
  for (let i = 0; i < 8; i++) {
    if (prefix[i] !== V2_MAGIC[i]) throw new Error("Not SCVAULT2");
  }

  const view = new DataView(prefix.buffer, prefix.byteOffset, prefix.byteLength);
  const chunkSize = view.getUint32(8, false);
  const fileSalt = prefix.slice(12, 28);
  const noncePrefix = prefix.slice(28, 36);
  const plaintextSize = Number(view.getBigUint64(36, false));
  const metaCipherLen = view.getUint32(44, false);
  const headerEndOffset = V2_FIXED_PREFIX_LEN + metaCipherLen;

  let fullPrefix = prefix;
  if (prefix.byteLength < headerEndOffset) {
    fullPrefix = await fetchDriveRange(fileId, 0, headerEndOffset - 1);
  }

  const ikm = await crypto.subtle.importKey("raw", swSession.masterKeyBytes, "HKDF", false, ["deriveKey"]);
  const fileKey = await crypto.subtle.deriveKey(
    { name: "HKDF", hash: "SHA-256", salt: fileSalt, info: HKDF_INFO },
    ikm,
    { name: "AES-GCM", length: 256 },
    false,
    ["decrypt"]
  );

  const encMeta = fullPrefix.slice(V2_FIXED_PREFIX_LEN, headerEndOffset);
  const metaNonce = makeNonce(noncePrefix, 0xffffffff);
  const metaPlainBuf = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: metaNonce, additionalData: V2_MAGIC, tagLength: 128 },
    fileKey,
    encMeta
  );
  const meta = JSON.parse(new TextDecoder().decode(metaPlainBuf));

  const parsed = {
    chunkSize,
    fileSalt,
    noncePrefix,
    plaintextSize,
    filename: meta.name,
    mimeType: meta.mime || "application/octet-stream",
    headerEndOffset,
    fileKey,
  };
  headerCache.set(fileId, parsed);
  return parsed;
}

async function handleStreamRequest(request, fileId) {
  if (!swSession || !swSession.accessToken || !swSession.masterKeyBytes) {
    return new Response("Vault locked", { status: 401 });
  }

  try {
    const header = await getOrLoadV2Header(fileId);
    const total = header.plaintextSize;
    if (total === 0) {
      return new Response(new Uint8Array(0), {
        status: 200,
        headers: { "Content-Type": header.mimeType, "Content-Length": "0" },
      });
    }

    const rangeHeader = request.headers.get("Range");
    const maxWindowBytes = header.chunkSize * 8; // Cap every 206 response to 2 MB (8 chunks) for fast start & low RAM
    let start = 0;
    let end = Math.min(total - 1, maxWindowBytes - 1);

    if (rangeHeader) {
      const m = /^bytes=(\d+)-(\d*)$/i.exec(rangeHeader.trim());
      if (m) {
        start = Number(m[1]);
        if (m[2] !== "") {
          const requestedEnd = Math.min(total - 1, Number(m[2]));
          // Keep tiny probes like 0-1 exact, but cap huge ranges like 0-50000000 to 2 MB chunks
          end = Math.min(requestedEnd, start + maxWindowBytes - 1);
        } else {
          end = Math.min(total - 1, start + maxWindowBytes - 1);
        }
      }
    }

    if (start >= total || start > end) {
      return new Response(null, {
        status: 416,
        headers: { "Content-Range": `bytes */${total}` },
      });
    }

    const firstChunk = Math.floor(start / header.chunkSize);
    const lastChunk = Math.floor(end / header.chunkSize);
    const stride = header.chunkSize + V2_TAG_LEN;

    const lastPlainStart = lastChunk * header.chunkSize;
    const lastPlainLen = Math.min(header.chunkSize, total - lastPlainStart);

    const encFetchStart = header.headerEndOffset + firstChunk * stride;
    const encFetchEnd = header.headerEndOffset + lastChunk * stride + lastPlainLen + V2_TAG_LEN - 1;

    const encBlock = await fetchDriveRange(fileId, encFetchStart, encFetchEnd);

    const outLen = end - start + 1;
    const out = new Uint8Array(outLen);
    let outPos = 0;

    for (let idx = firstChunk; idx <= lastChunk; idx++) {
      const plainChunkStart = idx * header.chunkSize;
      const plainChunkLen = Math.min(header.chunkSize, total - plainChunkStart);
      const localEncStart = (idx - firstChunk) * stride;
      const localEncEnd = localEncStart + plainChunkLen + V2_TAG_LEN;
      const encChunk = encBlock.subarray(localEncStart, localEncEnd);

      const plainBuf = await crypto.subtle.decrypt(
        {
          name: "AES-GCM",
          iv: makeNonce(header.noncePrefix, idx),
          additionalData: makeChunkAAD(header.fileSalt, idx),
          tagLength: 128,
        },
        header.fileKey,
        encChunk
      );
      const plainChunk = new Uint8Array(plainBuf);

      const sliceStart = Math.max(0, start - plainChunkStart);
      const sliceEnd = Math.min(plainChunkLen, end - plainChunkStart + 1);
      out.set(plainChunk.subarray(sliceStart, sliceEnd), outPos);
      outPos += sliceEnd - sliceStart;
    }

    return new Response(out, {
      status: 206,
      headers: {
        "Content-Type": header.mimeType,
        "Content-Range": `bytes ${start}-${end}/${total}`,
        "Content-Length": String(outLen),
        "Accept-Ranges": "bytes",
        "Cache-Control": "no-store",
      },
    });
  } catch (err) {
    return new Response(`Stream error: ${err.message}`, { status: 500 });
  }
}

self.addEventListener("fetch", (event) => {
  const url = new URL(event.request.url);
  const streamMatch = /\/stream\/([^/]+)$/.exec(url.pathname);
  if (streamMatch && event.request.method === "GET") {
    event.respondWith(handleStreamRequest(event.request, decodeURIComponent(streamMatch[1])));
    return;
  }

  if (
    event.request.method !== "GET" ||
    event.request.url.startsWith("https://www.googleapis.com") ||
    event.request.url.startsWith("https://accounts.google.com")
  ) {
    return;
  }

  // Network-first so updates go live immediately; offline fallback to cache.
  event.respondWith(
    fetch(event.request)
      .then((res) => {
        const copy = res.clone();
        caches.open(CACHE_NAME).then((cache) => cache.put(event.request, copy)).catch(() => {});
        return res;
      })
      .catch(() => caches.match(event.request))
  );
});
