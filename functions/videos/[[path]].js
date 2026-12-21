// GET /videos/*
// Cloudflare Pages answers partial ("Range") requests with the whole file, and
// Safari on iPhone and Mac needs partial responses to play video. This serves them.

export async function onRequest({ request, env }) {
  if (request.method !== "GET" && request.method !== "HEAD") {
    return new Response("Method not allowed", { status: 405 });
  }

  const range = request.headers.get("Range");
  const plain = new Headers(request.headers);
  plain.delete("Range");
  plain.delete("If-Range");
  const asset = await env.ASSETS.fetch(
    new Request(request.url, { method: request.method, headers: plain })
  );

  const headers = new Headers(asset.headers);
  headers.set("Accept-Ranges", "bytes");
  if (asset.status !== 200 || !range || request.method === "HEAD") {
    return new Response(asset.body, { status: asset.status, headers });
  }

  // One range only: "bytes=0-99", "bytes=100-" or "bytes=-100".
  const m = /^bytes=(\d*)-(\d*)$/.exec(range.trim());
  if (!m || (!m[1] && !m[2])) {
    return new Response(asset.body, { status: 200, headers });
  }

  const data = await asset.arrayBuffer();
  const size = data.byteLength;
  const start = m[1] ? Number(m[1]) : Math.max(0, size - Number(m[2]));
  const end = m[1] && m[2] ? Math.min(Number(m[2]), size - 1) : size - 1;
  if (start >= size || start > end) {
    return new Response(null, {
      status: 416,
      headers: { "Content-Range": `bytes */${size}` },
    });
  }

  headers.set("Content-Range", `bytes ${start}-${end}/${size}`);
  headers.set("Content-Length", String(end - start + 1));
  return new Response(data.slice(start, end + 1), { status: 206, headers });
}
