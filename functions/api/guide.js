// POST /api/guide
// Receives the "What to wear" guide sign-up on /individuals and saves the email
// address to the Guide Sign-ups table. One row per address: signing up again
// updates the date and never touches "Opted out".
// Uses the same encrypted Cloudflare Pages variables as the contact form:
//   AIRTABLE_TOKEN, TURNSTILE_SECRET

const BASE_ID = "appxz89GW103YI3J8";
const TABLE_ID = "tblpNjZFrDsA5WWvz";

const json = (status, body) =>
  new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json", "Cache-Control": "no-store" },
  });

const clean = (v, max) =>
  typeof v === "string" ? v.trim().slice(0, max) : "";

// Same behavior as the contact form: skip the check if no secret is set or
// Cloudflare is unreachable, reject a missing or failed token otherwise.
async function verifyTurnstile(token, secret, ip) {
  if (!secret) {
    console.warn("TURNSTILE_SECRET is not set, skipping bot verification");
    return true;
  }
  if (!token) return false;
  try {
    const body = new FormData();
    body.append("secret", secret);
    body.append("response", token);
    if (ip) body.append("remoteip", ip);
    const res = await fetch(
      "https://challenges.cloudflare.com/turnstile/v0/siteverify",
      { method: "POST", body }
    );
    const out = await res.json();
    return out.success === true;
  } catch (err) {
    console.error("Turnstile verification call failed", err);
    return true;
  }
}

export async function onRequestPost({ request, env }) {
  if (!env.AIRTABLE_TOKEN) {
    console.error("AIRTABLE_TOKEN is not set");
    return json(500, { ok: false, error: "server_not_configured" });
  }

  let data;
  try {
    data = await request.json();
  } catch {
    data = null;
  }
  if (!data || typeof data !== "object") {
    return json(400, { ok: false, error: "bad_request" });
  }

  // No honeypot here on purpose: browser autofill can fill a hidden field, and
  // the sign-up would be lost while the visitor sees success. Turnstile covers bots.

  const email = clean(data.email, 200).toLowerCase();
  if (!/^[^\s@,;]+@[^\s@,;]+\.[^\s@,;]{2,}$/.test(email)) {
    return json(400, { ok: false, error: "bad_email" });
  }

  const passed = await verifyTurnstile(
    clean(data.turnstileToken, 4000),
    env.TURNSTILE_SECRET,
    request.headers.get("CF-Connecting-IP")
  );
  if (!passed) return json(403, { ok: false, error: "verification_failed" });

  try {
    const res = await fetch(
      `https://api.airtable.com/v0/${BASE_ID}/${TABLE_ID}`,
      {
        method: "PATCH",
        headers: {
          Authorization: `Bearer ${env.AIRTABLE_TOKEN}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          performUpsert: { fieldsToMergeOn: ["Email"] },
          records: [
            {
              fields: {
                Email: email,
                "Last signed up": new Date().toISOString(),
                Source: "Individuals page",
              },
            },
          ],
        }),
      }
    );
    if (!res.ok) {
      console.error("Airtable rejected the sign-up", res.status, await res.text());
      return json(502, { ok: false, error: "upstream_error" });
    }
    return json(200, { ok: true });
  } catch (err) {
    console.error("Request to Airtable failed", err);
    return json(502, { ok: false, error: "upstream_error" });
  }
}
