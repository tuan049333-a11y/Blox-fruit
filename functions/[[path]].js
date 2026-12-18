const ORIGIN = "https://blox-fruit-web.onrender.com";

export async function onRequest({ request }) {
  const incoming = new URL(request.url);
  const upstreamUrl = new URL(incoming.pathname + incoming.search, ORIGIN);

  // Forward the complete request (including cookies and Socket.IO upgrades)
  // so the existing Render server remains responsible for game logic and data.
  const upstreamRequest = new Request(upstreamUrl, request);
  return fetch(upstreamRequest);
}
