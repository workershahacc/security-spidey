// Planted: a GET route that spends on every request.
export async function GET() {
  const res = await fetch(`https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash:generateContent?key=${process.env.GEMINI_API_KEY}`, { method: 'POST', body: JSON.stringify({ contents: [{ parts: [{ text: 'List three model names' }] }] }) });
  return Response.json(await res.json());
}
