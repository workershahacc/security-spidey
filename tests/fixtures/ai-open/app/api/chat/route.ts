import OpenAI from 'openai';

const openai = new OpenAI();
const tools = [{ type: 'function', function: { name: 'send_email', parameters: { type: 'object' } } }];

// Planted: no login, no limit, no length cap, and the model can call tools with user text in the prompt.
export async function POST(req) {
  const { messages } = await req.json();
  const completion = await openai.chat.completions.create({ model: 'gpt-5-mini', messages, tools });
  return Response.json({ reply: completion.choices[0].message });
}
