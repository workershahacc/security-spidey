import { getServerSession } from 'next-auth';
import OpenAI from 'openai';
import { ratelimit } from '../../../lib/limit';

const openai = new OpenAI();

export async function POST(req) {
  const session = await getServerSession();
  if (!session) return new Response('Sign in', { status: 401 });
  const { success } = await ratelimit.limit(session.user.id);
  if (!success) return new Response('Daily limit reached', { status: 429 });
  const { messages } = await req.json();
  const completion = await openai.chat.completions.create({ model: 'gpt-5-mini', messages: messages.slice(-10), max_completion_tokens: 800 });
  return Response.json({ reply: completion.choices[0].message.content });
}
