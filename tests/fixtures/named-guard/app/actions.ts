'use server';

import { requireViewer } from '../lib/session';

export async function rename(formData: FormData) {
  const viewer = await requireViewer(env, request);
  await db.insert({ owner: viewer.id });
}

export async function leaveNote(formData: FormData) {
  await db.insert({ text: formData.get('text') });
}
