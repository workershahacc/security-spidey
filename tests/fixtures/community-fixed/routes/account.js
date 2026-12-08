import bcrypt from 'bcrypt';
import { Router } from 'express';
import { rateLimit } from 'express-rate-limit';
import { db, requireUser } from '../lib.js';

const router = Router();
const loginLimit = rateLimit({ windowMs: 15 * 60_000, limit: 10 });

router.post('/api/login', loginLimit, async (req, res) => {
  const { email, password } = req.body;
  const user = await db.users.findOne({ email });
  const ok = user && (await bcrypt.compare(password, user.hash));
  if (!ok) return res.status(401).send('Wrong email or password');
  res.cookie('session', await db.sessions.create(user.id), { httpOnly: true, secure: true, sameSite: 'lax' });
  res.send('ok');
});

router.post('/api/profile', requireUser, async (req, res) => {
  const { displayName, bio } = req.body;
  await db.users.updateOne({ id: req.user.id }, { $set: { displayName: String(displayName).slice(0, 80), bio: String(bio).slice(0, 500) } });
  res.send('ok');
});

router.post('/api/settings', requireUser, async (req, res) => {
  await db.users.updateOne({ id: req.user.id }, { $set: { theme: req.body.theme === 'dark' ? 'dark' : 'light' } });
  res.send('ok');
});

export default router;
