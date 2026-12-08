import bcrypt from 'bcrypt';
import { Router } from 'express';
import { db, requireUser } from '../lib.js';

const router = Router();

// Planted: no limit on guesses, and the answer reveals which emails have accounts.
router.post('/api/login', async (req, res) => {
  const { email, password } = req.body;
  const user = await db.users.findOne({ email });
  if (!user) return res.status(404).send('No account with that email');
  if (!(await bcrypt.compare(password, user.hash))) return res.status(401).send('Wrong password');
  res.cookie('session', await db.sessions.create(user.id));
  res.send('ok');
});

// Planted: the whole body is written, so a user can set any field.
router.post('/api/profile', requireUser, async (req, res) => {
  await db.users.updateOne({ id: req.user.id }, { $set: { ...req.body } });
  res.send('ok');
});

// Planted: the role comes from the request.
router.post('/api/settings', requireUser, async (req, res) => {
  await db.users.updateOne({ id: req.user.id }, { $set: { theme: req.body.theme, role: req.body.role } });
  res.send('ok');
});

export default router;
