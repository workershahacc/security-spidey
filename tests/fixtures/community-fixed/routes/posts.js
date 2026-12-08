import { Router } from 'express';
import { db, requireUser } from '../lib.js';

const router = Router();

router.post('/api/posts', requireUser, async (req, res) => {
  await db.posts.insertOne({ author: req.user.id, body: String(req.body.body).slice(0, 5000) });
  res.send('ok');
});

export default router;
