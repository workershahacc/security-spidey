import { Router } from 'express';
import multer from 'multer';
import { useAgent } from 'request-filtering-agent';
import sharp from 'sharp';
import { db, requireUser } from '../lib.js';

const router = Router();
const upload = multer({
  dest: 'uploads/',
  limits: { fileSize: 2 * 1024 * 1024 },
  fileFilter: (req, file, done) => done(null, ['image/png', 'image/jpeg', 'image/webp'].includes(file.mimetype)),
});

// sharp drops EXIF (and GPS) by default.
router.post('/api/avatar', requireUser, upload.single('avatar'), async (req, res) => {
  await sharp(req.file.path).resize(256).toFile(`public/avatars/${req.user.id}.jpg`);
  await db.users.updateOne({ id: req.user.id }, { $set: { avatar: true } });
  res.send('ok');
});

// Private and internal addresses are refused by the agent.
router.post('/api/preview', requireUser, async (req, res) => {
  const { url } = req.body;
  if (!/^https:\/\//.test(url)) return res.status(400).send('https only');
  const page = await fetch(url, { agent: useAgent(url), redirect: 'error' });
  res.json({ title: (await page.text()).match(/<title>(.*?)<\/title>/)?.[1] });
});

export default router;
