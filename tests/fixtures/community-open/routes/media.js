import { Router } from 'express';
import multer from 'multer';
import sharp from 'sharp';
import { db, requireUser } from '../lib.js';

const router = Router();
const upload = multer({ dest: 'uploads/' });

// Planted: any file type and size; the photo keeps its GPS data.
router.post('/api/avatar', requireUser, upload.single('avatar'), async (req, res) => {
  await sharp(req.file.path).resize(256).keepMetadata().toFile(`public/avatars/${req.user.id}.jpg`);
  await db.users.updateOne({ id: req.user.id }, { $set: { avatar: true } });
  res.send('ok');
});

// Planted: link previews fetch whatever address is posted.
router.post('/api/preview', requireUser, async (req, res) => {
  const { url } = req.body;
  const page = await fetch(url);
  res.json({ title: (await page.text()).match(/<title>(.*?)<\/title>/)?.[1] });
});

export default router;
