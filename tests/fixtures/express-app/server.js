import express from 'express';

const app = express();
app.post('/contact', async (req, res) => {
  await db.messages.insert(req.body);
  res.send('ok');
});
