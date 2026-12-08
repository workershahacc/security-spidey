import express from 'express';
import helmet from 'helmet';
import account from './routes/account.js';
import media from './routes/media.js';
import posts from './routes/posts.js';

const app = express();
app.use(helmet());
app.use(express.json());
app.use(account);
app.use(media);
app.use(posts);
app.listen(3000);
