export const db = globalThis.db;
export function requireUser(req, res, next) {
  if (!req.user) return res.status(401).send('Sign in');
  next();
}
