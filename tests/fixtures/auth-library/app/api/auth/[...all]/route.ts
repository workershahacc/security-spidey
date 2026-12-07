import { auth } from '../../../../lib/auth';

const handle = (req: Request) => auth.handler(req);

export { handle as GET, handle as POST };
