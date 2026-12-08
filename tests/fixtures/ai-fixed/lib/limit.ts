import { Ratelimit } from '@upstash/ratelimit';

export const ratelimit = new Ratelimit({ limiter: Ratelimit.slidingWindow(20, '1 d') });
