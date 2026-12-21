import type { Env } from '../../../server/env';
import { createCapsule } from '../../../server/core';

export const onRequestPost: PagesFunction<Env> = (ctx) => createCapsule(ctx.env, ctx.request);
