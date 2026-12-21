import type { Env } from '../../../server/env';
import { deleteCapsule, getMeta } from '../../../server/core';

export const onRequestGet: PagesFunction<Env> = (ctx) => getMeta(ctx.env, String(ctx.params.id));
export const onRequestDelete: PagesFunction<Env> = (ctx) => deleteCapsule(ctx.env, ctx.request, String(ctx.params.id));
