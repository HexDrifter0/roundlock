import type { Env } from '../../../../server/env';
import { getBlob } from '../../../../server/core';

export const onRequestGet: PagesFunction<Env> = (ctx) => getBlob(ctx.env, String(ctx.params.id));
