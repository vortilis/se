/**
 * appSetup.ts — this extension's part of App.vue's setup (extensions/types.ts
 * appSetup): the license's life, then the session poll's.
 *
 * Both get oidcManaged (edition.ts) — whether Scout runs the deployment's own
 * user sessions — made here, in App's setup, so its refs live and die with
 * the app. The anonymous stand-in comes first: both onMounted hooks run before
 * anything awaits.
 */
import type { AppContext } from '@/extensions/types'
import { useServerEdition, type SeAppContext } from './edition'
import { licenseAppSetup } from './licenseLifecycle'
import { sessionAppSetup } from './sessionLifecycle'

export function seAppSetup(ctx: AppContext): void {
  const seCtx: SeAppContext = { ...ctx, oidcManaged: useServerEdition().oidcManaged }
  licenseAppSetup(seCtx)
  sessionAppSetup(seCtx)
}
