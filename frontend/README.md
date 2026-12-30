# frontend/ — VorPilot Server's frontend extension

Placed in the open core as `frontend/src/enterprise/`. The core alone runs as Desktop or
Server CE; what VorPilot Server adds is one `FrontendExtension` (the core's
`src/extensions/types.ts`), exported by `index.ts`. The core finds it with one glob (`extensions/load.ts`) and installs it in `main.ts` on the gRPC-Web
transport only — Desktop never runs this code. The core never imports this tree (its
ESLint refuses `@/enterprise`); this tree imports the core freely (`@/…`) and itself as
`@/enterprise/…`.

The layout mirrors the core's `src/`:

| Path | What |
|---|---|
| `index.ts` | the extension: what each extension point gets |
| `edition.ts` | the deployment from the diagnostics payload: `useServerEdition` with the names and `serverLicensed` / `oidcManaged` for the code of this tree, and `seEdition`, the source behind the core's `useAppEdition`, which tells the core capabilities only; Server CE is the core's own UI without this extension |
| `identity.ts` | the source behind the core's `useIdentity`: `perUser` from `edition.ts`, the user, groups and admin status from the session store |
| `appSetup.ts`, `sessionLifecycle.ts` | App setup: the license's life and the session poll's, both handed `oidcManaged` |
| `routes.ts` | the Admins area under the core's app layout route |
| `licenseLifecycle.ts` | the license check's start/stop — App setup; nothing reacts to a license that comes or goes, the hub works either way |
| `adapterParts.ts` | the gRPC-Web adapter's parts (the caller's session — `HubSessionService.GetSession`, license, seats, agents, visibility, admin, kubeAccess, remote port-forward's Create) and its interceptors: the seat guard, then replica affinity (`services/adapters/grpcWeb-affinity.ts`: `x-cluster-id` on cluster calls, exec sessions kept on their cluster's replica) |
| `AdminsAreaMenuItem.vue`, `ConnectClusterAction.vue`, `LicenseActivateDialogHost.vue` | user menu entry, cluster switcher action, license dialog overlay |
| `features/{admin,agents,visibility,licensing,kubectl}` | the pages and components |
| `features/portforward` | remote port-forward through vorpf: the handoff (`vorpfHandoff.ts`), the dialog panel, the sessions page content and header action |
| `stores/` | `sessionStore` (the caller's session, its poll, a stale bundle's reload), `licenseStore`, `seatStore`, `agentsStore`, `clusterVisibilityStore`, `kubectlPolicyStore` |
| `lib/` | license key cache, diagnostics payload and its reading (`diagnosticsPayload.ts`), vorpf links, kubectl and visibility helpers |
| `legal/` | the License Key Terms (`license-key-terms.md`, the one copy: the License tab shows it, the site publishes it) and their parser |
| `services/adapters/` | VorPilot Server's gRPC-Web clients and their types; the types add their members to the core's `ScoutClientAdapter` by module augmentation |
| `composables/`, `components/` | `useAgentOnboarding`, `useVorpfDownloadMenu`, the `Vorpf*` components |
| `pages/` | HTML pages of the web build without the app — `kubectl-renew.html`, `kubectl-approve.html` (and their code); the core's Vite config builds every `pages/*.html` and emits it at the bundle root |

Rules:
- `index.ts` (and anything it imports at module level) must not create a Pinia store:
  the extension is installed before Pinia exists. Stores are used inside the functions
  and components handed over.
- Never create the notification store (or anything reading the edition — `useAppEdition`,
  `useIdentity`, `edition.ts`) from inside
  the license store's setup: the license store is half-built there.
- Checks, from the core's `frontend/` with this tree in place: ESLint of
  `src/enterprise`, `vue-tsc`, and vitest with `VORP_SE_TESTS=1`.
