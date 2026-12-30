<script setup lang="ts">
/**
 * UserGroupsSignInPage — the Sign-in tab of the Admins area (/admin/sign-in):
 * on a hub with UserGroups, whether a user needs a UserGroups
 * object to sign in — the default, saved with its own button, and entries for
 * single users (an administrator who must get in whatever the job that writes the objects
 * does, or the few users who need an object), each written at once. With
 * UserGroups off the page only explains them. Scout refuses a change that
 * would keep the signed-in admin out; the page shows its reason. A stored
 * section Scout cannot read keeps out everyone without an object: the page
 * says so and lets the default be saved over it as it stands.
 */
import { computed, onMounted, ref, watch } from 'vue'
import { Ellipsis, Info, Loader2, Plus } from 'lucide-vue-next'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { RadioGroup, RadioGroupItem } from '@/components/ui/radio-group'
import {
  DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuSeparator, DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu'
import { useAgentOnboarding } from '@/enterprise/composables/useAgentOnboarding'
import { normalizeSignInUser, useUserGroupsSignInStore } from '@/enterprise/stores/userGroupsSignInStore'
import type { UserGroupsSignInMode } from '@/enterprise/services/adapters/types-admin'

const { visibilityOffered, resolving } = useAgentOnboarding()
const store = useUserGroupsSignInStore()

const MODES: { mode: UserGroupsSignInMode; label: string; hint: string }[] = [
  {
    mode: 'any',
    label: 'Everyone the identity provider lets in',
    hint: 'A user with a UserGroups object gets its groups; the others keep the identity provider\'s.',
  },
  {
    mode: 'object-required',
    label: 'Only users with a UserGroups object',
    hint: 'For an identity provider without groups: the objects your job writes are the list of who may sign in.',
  },
]

function modeLabel(mode: UserGroupsSignInMode): string {
  return mode === 'object-required' ? 'Needs an object' : 'Signs in without an object'
}

const chosenDefault = ref<UserGroupsSignInMode>('any')
const storedDefault = computed(() => store.state?.signIn.defaultMode ?? 'any')
watch(storedDefault, (mode) => { chosenDefault.value = mode }, { immediate: true })

const rows = computed(() => Object.entries(store.state?.signIn.users ?? {})
  .map(([user, mode]) => ({ user, mode }))
  .sort((a, b) => a.user.localeCompare(b.user)))

const newUser = ref('')
const addError = ref<string | null>(null)
watch(newUser, () => { addError.value = null })

async function add(mode: UserGroupsSignInMode): Promise<void> {
  const name = newUser.value.trim()
  if (!name || /\s/.test(name) || name.length > 320) {
    addError.value = 'Enter one name or email, without spaces.'
    return
  }
  const result = await store.setUser(normalizeSignInUser(name), mode)
  if (result.ok) newUser.value = ''
}

// Read on every visit, not once: the policy may have changed meanwhile (another
// admin, kubectl). What the store holds shows until the answer arrives.
function start(): void {
  if (visibilityOffered.value && !store.loading) void store.load()
}

onMounted(start)
watch(visibilityOffered, start)
</script>

<template>
  <div class="flex h-full flex-col overflow-hidden bg-background">
    <div v-if="!visibilityOffered" class="flex items-center gap-2 p-6 text-sm text-muted-foreground">
      <template v-if="resolving">
        <Loader2 class="size-4 animate-spin" />
        Loading…
      </template>
      <template v-else>Sign-in is set by the hub's administrators.</template>
    </div>

    <div v-else class="flex-1 space-y-4 overflow-y-auto p-4" data-testid="sign-in-page">
      <p
        v-if="store.error"
        class="rounded-md border border-destructive/50 bg-destructive/5 px-3 py-2 text-sm"
        data-testid="sign-in-error"
      >
        {{ store.error }}
      </p>
      <div v-if="!store.state && store.loading" class="flex items-center gap-2 text-sm text-muted-foreground">
        <Loader2 class="size-4 animate-spin" />
        Loading the sign-in policy…
      </div>

      <template v-if="store.state">
        <p v-if="!store.state.userGroupsEnabled" class="flex items-start gap-1.5 text-sm text-muted-foreground" data-testid="sign-in-off">
          <Info class="mt-0.5 size-4 shrink-0" />
          UserGroups are off on this hub (scout.userGroups.enabled), so the identity provider decides who may sign in
          and which groups they have. Turn them on to set users' groups with objects that a job of yours writes, from
          LDAP or an HR system for example.
        </p>

        <template v-else>
          <p
            v-if="store.state.invalidSection"
            class="rounded-md border border-destructive/50 bg-destructive/5 px-3 py-2 text-sm"
            data-testid="sign-in-invalid"
          >
            The stored sign-in setting cannot be read ({{ store.state.invalidSection }}), so everyone without a
            UserGroups object is kept out. Save a setting below to replace it.
          </p>
          <section class="rounded-lg border bg-card" data-testid="sign-in-default">
            <header class="border-b px-4 py-3">
              <h2 class="font-medium">Who may sign in</h2>
            </header>
            <div class="space-y-3 px-4 py-3">
              <RadioGroup
                :model-value="chosenDefault"
                class="gap-2"
                @update:model-value="(v: string | number) => { chosenDefault = String(v) === 'object-required' ? 'object-required' : 'any' }"
              >
                <div v-for="option in MODES" :key="option.mode" class="flex items-start gap-2">
                  <RadioGroupItem :id="`sign-in-${option.mode}`" :value="option.mode" class="mt-0.5" />
                  <label :for="`sign-in-${option.mode}`" class="cursor-pointer text-sm">
                    <span class="font-medium">{{ option.label }}</span>
                    <span class="block text-xs text-muted-foreground">{{ option.hint }}</span>
                  </label>
                </div>
              </RadioGroup>
              <p class="text-xs text-muted-foreground" data-testid="sign-in-caller">
                <template v-if="store.state.callerHasObject">You have a UserGroups object.</template>
                <template v-else>
                  You have no UserGroups object: to require one of everybody, add yourself below as a user who signs
                  in without one, or give yourself an object first.
                </template>
              </p>
              <Button
                size="sm"
                :disabled="store.saving || (chosenDefault === storedDefault && !store.state.invalidSection)"
                data-testid="sign-in-default-save"
                @click="store.setDefault(chosenDefault)"
              >
                <Loader2 v-if="store.saving" class="mr-1 size-4 animate-spin" />
                Save
              </Button>
            </div>
          </section>

          <section class="rounded-lg border bg-card" data-testid="sign-in-users">
            <header class="border-b px-4 py-3">
              <h2 class="font-medium">Users</h2>
              <p class="text-xs text-muted-foreground">A user's own setting, whatever the default says.</p>
            </header>
            <div class="flex flex-wrap items-center gap-2 border-b px-4 py-3">
              <Input v-model="newUser" class="h-8 w-64" placeholder="name@example.com" autocomplete="off" data-testid="sign-in-add-user" />
              <DropdownMenu>
                <DropdownMenuTrigger as-child>
                  <Button size="sm" variant="outline" :disabled="store.saving" data-testid="sign-in-add-open">
                    <Plus class="size-4" />
                    Add user
                  </Button>
                </DropdownMenuTrigger>
                <DropdownMenuContent align="start">
                  <DropdownMenuItem data-testid="sign-in-add-any" @select="add('any')">Signs in without an object</DropdownMenuItem>
                  <DropdownMenuItem data-testid="sign-in-add-required" @select="add('object-required')">Needs an object</DropdownMenuItem>
                </DropdownMenuContent>
              </DropdownMenu>
              <span v-if="addError" class="text-sm text-destructive" data-testid="sign-in-add-error">{{ addError }}</span>
            </div>
            <p v-if="rows.length === 0" class="px-4 py-4 text-sm text-muted-foreground">No user has a setting of their own.</p>
            <table v-else class="w-full text-sm">
              <tbody>
                <tr v-for="row in rows" :key="row.user" class="border-b last:border-b-0" :data-testid="`sign-in-user-${row.user}`">
                  <td class="max-w-0 truncate px-4 py-2 font-medium" :title="row.user">{{ row.user }}</td>
                  <td class="w-56 px-2 py-2 text-muted-foreground">{{ modeLabel(row.mode) }}</td>
                  <td class="w-12 px-2 py-2 text-right">
                    <DropdownMenu>
                      <DropdownMenuTrigger as-child>
                        <Button size="icon-sm" variant="ghost" :disabled="store.saving" :aria-label="`Actions for ${row.user}`">
                          <Ellipsis class="size-4" />
                        </Button>
                      </DropdownMenuTrigger>
                      <DropdownMenuContent align="end">
                        <DropdownMenuItem :disabled="row.mode === 'any'" @select="store.setUser(row.user, 'any')">Signs in without an object</DropdownMenuItem>
                        <DropdownMenuItem :disabled="row.mode === 'object-required'" @select="store.setUser(row.user, 'object-required')">Needs an object</DropdownMenuItem>
                        <DropdownMenuSeparator />
                        <DropdownMenuItem class="text-destructive" :data-testid="`sign-in-remove-${row.user}`" @select="store.setUser(row.user, null)">Use the default</DropdownMenuItem>
                      </DropdownMenuContent>
                    </DropdownMenu>
                  </td>
                </tr>
              </tbody>
            </table>
          </section>
        </template>
      </template>
    </div>
  </div>
</template>
