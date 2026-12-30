<script setup lang="ts">
/**
 * VisibilityPolicyForm — who sees a cluster: all signed-in users, members of
 * named groups, or admins only. Shared by the dialog of one cluster, the
 * dialog of many and the one of the hub-wide default (EditVisibilityDialog,
 * BulkVisibilityDialog, DefaultAccessDialog). With `unset` it also offers "no
 * policy here", mode UNSPECIFIED, which is never sent: the dialog resets
 * instead. Group names are
 * typed as the identity provider sends them (Scout compares exactly) and kept
 * verbatim: validation rejects surrounding spaces rather than trimming them
 * away. The admin's own groups are offered as suggestions, since Scout has no
 * list of the IdP's groups.
 */
import { computed, ref } from 'vue'
import { X } from 'lucide-vue-next'
import { Input } from '@/components/ui/input'
import { RadioGroup, RadioGroupItem } from '@/components/ui/radio-group'
import { useSessionStore } from '@/enterprise/stores/sessionStore'
import type { ClusterVisibilityMode } from '@/enterprise/services/adapters/types-visibility'

const props = defineProps<{
  /** Prefix of the radio ids: two forms on one page must not share them. */
  idPrefix: string
  /** Offers mode UNSPECIFIED under this name: what applies without a policy here. */
  unset?: { label: string; hint: string }
}>()

const mode = defineModel<ClusterVisibilityMode>('mode', { required: true })
const groups = defineModel<string[]>('groups', { required: true })
/** The admin added a group: a dialog drops the message of a refused save. */
const emit = defineEmits<{ groupAdded: [] }>()

const MODE_OPTIONS: { mode: ClusterVisibilityMode; label: string; hint: string }[] = [
  { mode: 'CLUSTER_VISIBILITY_MODE_ALL_AUTHENTICATED', label: 'All signed-in users', hint: 'Everyone who can sign in to VorPilot.' },
  { mode: 'CLUSTER_VISIBILITY_MODE_GROUPS', label: 'Members of groups', hint: 'Users in at least one of the listed groups.' },
  { mode: 'CLUSTER_VISIBILITY_MODE_ADMIN_ONLY', label: 'Admins only', hint: 'Nobody but administrators.' },
]

const options = computed(() => props.unset
  ? [{ mode: 'CLUSTER_VISIBILITY_MODE_UNSPECIFIED' as ClusterVisibilityMode, ...props.unset }, ...MODE_OPTIONS]
  : MODE_OPTIONS)

const sessionStore = useSessionStore()
const groupInput = ref('')
const suggestions = computed(() => sessionStore.groups.filter(group => !groups.value.includes(group)))

function addGroup(group: string): void {
  if (!groups.value.includes(group)) groups.value = [...groups.value, group]
  emit('groupAdded')
}

function removeGroup(group: string): void {
  groups.value = groups.value.filter(g => g !== group)
}

/** Adds the typed group if there is one; true when Enter was used up for it. */
function commitPendingGroup(): boolean {
  if (mode.value !== 'CLUSTER_VISIBILITY_MODE_GROUPS' || groupInput.value === '') return false
  addGroup(groupInput.value)
  groupInput.value = ''
  return true
}

/** Empties the group input when the form is filled again. */
function clearInput(): void {
  groupInput.value = ''
}

defineExpose({ commitPendingGroup, clearInput })
</script>

<template>
  <div class="space-y-4">
    <RadioGroup
      :model-value="mode"
      class="gap-3"
      @update:model-value="(v: string | number) => { mode = String(v) as ClusterVisibilityMode }"
    >
      <div v-for="option in options" :key="option.mode" class="flex items-start gap-2">
        <RadioGroupItem :id="`${props.idPrefix}-${option.mode}`" :value="option.mode" class="mt-0.5" />
        <label :for="`${props.idPrefix}-${option.mode}`" class="cursor-pointer text-sm">
          <span class="font-medium">{{ option.label }}</span>
          <span class="block text-xs text-muted-foreground">{{ option.hint }}</span>
        </label>
      </div>
    </RadioGroup>

    <div v-if="mode === 'CLUSTER_VISIBILITY_MODE_GROUPS'" class="space-y-2" data-testid="visibility-groups">
      <div class="flex flex-wrap gap-1">
        <span
          v-for="group in groups"
          :key="group"
          class="inline-flex items-center gap-1 rounded-xs bg-muted px-1.5 py-0.5 text-xs"
        >
          {{ group }}
          <button type="button" class="text-muted-foreground hover:text-foreground" :aria-label="`Remove ${group}`" @click="removeGroup(group)">
            <X class="size-3" />
          </button>
        </span>
        <span v-if="groups.length === 0" class="text-xs text-muted-foreground">No groups yet.</span>
      </div>
      <Input
        v-model="groupInput"
        placeholder="Group name as the identity provider sends it; Enter adds it"
        aria-label="Group that sees the cluster"
        data-testid="visibility-group-input"
      />
      <div v-if="suggestions.length > 0" class="flex flex-wrap items-center gap-1 text-xs text-muted-foreground">
        <span>Your groups:</span>
        <button
          v-for="group in suggestions"
          :key="group"
          type="button"
          class="rounded-xs border px-1.5 py-0.5 hover:bg-muted"
          @click="addGroup(group)"
        >{{ group }}</button>
      </div>
    </div>
  </div>
</template>
