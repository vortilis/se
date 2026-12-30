<script setup lang="ts">
/**
 * KubectlRuleEditor — picks one kubectl rule: off, admins only,
 * everyone who sees the cluster, or members of groups (typed as the identity
 * provider sends them, Enter adds one). With `defaultLabel` it also offers
 * "Default" (model null): the cluster follows its provider's default rule.
 *
 * Used by the visibility edit dialog (one cluster), the bulk kubectl dialog
 * (many clusters) and the default access dialog of the Cluster visibility tab.
 */
import { computed, ref } from 'vue'
import { X } from 'lucide-vue-next'
import { Input } from '@/components/ui/input'
import { RadioGroup, RadioGroupItem } from '@/components/ui/radio-group'
import type { KubectlMode, KubectlRule } from '@/enterprise/services/adapters/types-kube-access'

const props = defineProps<{
  /** null = the provider's default (only with defaultLabel). */
  modelValue: KubectlRule | null
  /** Offers "Default"; the text says what the default is. */
  defaultLabel?: string
  /** Another name for that option (the hub-wide default itself: "Leave as is"). */
  defaultTitle?: string
  /** Unique per editor on a page: radio ids. */
  idPrefix: string
}>()

const emit = defineEmits<{ 'update:modelValue': [value: KubectlRule | null] }>()

const OPTIONS: { mode: KubectlMode; label: string; hint: string }[] = [
  { mode: 'all-authenticated', label: 'Everyone who sees the cluster', hint: 'kubectl follows cluster visibility.' },
  { mode: 'groups', label: 'Members of groups', hint: 'Users in at least one of the listed groups (and admins).' },
  { mode: 'admin-only', label: 'Admins only', hint: 'Nobody but administrators.' },
  { mode: 'off', label: 'Off', hint: 'Nobody, administrators included.' },
]

const groupInput = ref('')
const selected = computed(() => (props.modelValue ? props.modelValue.mode : 'default'))
const groups = computed(() => props.modelValue?.groups ?? [])

function choose(value: string | number): void {
  const mode = String(value)
  if (mode === 'default') emit('update:modelValue', null)
  else emit('update:modelValue', { mode: mode as KubectlMode, groups: mode === 'groups' ? [...groups.value] : [] })
}

function addGroup(): void {
  const group = groupInput.value
  if (group === '' || !props.modelValue) return
  if (!groups.value.includes(group)) emit('update:modelValue', { mode: 'groups', groups: [...groups.value, group] })
  groupInput.value = ''
}

function removeGroup(group: string): void {
  emit('update:modelValue', { mode: 'groups', groups: groups.value.filter(g => g !== group) })
}

/** Enter in the group input adds the group (outside a dialog). */
function onEnter(event: KeyboardEvent): void {
  if (groupInput.value === '') return
  event.preventDefault()
  addGroup()
}

/**
 * Adds a typed group; true when there was one. A dialog's Enter handler runs
 * first (the keyboard manager listens in the capture phase), so the dialog
 * calls this before saving: Enter adds the group, the next Enter saves.
 */
function commitPendingGroup(): boolean {
  if (props.modelValue?.mode !== 'groups' || groupInput.value === '') return false
  addGroup()
  return true
}

defineExpose({ commitPendingGroup })
</script>

<template>
  <div class="space-y-2">
    <RadioGroup :model-value="selected" class="gap-2" @update:model-value="choose">
      <div v-if="defaultLabel" class="flex items-start gap-2">
        <RadioGroupItem :id="`${idPrefix}-default`" value="default" class="mt-0.5" />
        <label :for="`${idPrefix}-default`" class="cursor-pointer text-sm">
          <span class="font-medium">{{ defaultTitle ?? 'Default' }}</span>
          <span class="block text-xs text-muted-foreground">{{ defaultLabel }}</span>
        </label>
      </div>
      <div v-for="option in OPTIONS" :key="option.mode" class="flex items-start gap-2">
        <RadioGroupItem :id="`${idPrefix}-${option.mode}`" :value="option.mode" class="mt-0.5" />
        <label :for="`${idPrefix}-${option.mode}`" class="cursor-pointer text-sm">
          <span class="font-medium">{{ option.label }}</span>
          <span class="block text-xs text-muted-foreground">{{ option.hint }}</span>
        </label>
      </div>
    </RadioGroup>

    <div v-if="modelValue?.mode === 'groups'" class="space-y-2" :data-testid="`${idPrefix}-groups`">
      <div class="flex flex-wrap gap-1">
        <span v-for="group in groups" :key="group" class="inline-flex items-center gap-1 rounded-xs bg-muted px-1.5 py-0.5 text-xs">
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
        aria-label="Group that may use kubectl"
        :data-testid="`${idPrefix}-group-input`"
        @keydown.enter="onEnter"
      />
    </div>
  </div>
</template>
