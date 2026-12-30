<script setup lang="ts">
/**
 * AdminsAreaMenuItem — the user menu's entry to the admin pages:
 * agents, visibility, global variables, kubectl, license. Shown to an
 * administrator of a VorPilot Server hub only. Rendered by the core's
 * NavUser as an extension user-menu entry.
 */
import { ShieldCheck } from 'lucide-vue-next'
import { useRouter } from 'vue-router'
import { DropdownMenuItem } from '@/components/ui/dropdown-menu'
import { useAgentOnboarding } from '@/enterprise/composables/useAgentOnboarding'

const router = useRouter()
const { visibilityOffered } = useAgentOnboarding()
</script>

<template>
  <DropdownMenuItem v-if="visibilityOffered" @click="router.push('/admin')">
    <ShieldCheck class="mr-2 size-4" />
    Admins area
  </DropdownMenuItem>
</template>
