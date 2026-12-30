<script setup lang="ts">
/**
 * UsersPage — /admin/users, the Users tab of the Admins area:
 * who holds a seat now and who is blocked. Always there, also where licensing
 * is kept out of the UI: it says nothing about a license.
 */
import SeatsCard from './SeatsCard.vue'
import BlockedUsersCard from './BlockedUsersCard.vue'
</script>

<template>
  <div class="h-full overflow-auto p-6">
    <div class="max-w-4xl space-y-4">
      <SeatsCard />
      <BlockedUsersCard />
    </div>
  </div>
</template>
