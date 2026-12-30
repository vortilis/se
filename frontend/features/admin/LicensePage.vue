<script setup lang="ts">
/**
 * LicensePage — /admin/license, the License tab of the Admins area.
 *
 * Licensing a Server hub is an administrator's job, so the license card is here and not
 * in Settings: plan, state, expiry, seats, activation by key or air-gapped file, and the free
 * key (LicenseSettings). Below it, the License Key Terms.
 */
import LicenseSettings from '@/enterprise/features/licensing/LicenseSettings.vue'
import LicenseKeyTermsCard from '@/enterprise/features/admin/LicenseKeyTermsCard.vue'
</script>

<template>
  <div class="h-full overflow-auto p-6">
    <div class="max-w-3xl space-y-4">
      <LicenseSettings default-open />
      <LicenseKeyTermsCard />
    </div>
  </div>
</template>
