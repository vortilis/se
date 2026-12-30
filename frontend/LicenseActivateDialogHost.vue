<script setup lang="ts">
/**
 * LicenseActivateDialogHost — the license activation dialog bound to the
 * license store, as an app overlay.
 */
import LicenseActivateDialog from '@/enterprise/features/licensing/LicenseActivateDialog.vue'
import { useLicenseStore } from '@/enterprise/stores/licenseStore'

const licenseStore = useLicenseStore()
</script>

<template>
  <LicenseActivateDialog
    :open="licenseStore.showActivateDialog"
    @update:open="licenseStore.showActivateDialog = $event"
  />
</template>
