<!--
  LicenseKeyTermsCard.vue — the License Key Terms on the Admins area's License tab, next to
  the license they are about. Read-only: they are accepted by getting or entering a key
  (LicenseSettings); a hub without one needs nothing beyond the software's own license.
-->
<template>
  <div class="rounded-lg border bg-card px-4 py-3">
    <div class="text-sm font-medium text-foreground">
      <LicenseKeyTermsLink />
    </div>
    <p class="mt-1 text-xs text-muted-foreground">
      Version {{ licenseKeyTerms.version }} · Effective {{ utcDayText(licenseKeyTerms.effectiveDate) }}
    </p>
  </div>
</template>

<script setup lang="ts">
import LicenseKeyTermsLink from '@/enterprise/features/licensing/LicenseKeyTermsLink.vue'
import { licenseKeyTerms } from '@/enterprise/legal/licenseKeyTerms'
import { utcDayText } from '@/enterprise/lib/dates'
</script>
