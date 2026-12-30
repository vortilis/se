<!--
  StagingBanner.vue — build-tier indicator of VorPilot Server (the open core has no
  tiers).

  Shown when the build is not production (lib/buildEnv.ts). A LOUD,
  theme-INDEPENDENT amber bar: a dev/QA diagnostic that must stay visible even
  if the design system stack is broken, hence the hard-coded colors and
  self-contained font. Installed as a layout banner (FrontendExtension
  layoutBanners): in-flow inside AppLayout's SidebarInset, it never overlays the
  fixed Sidebar.
-->
<template>
  <div
    v-if="isStaging"
    class="staging-banner"
    role="status"
    aria-label="Staging environment indicator"
  >
    ⚠️ STAGING — a test build, not for production
  </div>
</template>

<script setup lang="ts">
import { buildEnv } from '../lib/buildEnv'

const isStaging = buildEnv() === 'staging'
</script>

<style scoped>
/* STAGING: loud + theme-independent on purpose (see header). */
.staging-banner {
  background: #f59e0b;
  color: #000;
  padding: 4px 16px;
  text-align: center;
  font-weight: 600;
  font-size: 13px;
  font-family: system-ui, -apple-system, sans-serif;
  border-bottom: 2px solid #d97706;
}
</style>
