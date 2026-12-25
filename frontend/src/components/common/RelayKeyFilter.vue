<script setup lang="ts">
import { useI18n } from 'vue-i18n'
import type { CodexRelayKeyListItem } from '../../services/adminAuth'

defineProps<{ keys: CodexRelayKeyListItem[] }>()
const keyId = defineModel<string>({ required: true })
const { t } = useI18n()
</script>

<template>
  <select v-model="keyId" :aria-label="t('keys.filter')">
    <option value="">{{ t('keys.all') }}</option>
    <option v-for="key in keys" :key="key.id" :value="key.id">
      {{ key.name }} · {{ key.maskedKey }}
    </option>
  </select>
</template>

<style scoped>
select {
  min-width: 0;
  width: min(280px, 100%);
  min-height: 36px;
  padding: 0 10px;
  border: 1px solid var(--mac-border);
  border-radius: 8px;
  background: var(--mac-bg);
  color: var(--mac-text);
  font-size: 0.9rem;
  text-overflow: ellipsis;
}
</style>
