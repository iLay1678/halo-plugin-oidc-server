<script setup lang="ts">
import { onMounted, ref } from 'vue'
import { Dialog, Toast, VButton, VEmpty, VLoading } from '@halo-dev/components'
import { userApi } from '@/api'
import type { OidcConsentResponse } from '@/api/generated'
import { describeScopes } from '@/utils/scopes'
const items = ref<OidcConsentResponse[]>([])
const loading = ref(true)
async function refresh() {
  loading.value = true
  try {
    const { data } = await userApi.listMyOidcAuthorizations({ page: 1, size: 100 })
    items.value = data.items ?? []
  } catch {
    Toast.error('无法加载授权列表')
  } finally {
    loading.value = false
  }
}
function revoke(item: OidcConsentResponse) {
  Dialog.warning({
    title: '撤销授权',
    description: `撤销“${item.displayName}”后，该应用的令牌会立即失效。`,
    confirmText: '撤销',
    cancelText: '取消',
    confirmType: 'danger',
    onConfirm: async () => {
      try {
        await userApi.revokeMyOidcAuthorization({ name: item.name! })
        Toast.success('授权已撤销')
        await refresh()
      } catch {
        Toast.error('撤销失败')
      }
    },
  })
}
onMounted(refresh)
</script>
<template>
  <div class="oidc-authorizations">
    <h2 class="mb-4 text-base oidc-weight-medium">已授权的应用</h2>
    <VLoading v-if="loading" /><VEmpty
      v-else-if="!items.length"
      title="暂无应用授权"
      message="使用 OIDC 应用登录后，授权记录会显示在这里。"
    />
    <div v-else class="oidc-authorizations-list">
      <div v-for="item in items" :key="item.name" class="oidc-authorization-row">
        <div class="oidc-authorization-description">
          <p class="oidc-weight-medium">{{ item.displayName }}</p>
          <p class="text-xs text-foreground-muted">
            {{ describeScopes(item.scopes) }} ·
            {{ item.grantedAt ? new Date(item.grantedAt).toLocaleString() : '' }}
          </p>
        </div>
        <VButton
          v-if="!item.revoked"
          size="sm"
          color="neutral"
          variant="solid"
          @click="revoke(item)"
          >撤销授权</VButton
        ><span v-else class="text-sm text-foreground-muted">已撤销</span>
      </div>
    </div>
  </div>
</template>

<style>
@layer halo-plugins.oidc-server {
  .oidc-authorizations {
    min-width: 0;
    padding: var(--ui-page-padding-block) var(--ui-page-padding-inline);
  }

  .oidc-authorizations-list {
    border: 1px solid var(--ui-color-border);
    border-radius: var(--ui-radius);
    background: var(--ui-color-surface);
  }

  .oidc-authorization-row {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: 1rem;
    padding: 1rem;
  }

  .oidc-authorization-row + .oidc-authorization-row {
    border-top: 1px solid var(--ui-color-border);
  }

  .oidc-authorization-description {
    min-width: 0;
    overflow-wrap: anywhere;
  }
}
</style>
