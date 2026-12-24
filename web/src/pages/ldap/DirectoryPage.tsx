import { Card, Tabs } from 'antd'
import { AdminPage, type PageInfo } from '@/layout/AdminPage'
import { useAdminData } from '@/layout/useAdminState'
import { useSession } from '@/auth/sessionContext'
import { CloudDirectoryTab } from '@/pages/ldap/CloudDirectoryTab'
import { LDAPSettings } from '@/pages/ldap/LDAPSettings'
import { SCIMTab } from '@/pages/ldap/SCIMTab'

export function DirectoryPage({ page }: { page: PageInfo }) {
  const { me, request } = useSession()
  const { mutate } = useAdminData()
  return (
    <AdminPage page={page}>
      <Card>
        <Tabs
          items={[
            {
              key: 'ldap',
              label: 'LDAP / Active Directory',
              children: (
                <LDAPSettings request={request} onSync={() => mutate('directory/sync', 'POST')} />
              ),
            },
            {
              key: 'cloud',
              label: '飞书 / 企微 / 钉钉目录',
              children: <CloudDirectoryTab />,
            },
            ...(me.User.SuperAdmin
              ? [
                  {
                    key: 'scim',
                    label: 'SCIM 2.0 自动供号',
                    children: <SCIMTab />,
                  },
                ]
              : []),
          ]}
        />
      </Card>
    </AdminPage>
  )
}
