import type { ReactNode } from 'react'
import { ConfigProvider } from 'antd'
import zhCN from 'antd/locale/zh_CN'

export function AppProviders({ children }: { children: ReactNode }) {
  return (
    <ConfigProvider
      locale={zhCN}
      theme={{
        token: {
          colorPrimary: '#3268e7',
          colorBgLayout: '#f5f7fa',
          colorText: '#263449',
          colorTextSecondary: '#78869a',
          colorBorderSecondary: '#e6eaf0',
          borderRadius: 7,
          fontSize: 13,
          controlHeight: 35,
          fontFamily: 'Inter, system-ui, -apple-system, sans-serif',
        },
        components: {
          Layout: { siderBg: '#17202f', headerBg: '#ffffff' },
          Menu: {
            darkItemBg: '#17202f',
            darkSubMenuItemBg: '#17202f',
            darkItemSelectedBg: '#2b4265',
            darkItemColor: '#aeb9c9',
            itemHeight: 42,
          },
          Table: {
            headerBg: '#f8f9fc',
            headerColor: '#7c899c',
            cellPaddingBlock: 15,
            cellPaddingInline: 20,
          },
          Card: { headerFontSize: 14 },
          Tabs: { titleFontSize: 13 },
        },
      }}
    >
      {children}
    </ConfigProvider>
  )
}
