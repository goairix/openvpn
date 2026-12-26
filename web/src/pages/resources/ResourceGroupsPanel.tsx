import { useEffect, useMemo, useState } from 'react'
import {
  Alert,
  Button,
  Form,
  Input,
  InputNumber,
  Modal,
  Popconfirm,
  Select,
  Space,
  Switch,
  Tag,
  Typography,
} from 'antd'
import type { AdminState, ResourceGroup } from '@/api/types'
import { GridTable } from '@/components/GridTable'
import { SearchField, matchesSearch } from '@/components/SearchField'
import { required } from '@/shared/formRules'
import { useAction } from '@/shared/useAction'
import { resourceOptions } from '@/pages/resources/resourceOptions'

type GroupDraft = Omit<ResourceGroup, 'ID'> & { ID?: string }

export function ResourceGroupsPanel({
  data,
  mutate,
  openCreate,
  onCloseCreate,
}: {
  data?: AdminState['Data']
  mutate: (path: string, method: string, body?: unknown) => Promise<void>
  openCreate: boolean
  onCloseCreate: () => void
}) {
  const [search, setSearch] = useState('')
  const [editing, setEditing] = useState<GroupDraft | null>(null)
  const { act, busy, error, clear } = useAction()
  const [form] = Form.useForm<GroupDraft>()

  const activeDraft: GroupDraft | null = useMemo(
    () => editing || (openCreate ? { Name: '', ResourceIDs: [], Tags: [], OwnerIDs: [] } : null),
    [editing, openCreate],
  )

  useEffect(() => {
    if (activeDraft) {
      form.resetFields()
      form.setFieldsValue(activeDraft)
    }
  }, [activeDraft, form])
  const groups = Object.values(data?.ResourceGroups || {}).sort((a, b) =>
    a.Name.localeCompare(b.Name),
  )
  const resNames = data?.ResourceNames || {}
  const userOptions = (data?.Users || []).map((u) => ({
    value: u.ID,
    label:
      u.DisplayName && u.DisplayName !== u.Username
        ? `${u.DisplayName}（${u.Username}）`
        : u.Username,
  }))

  const closeModal = () => {
    setEditing(null)
    onCloseCreate()
    clear()
  }

  const submit = (values: GroupDraft) =>
    void act(async () => {
      const id = activeDraft?.ID
      await mutate(
        id ? 'resource-groups/' + encodeURIComponent(id) : 'resource-groups',
        id ? 'PUT' : 'POST',
        {
          Name: values.Name,
          Description: values.Description || '',
          ResourceIDs: values.ResourceIDs || [],
          Tags: values.Tags || [],
          OwnerIDs: values.OwnerIDs || [],
          Requestable: Boolean(values.Requestable),
          MaxGrantTTLHours: values.MaxGrantTTLHours || 0,
          RequireStepUp: Boolean(values.RequireStepUp),
        },
      )
      closeModal()
    })

  const rows = groups
    .filter((g) => matchesSearch(search, g.Name, g.Description || '', ...(g.Tags || [])))
    .map((g) => ({
      id: g.ID,
      cells: [
        <div>
          <strong>{g.Name}</strong>
          {g.Description && (
            <div>
              <Typography.Text type="secondary">{g.Description}</Typography.Text>
            </div>
          )}
        </div>,
        <Space size={4} wrap>
          {(g.ResourceIDs || []).length > 0 ? (
            (g.ResourceIDs || []).map((rid) => <Tag key={rid}>{resNames[rid] || rid}</Tag>)
          ) : (
            <Typography.Text type="secondary">空组</Typography.Text>
          )}
        </Space>,
        <Space size={4} wrap>
          {(g.Tags || []).map((t) => (
            <Tag color="geekblue" key={t}>
              {t}
            </Tag>
          ))}
          {g.Requestable && <Tag color="green">可自助申请</Tag>}
          {g.RequireStepUp && <Tag color="volcano">需 Step-Up</Tag>}
        </Space>,
        <Space size={2}>
          <Button
            type="link"
            onClick={() => {
              clear()
              setEditing({ ...g })
            }}
          >
            编辑
          </Button>
          <Popconfirm
            title="删除资源组及其关联授权？"
            onConfirm={() =>
              act(() => mutate('resource-groups/' + encodeURIComponent(g.ID), 'DELETE'))
            }
          >
            <Button type="text" danger disabled={busy}>
              删除
            </Button>
          </Popconfirm>
        </Space>,
      ],
    }))

  return (
    <>
      {error && <Alert type="error" showIcon title={error} style={{ marginBottom: 12 }} />}
      <div className="table-toolbar">
        <SearchField label="搜索资源组名称、描述或标签" value={search} onChange={setSearch} />
      </div>
      <GridTable headings={['资源组名称', '包含资源', '治理属性', '操作']} rows={rows} />
      {activeDraft && (
        <Modal
          open
          width={600}
          title={activeDraft.ID ? '编辑资源组' : '新建资源组'}
          okText="保存"
          cancelText="取消"
          onOk={form.submit}
          onCancel={closeModal}
          confirmLoading={busy}
          destroyOnHidden
        >
          <Form form={form} layout="vertical" onFinish={submit}>
            <Form.Item name="Name" label="资源组名称" rules={required}>
              <Input maxLength={64} />
            </Form.Item>
            <Form.Item name="Description" label="描述">
              <Input maxLength={256} />
            </Form.Item>
            <Form.Item
              name="ResourceIDs"
              label="成员资源"
              extra="按资源组授权后，增删成员资源将自动联动网关策略。"
            >
              <Select
                mode="multiple"
                allowClear
                showSearch={{ optionFilterProp: 'label' }}
                options={resourceOptions(data)}
                placeholder="选择成员资源"
              />
            </Form.Item>
            <Form.Item name="Tags" label="标签">
              <Select mode="tags" tokenSeparators={[',', ' ']} placeholder="输入标签" />
            </Form.Item>
            <Form.Item name="OwnerIDs" label="负责人（Owner）">
              <Select
                mode="multiple"
                allowClear
                showSearch={{ optionFilterProp: 'label' }}
                options={userOptions}
              />
            </Form.Item>
            <Form.Item name="Requestable" label="开放自助申请（JIT）" valuePropName="checked">
              <Switch checkedChildren="开放" unCheckedChildren="关闭" />
            </Form.Item>
            <Form.Item name="MaxGrantTTLHours" label="单次自助申请最长时长（小时）">
              <InputNumber min={0} max={720} style={{ width: '100%' }} />
            </Form.Item>
            <Form.Item
              name="RequireStepUp"
              label="访问需数据面重认证（Step-Up）"
              valuePropName="checked"
            >
              <Switch checkedChildren="强制" unCheckedChildren="不强制" />
            </Form.Item>
          </Form>
        </Modal>
      )}
    </>
  )
}
