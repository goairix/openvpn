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
  Tag,
  Typography,
} from 'antd'
import type { AccessTemplate, AdminState, Grant } from '@/api/types'
import { GridTable } from '@/components/GridTable'
import { SearchField, matchesSearch } from '@/components/SearchField'
import { required } from '@/shared/formRules'
import { useAction } from '@/shared/useAction'
import { resourceOptions, subjectLabels, subjectOptions } from '@/pages/resources/resourceOptions'

type TemplateDraft = Omit<AccessTemplate, 'ID'> & { ID?: string }
type ApplyFormValues = {
  SubjectKind: Grant['Kind']
  SubjectID: string
  OverrideTTLHours?: number
}

export function AccessTemplatesPanel({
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
  const [editing, setEditing] = useState<TemplateDraft | null>(null)
  const [applying, setApplying] = useState<AccessTemplate | null>(null)
  const [savedMsg, setSavedMsg] = useState('')
  const { act, busy, error, clear } = useAction()
  const [form] = Form.useForm<TemplateDraft>()
  const [applyForm] = Form.useForm<ApplyFormValues>()
  const applyKind = Form.useWatch<Grant['Kind']>('SubjectKind', applyForm) || 'user'

  const activeDraft: TemplateDraft | null = useMemo(
    () =>
      editing ||
      (openCreate ? { Name: '', ResourceIDs: [], GroupIDs: [], DefaultTTLHours: 0 } : null),
    [editing, openCreate],
  )

  useEffect(() => {
    if (activeDraft) {
      form.resetFields()
      form.setFieldsValue(activeDraft)
    }
  }, [activeDraft, form])

  useEffect(() => {
    if (applying) {
      applyForm.resetFields()
      applyForm.setFieldsValue({
        SubjectKind: 'user',
        SubjectID: undefined,
        OverrideTTLHours: applying.DefaultTTLHours || 0,
      })
    }
  }, [applying, applyForm])
  const templates = Object.values(data?.AccessTemplates || {}).sort((a, b) =>
    a.Name.localeCompare(b.Name),
  )
  const resNames = data?.ResourceNames || {}
  const groups = data?.ResourceGroups || {}
  const groupOptions = Object.values(groups)
    .sort((a, b) => a.Name.localeCompare(b.Name))
    .map((g) => ({ value: g.ID, label: g.Name }))

  const closeEdit = () => {
    setEditing(null)
    onCloseCreate()
    clear()
  }

  const submitTemplate = (values: TemplateDraft) =>
    void act(async () => {
      const id = activeDraft?.ID
      await mutate(
        id ? 'access-templates/' + encodeURIComponent(id) : 'access-templates',
        id ? 'PUT' : 'POST',
        {
          Name: values.Name,
          Description: values.Description || '',
          ResourceIDs: values.ResourceIDs || [],
          GroupIDs: values.GroupIDs || [],
          DefaultTTLHours: values.DefaultTTLHours || 0,
        },
      )
      setSavedMsg('访问模板已保存')
      closeEdit()
    })

  const submitApply = (values: ApplyFormValues) =>
    void act(async () => {
      if (!applying) return
      await mutate('access-templates/' + encodeURIComponent(applying.ID) + '/apply', 'POST', {
        SubjectKind: values.SubjectKind,
        SubjectID: values.SubjectID,
        ...(values.OverrideTTLHours !== undefined && values.OverrideTTLHours !== null
          ? { OverrideTTLHours: values.OverrideTTLHours }
          : {}),
      })
      setSavedMsg(`已套用模板「${applying.Name}」并发布策略`)
      setApplying(null)
    })

  const rows = templates
    .filter((t) => matchesSearch(search, t.Name, t.Description || ''))
    .map((t) => ({
      id: t.ID,
      cells: [
        <div>
          <strong>{t.Name}</strong>
          {t.Description && (
            <div>
              <Typography.Text type="secondary">{t.Description}</Typography.Text>
            </div>
          )}
        </div>,
        <Space size={4} wrap>
          {(t.GroupIDs || []).map((gid) => (
            <Tag color="purple" key={'g:' + gid}>
              组：{groups[gid]?.Name || gid}
            </Tag>
          ))}
          {(t.ResourceIDs || []).map((rid) => (
            <Tag key={'r:' + rid}>{resNames[rid] || rid}</Tag>
          ))}
        </Space>,
        t.DefaultTTLHours ? <Tag color="blue">{t.DefaultTTLHours} 小时</Tag> : <Tag>永久</Tag>,
        <Space size={2}>
          <Button
            type="link"
            onClick={() => {
              clear()
              setSavedMsg('')
              setApplying(t)
            }}
          >
            一键套用
          </Button>
          <Button
            type="link"
            onClick={() => {
              clear()
              setSavedMsg('')
              setEditing({ ...t })
            }}
          >
            编辑
          </Button>
          <Popconfirm
            title="删除此访问模板？（不影响已生效的授权）"
            onConfirm={() =>
              act(() => mutate('access-templates/' + encodeURIComponent(t.ID), 'DELETE'))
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
      {error && <Alert type="error" showIcon title={error} className="table-card-alert" />}
      {savedMsg && <Alert type="success" showIcon title={savedMsg} className="table-card-alert" />}
      <div className="table-toolbar">
        <SearchField label="搜索模板名称或描述" value={search} onChange={setSearch} />
      </div>
      <GridTable headings={['模板名称', '包含资源 / 资源组', '默认有效期', '操作']} rows={rows} />

      {activeDraft && (
        <Modal
          open
          width={580}
          title={activeDraft.ID ? '编辑访问模板' : '新建访问模板'}
          okText="保存"
          cancelText="取消"
          onOk={form.submit}
          onCancel={closeEdit}
          confirmLoading={busy}
          destroyOnHidden
        >
          <Form form={form} layout="vertical" onFinish={submitTemplate}>
            <Form.Item name="Name" label="模板名称" rules={required}>
              <Input maxLength={64} placeholder="例如：后端研发标准权限包" />
            </Form.Item>
            <Form.Item name="Description" label="说明">
              <Input maxLength={256} />
            </Form.Item>
            <Form.Item name="GroupIDs" label="包含资源组">
              <Select
                mode="multiple"
                allowClear
                showSearch={{ optionFilterProp: 'label' }}
                options={groupOptions}
              />
            </Form.Item>
            <Form.Item name="ResourceIDs" label="包含单个资源">
              <Select
                mode="multiple"
                allowClear
                showSearch={{ optionFilterProp: 'label' }}
                options={resourceOptions(data)}
              />
            </Form.Item>
            <Form.Item
              name="DefaultTTLHours"
              label="默认有效期（小时，0 表示永久）"
              extra="套用模板时若主体已有更长或永久授权，将自动保留原有较长有效期，不会降级。"
            >
              <InputNumber min={0} max={8760} style={{ width: '100%' }} />
            </Form.Item>
          </Form>
        </Modal>
      )}

      {applying && (
        <Modal
          open
          title={`套用模板：${applying.Name}`}
          okText="确认套用并发布"
          cancelText="取消"
          onOk={applyForm.submit}
          onCancel={() => setApplying(null)}
          confirmLoading={busy}
          destroyOnHidden
        >
          <Form form={applyForm} layout="vertical" onFinish={submitApply}>
            <Form.Item name="SubjectKind" label="目标对象类型">
              <Select
                options={Object.entries(subjectLabels).map(([value, label]) => ({ value, label }))}
                onChange={() => applyForm.setFieldValue('SubjectID', undefined)}
              />
            </Form.Item>
            <Form.Item name="SubjectID" label="授权对象" rules={required}>
              <Select
                showSearch={{ optionFilterProp: 'label' }}
                options={subjectOptions(data)[applyKind]}
              />
            </Form.Item>
            <Form.Item name="OverrideTTLHours" label="本次有效期（小时，0 表示永久）">
              <InputNumber min={0} max={8760} style={{ width: '100%' }} />
            </Form.Item>
          </Form>
        </Modal>
      )}
    </>
  )
}
