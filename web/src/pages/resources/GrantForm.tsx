import { Alert, Form, Modal, Select } from 'antd'
import type { AdminState, Grant } from '@/api/types'
import { required } from '@/shared/formRules'
import { useAction } from '@/shared/useAction'
import { resourceOptions, subjectLabels, subjectOptions } from '@/pages/resources/resourceOptions'

export function GrantForm({
  data,
  save,
  close,
  onSaved,
}: {
  data?: AdminState['Data']
  save: (path: string, method: string, body: unknown) => Promise<void>
  close: () => void
  onSaved: () => void
}) {
  const [form] = Form.useForm<Grant>()
  const kind = Form.useWatch<Grant['Kind']>('Kind', form) || 'user'
  const { act, error, busy } = useAction()
  const submit = (values: Grant) =>
    void act(async () => {
      await save('grants', 'POST', values)
      onSaved()
    })
  return (
    <Modal
      open
      title="授予访问"
      okText="保存"
      cancelText="取消"
      onCancel={close}
      onOk={form.submit}
      confirmLoading={busy}
    >
      {error && <Alert type="error" showIcon title={error} />}
      <Form form={form} layout="vertical" initialValues={{ Kind: 'user' }} onFinish={submit}>
        <Form.Item name="Kind" label="对象类型">
          <Select
            options={Object.entries(subjectLabels).map(([value, label]) => ({ value, label }))}
            onChange={() => form.setFieldValue('SubjectID', undefined)}
          />
        </Form.Item>
        <Form.Item name="SubjectID" label="授权对象" rules={required}>
          <Select showSearch={{ optionFilterProp: 'label' }} options={subjectOptions(data)[kind]} />
        </Form.Item>
        <Form.Item name="ResourceID" label="资源" rules={required}>
          <Select showSearch={{ optionFilterProp: 'label' }} options={resourceOptions(data)} />
        </Form.Item>
      </Form>
    </Modal>
  )
}
