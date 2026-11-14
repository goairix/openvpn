export const required = [{ required: true, message: '请填写此项' }]
export const passwordRules = [
  {
    validator: (_: unknown, value?: string) =>
      [...(value || '')].length >= 8
        ? Promise.resolve()
        : Promise.reject(new Error('密码至少需要 8 个字符')),
  },
]
