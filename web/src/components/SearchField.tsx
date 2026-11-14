import { Input } from 'antd'

export function SearchField({
  label,
  value,
  onChange,
}: {
  label: string
  value: string
  onChange: (value: string) => void
}) {
  return (
    <Input.Search
      aria-label={label}
      placeholder={label}
      allowClear
      value={value}
      onChange={(event) => onChange(event.target.value)}
    />
  )
}

export function matchesSearch(query: string, ...values: string[]) {
  const search = query.toLowerCase().trim()
  return values.some((value) => value.toLowerCase().includes(search))
}
