import type { AdminState, Grant } from '../../api/types'

export const subjectLabels = { user: '用户', department: '部门', group: '目录组' }
export type SelectOption = { value: string; label: string }

export function resourceOptions(data: AdminState['Data'] | undefined): SelectOption[] {
  return Object.entries(data?.Resources || {}).map(([value, addresses]) => ({
    value,
    label: data?.ResourceNames?.[value] || addresses.join('、'),
  }))
}

export function subjectOptions(
  data: AdminState['Data'] | undefined,
): Record<Grant['Kind'], SelectOption[]> {
  return {
    user: (data?.Users || []).map((user) => ({
      value: user.ID,
      label: user.DisplayName || user.Username,
    })),
    department: Object.keys(data?.DepartmentParents || {}).map((value) => ({
      value,
      label: data?.DepartmentNames?.[value] || value,
    })),
    group: Object.entries(data?.Groups || {}).map(([value, label]) => ({ value, label })),
  }
}
