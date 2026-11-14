export async function downloadFile(response: Response, fallbackName: string) {
  const filename = response.headers.get('Content-Disposition')?.match(/filename="([^"]+)"/)?.[1]
  const url = URL.createObjectURL(await response.blob())
  const link = document.createElement('a')
  link.href = url
  link.download = filename || fallbackName
  link.click()
  window.setTimeout(() => URL.revokeObjectURL(url), 1000)
}
