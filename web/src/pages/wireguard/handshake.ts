export const handshake = (value?: string) =>
  !value || value.startsWith('0001-') ? '尚无握手记录' : new Date(value).toLocaleString()
