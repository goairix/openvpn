export function splitAddresses(value = '') {
  return value
    .split(/[\n,，]+/)
    .map((address) => address.trim())
    .filter(Boolean)
}
