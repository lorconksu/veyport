import { apiFetchResponse } from './api'

const MAX_IMAGE_BYTES = 10 * 1024 * 1024
const MAX_PREVIEW_RANGES = 64

export interface ImagePreviewData {
  preview: Blob
  original: Blob
}

export function imagePreviewType(path: string): string | null {
  if (/\.png$/i.test(path)) return 'image/png'
  if (/\.(?:jpe?g|mpo)$/i.test(path)) return 'image/jpeg'
  if (/\.webp$/i.test(path)) return 'image/webp'
  return null
}

function parsePreviewRanges(header: string, size: number): [start: number, end: number][] {
  const spans = header.split(',', MAX_PREVIEW_RANGES + 1)
  if (spans.length > MAX_PREVIEW_RANGES) throw new Error('Invalid image response')

  let previousEnd = 0
  return spans.map(span => {
    const match = /^([0-9]+):([0-9]+)$/.exec(span)
    if (!match) throw new Error('Invalid image response')
    const start = Number(match[1])
    const end = Number(match[2])
    if (start < previousEnd || end <= start || end > size) throw new Error('Invalid image response')
    previousEnd = end
    return [start, end]
  })
}

export async function fetchImagePreview(serverId: string, path: string, signal: AbortSignal): Promise<ImagePreviewData> {
  const type = imagePreviewType(path)
  if (!type) throw new Error('Unsupported image format')

  const response = await apiFetchResponse(
    `/servers/${encodeURIComponent(serverId)}/files/image?path=${encodeURIComponent(path)}`,
    { headers: { Accept: type }, signal },
  )
  const size = Number(response.headers.get('Content-Length'))
  const rangeHeader = response.headers.get('X-Veyport-Preview-Ranges')
  if (response.status !== 200 || response.headers.get('Content-Type') !== type ||
      !Number.isSafeInteger(size) || size < 1 || size > MAX_IMAGE_BYTES || !response.body ||
      (rangeHeader !== null && type !== 'image/jpeg')) {
    await response.body?.cancel().catch(() => undefined)
    throw new Error('Invalid image response')
  }

  const reader = response.body.getReader()
  try {
    signal.throwIfAborted()
    const ranges = rangeHeader === null ? [] : parsePreviewRanges(rangeHeader, size)
    const bytes = new Uint8Array(size)
    let offset = 0
    while (true) {
      signal.throwIfAborted()
      const { done, value } = await reader.read()
      if (done) break
      if (value.byteLength > size - offset) throw new Error('Invalid image response')
      bytes.set(value, offset)
      offset += value.byteLength
    }
    signal.throwIfAborted()
    if (offset !== size) throw new Error('Incomplete image response')
    const original = new Blob([bytes], { type })
    const previewSize = ranges.reduce((length, [start, end]) => length + end - start, 0)
    const preview = previewSize > 0 && previewSize < size
      ? new Blob(ranges.map(([start, end]) => original.slice(start, end)), { type })
      : original
    return { preview, original }
  } catch (error) {
    await reader.cancel().catch(() => undefined)
    throw error
  } finally {
    reader.releaseLock()
  }
}
