import { apiFetchResponse } from '../api'
import { fetchImagePreview } from '../image-preview'

vi.mock('../api', () => ({ apiFetchResponse: vi.fn() }))

const request = vi.mocked(apiFetchResponse)
const rangeHeader = 'X-Veyport-Preview-Ranges'

function imageResponse(type: string, size: number, ranges?: string) {
  const headers = new Headers({ 'Content-Type': type, 'Content-Length': String(size) })
  if (ranges !== undefined) headers.set(rangeHeader, ranges)
  return new Response(new Uint8Array(size), { headers })
}

describe('fetchImagePreview', () => {
  it.each([
    ['photo.PNG', 'image/png'],
    ['photo.JPG', 'image/jpeg'],
    ['photo.JPEG', 'image/jpeg'],
    ['photo.WEBP', 'image/webp'],
  ])('shares a Blob for an unchanged %s response', async (path, type) => {
    request.mockResolvedValueOnce(imageResponse(type, 3))

    const { preview, original } = await fetchImagePreview('node', path, new AbortController().signal)

    expect(preview).toBe(original)
    expect(original).toMatchObject({ type, size: 3 })
  })

  it('shares a Blob when the JPEG ranges cover the entire file', async () => {
    request.mockResolvedValueOnce(imageResponse('image/jpeg', 3, '0:1,1:3'))

    const { preview, original } = await fetchImagePreview('node', 'photo.jpg', new AbortController().signal)

    expect(preview).toBe(original)
    expect(original).toMatchObject({ type: 'image/jpeg', size: 3 })
  })

  it('accepts 64 disjoint JPEG ranges', async () => {
    const ranges = Array.from({ length: 64 }, (_, i) => `${i * 2}:${i * 2 + 1}`).join(',')
    request.mockResolvedValueOnce(imageResponse('image/jpeg', 130, ranges))

    const { preview, original } = await fetchImagePreview('node', 'photo.jpg', new AbortController().signal)

    expect(preview).toMatchObject({ type: 'image/jpeg', size: 64 })
    expect(original).toMatchObject({ type: 'image/jpeg', size: 130 })
  })

  it.each([
    ['empty header', ''],
    ['missing separator', '0-2'],
    ['empty span', '0:2,'],
    ['zero length', '0:0'],
    ['backwards span', '2:1'],
    ['negative offset', '-1:2'],
    ['exponent', '0:1e2'],
    ['out of bounds', '0:131'],
    ['unsafe integer', '0:9007199254740993'],
    ['overlap', '0:3,2:4'],
    ['out of order', '2:3,0:1'],
    ['too many ranges', Array.from({ length: 65 }, (_, i) => `${i * 2}:${i * 2 + 1}`).join(',')],
  ])('rejects a malformed JPEG preview header with %s', async (_, ranges) => {
    request.mockResolvedValueOnce(imageResponse('image/jpeg', 130, ranges))

    await expect(fetchImagePreview('node', 'photo.jpg', new AbortController().signal)).rejects.toThrow('Invalid image response')
  })

  it('cancels the response body when the preview header is invalid', async () => {
    const cancel = vi.fn()
    const response = new Response(new ReadableStream({ cancel }), {
      headers: { 'Content-Type': 'image/jpeg', 'Content-Length': '3', [rangeHeader]: '0:4' },
    })
    request.mockResolvedValueOnce(response)

    await expect(fetchImagePreview('node', 'photo.jpg', new AbortController().signal)).rejects.toThrow('Invalid image response')
    expect(cancel).toHaveBeenCalledOnce()
    expect(response.body?.locked).toBe(false)
  })

  it('rejects multiple preview headers', async () => {
    const response = imageResponse('image/jpeg', 4, '0:1')
    response.headers.append(rangeHeader, '2:3')
    request.mockResolvedValueOnce(response)

    await expect(fetchImagePreview('node', 'photo.jpg', new AbortController().signal)).rejects.toThrow('Invalid image response')
  })

  it('rejects preview ranges on a PNG response', async () => {
    request.mockResolvedValueOnce(imageResponse('image/png', 3, '0:1'))

    await expect(fetchImagePreview('node', 'photo.png', new AbortController().signal)).rejects.toThrow('Invalid image response')
  })
})
