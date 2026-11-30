import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { expect, test } from '@playwright/test'
import { withEnrolledAgent } from './enrolled-agent'

const imageName = 'e2e-preview.png'
const dimensions = { width: 1024, height: 1024 }
const mpoName = 'e2e-preview.mpo'
const mpoDimensions = { width: 1600, height: 1000 }

function writeIfdEntry(tiff: Buffer, offset: number, tag: number, type: number, count: number, value: number) {
  tiff.writeUInt16LE(tag, offset)
  tiff.writeUInt16LE(type, offset + 2)
  tiff.writeUInt32LE(count, offset + 4)
  tiff.writeUInt32LE(value, offset + 8)
}

function makeMpo(primary: Buffer, secondary: Buffer): Buffer {
  // MPF APP2 segment with two MPEntry records. Offsets are relative to the
  // TIFF header, as required by the MP Index IFD.
  const tiffLength = 8 + 2 + 3 * 12 + 4 + 32
  const tiffHeaderOffset = 10
  const app2Length = 8 + tiffLength
  const indexedPrimaryLength = primary.length + app2Length
  const tiff = Buffer.alloc(tiffLength)
  tiff.write('II', 0, 'ascii')
  tiff.writeUInt16LE(42, 2)
  tiff.writeUInt32LE(8, 4)
  tiff.writeUInt16LE(3, 8)
  writeIfdEntry(tiff, 10, 0xb000, 7, 4, 0)
  tiff.write('0100', 18, 'ascii')
  writeIfdEntry(tiff, 22, 0xb001, 4, 1, 2)
  const mpEntries = 8 + 2 + 3 * 12 + 4
  writeIfdEntry(tiff, 34, 0xb002, 7, 32, mpEntries)
  tiff.writeUInt32LE(0, 46)
  // The first JPEG starts at the beginning of the MPO. The second follows it.
  tiff.writeUInt32LE(0x20000000, mpEntries)
  tiff.writeUInt32LE(indexedPrimaryLength, mpEntries + 4)
  tiff.writeUInt32LE(0, mpEntries + 8)
  tiff.writeUInt32LE(0, mpEntries + 12)
  tiff.writeUInt32LE(0x00000000, mpEntries + 16)
  tiff.writeUInt32LE(secondary.length, mpEntries + 20)
  tiff.writeUInt32LE(indexedPrimaryLength - tiffHeaderOffset, mpEntries + 24)
  tiff.writeUInt32LE(0, mpEntries + 28)

  const payload = Buffer.concat([Buffer.from('MPF\0'), tiff])
  const app2 = Buffer.alloc(app2Length)
  app2.writeUInt16BE(0xffe2, 0)
  app2.writeUInt16BE(payload.length + 2, 2)
  payload.copy(app2, 4)
  const indexedPrimary = Buffer.concat([primary.subarray(0, 2), app2, primary.subarray(2)])
  return Buffer.concat([indexedPrimary, secondary])
}

async function jpeg(page: import('@playwright/test').Page, width: number, height: number, color: string): Promise<Buffer> {
  const encoded = await page.evaluate(({ width, height, color }) => {
    const canvas = document.createElement('canvas')
    canvas.width = width
    canvas.height = height
    const context = canvas.getContext('2d')!
    context.fillStyle = color
    context.fillRect(0, 0, width, height)
    return canvas.toDataURL('image/jpeg', 0.8).slice('data:image/jpeg;base64,'.length)
  }, { width, height, color })
  return Buffer.from(encoded, 'base64')
}

test.use({ actionTimeout: 15_000, trace: 'off', viewport: { width: 1280, height: 720 } })

test('previews and downloads a remote image', { tag: '@smoke' }, async ({ page }) => {
  test.setTimeout(120_000)
  const encoded = await page.evaluate(({ width, height }) => {
    const canvas = document.createElement('canvas')
    canvas.width = width
    canvas.height = height
    const context = canvas.getContext('2d')!
    const pixels = context.createImageData(width, height)
    // Noise keeps the compressed PNG above the 1 MiB text-tail size.
    const rowSize = width * 4
    for (let offset = 0; offset < pixels.data.length; offset += rowSize) {
      crypto.getRandomValues(pixels.data.subarray(offset, offset + rowSize))
    }
    context.putImageData(pixels, 0, 0)
    return canvas.toDataURL('image/png').slice('data:image/png;base64,'.length)
  }, dimensions)
  const png = Buffer.from(encoded, 'base64')
  expect(png.length).toBeGreaterThan(1024 * 1024)

  const directory = await mkdtemp(join(tmpdir(), 'veyport-preview-e2e-'))
  try {
    const source = join(directory, imageName)
    await writeFile(source, png, { mode: 0o644 })
    await withEnrolledAgent(page, { source, name: imageName }, async serverURL => {
      await page.goto(serverURL)
      await page.getByRole('button', { name: 'Files', exact: true }).click()
      await page.getByRole('button', { name: '/', exact: true }).click()
      await page.getByRole('button', { name: imageName, exact: true }).click()

      const viewer = page.getByRole('region', { name: 'Image preview' })
      const image = viewer.getByRole('img', { name: imageName })
      await expect(image).toBeVisible({ timeout: 15_000 })
      await expect(image).toHaveJSProperty('naturalWidth', dimensions.width)
      await expect(image).toHaveJSProperty('naturalHeight', dimensions.height)

      const fit = viewer.getByRole('button', { name: 'Fit to window' })
      const actual = viewer.getByRole('button', { name: 'Actual size' })
      const width = () => image.evaluate(el => el.getBoundingClientRect().width)
      await expect(fit).toHaveAttribute('aria-pressed', 'true')
      expect(await width()).toBeLessThan(dimensions.width)
      await actual.click()
      await expect(actual).toHaveAttribute('aria-pressed', 'true')
      await expect.poll(width).toBe(dimensions.width)
      await fit.click()
      await expect.poll(width).toBeLessThan(dimensions.width)

      const [download] = await Promise.all([
        page.waitForEvent('download'),
        viewer.getByRole('link', { name: 'Download' }).click(),
      ])
      expect(download.suggestedFilename()).toBe(imageName)
      expect((await readFile(await download.path())).equals(png), 'download matches the remote PNG').toBe(true)

      await viewer.getByRole('button', { name: 'Close' }).click()
      await expect(viewer).toHaveCount(0)
      await expect(page.getByText('Select a file to view its contents')).toBeVisible()
    })
  } finally {
    await rm(directory, { recursive: true, force: true })
  }
})

test('previews the primary image and downloads the complete MPO', { tag: '@smoke' }, async ({ page }) => {
  test.setTimeout(120_000)
  const primary = await jpeg(page, mpoDimensions.width, mpoDimensions.height, '#e34b28')
  const secondary = await jpeg(page, 64, 48, '#2468b4')
  const mpo = makeMpo(primary, secondary)
  const directory = await mkdtemp(join(tmpdir(), 'veyport-mpo-e2e-'))
  try {
    const source = join(directory, mpoName)
    await writeFile(source, mpo, { mode: 0o644 })
    await withEnrolledAgent(page, { source, name: mpoName }, async serverURL => {
      await page.goto(serverURL)
      await page.getByRole('button', { name: 'Files', exact: true }).click()
      await page.getByRole('button', { name: '/', exact: true }).click()
      const [previewResponse] = await Promise.all([
        page.waitForResponse(response => response.url().includes('/files/image?') && response.status() === 200),
        page.getByRole('button', { name: mpoName, exact: true }).click(),
      ])

      const viewer = page.getByRole('region', { name: 'Image preview' })
      const image = viewer.getByRole('img', { name: mpoName })
      await expect(image).toBeVisible({ timeout: 15_000 })
      await expect(image).toHaveJSProperty('naturalWidth', mpoDimensions.width)
      await expect(image).toHaveJSProperty('naturalHeight', mpoDimensions.height)
      await expect(viewer.getByText(`${(mpo.length / 1024).toFixed(1)} KB`, { exact: true })).toBeVisible()
      const headers = previewResponse.headers()
      expect(headers['content-type']).toBe('image/jpeg')
      expect(headers['content-length']).toBe(String(mpo.length))
      const originalResponseBytes = await previewResponse.body()
      expect(originalResponseBytes.equals(mpo), 'preview response carries the complete original MPO').toBe(true)
      const rangeHeader = headers['x-veyport-preview-ranges']
      expect(rangeHeader, 'transformed MPO preview has byte ranges').toBeTruthy()
      const previewBytes = Buffer.concat(rangeHeader!.split(',').map(range => {
        const [start, end] = range.split(':').map(Number)
        return originalResponseBytes.subarray(start, end)
      }))
      expect(previewBytes.equals(primary), 'preview ranges reproduce the standard primary JPEG').toBe(true)
      const downloadLink = viewer.getByRole('link', { name: 'Download' })
      expect(await image.getAttribute('src')).not.toBe(await downloadLink.getAttribute('href'))

      const fit = viewer.getByRole('button', { name: 'Fit to window' })
      const actual = viewer.getByRole('button', { name: 'Actual size' })
      const width = () => image.evaluate(el => el.getBoundingClientRect().width)
      await expect(fit).toHaveAttribute('aria-pressed', 'true')
      await expect.poll(width).toBeLessThan(mpoDimensions.width)
      await actual.click()
      await expect(actual).toHaveAttribute('aria-pressed', 'true')
      await expect.poll(width).toBe(mpoDimensions.width)
      await fit.click()
      await expect.poll(width).toBeLessThan(mpoDimensions.width)

      const [download] = await Promise.all([
        page.waitForEvent('download'),
        downloadLink.click(),
      ])
      expect(download.suggestedFilename()).toBe(mpoName)
      expect((await readFile(await download.path())).equals(mpo), 'download matches complete remote MPO bytes').toBe(true)
      await viewer.getByRole('button', { name: 'Close' }).click()
      await expect(viewer).toHaveCount(0)
    })
  } finally {
    await rm(directory, { recursive: true, force: true })
  }
})
