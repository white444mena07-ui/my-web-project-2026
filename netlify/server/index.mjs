import { createHash, randomUUID, timingSafeEqual } from 'node:crypto'
import { Hono } from 'hono'
import { getStore } from '@netlify/blobs'

const app = new Hono()

// Strong consistency so a freshly uploaded photo shows up in the gallery right away.
const photos = () => getStore({ name: 'gallery-photos', consistency: 'strong' })

const MAX_BYTES = 8 * 1024 * 1024
const TYPES = {
  jpg: 'image/jpeg',
  png: 'image/png',
  webp: 'image/webp',
  gif: 'image/gif',
}
const KEY_PATTERN = /^\d{15}-[0-9a-f-]{36}\.(jpg|png|webp|gif)$/

// Detect the real image type from the file's first bytes, so only genuine images are ever stored and served.
function sniffImage(bytes) {
  const b = bytes
  if (b[0] === 0xff && b[1] === 0xd8 && b[2] === 0xff) return 'jpg'
  if (b[0] === 0x89 && b[1] === 0x50 && b[2] === 0x4e && b[3] === 0x47) return 'png'
  if (b[0] === 0x47 && b[1] === 0x49 && b[2] === 0x46 && b[3] === 0x38) return 'gif'
  if (
    b[0] === 0x52 && b[1] === 0x49 && b[2] === 0x46 && b[3] === 0x46 &&
    b[8] === 0x57 && b[9] === 0x45 && b[10] === 0x42 && b[11] === 0x50
  ) return 'webp'
  return null
}

function isOwner(c) {
  const expected = process.env.GALLERY_UPLOAD_CODE
  const given = c.req.header('x-upload-code')
  if (!expected || !given) return false
  const a = createHash('sha256').update(given).digest()
  const b = createHash('sha256').update(expected).digest()
  return timingSafeEqual(a, b)
}

const requireOwner = async (c, next) => {
  if (!isOwner(c)) return c.json({ error: 'That upload code is not right.' }, 401)
  await next()
}

// Public: list every photo, newest first.
app.get('/api/photos', async (c) => {
  const { blobs } = await photos().list()
  const keys = blobs
    .map((b) => b.key)
    .filter((k) => KEY_PATTERN.test(k))
    .sort()
    .reverse()
  return c.json(
    { photos: keys.map((key) => ({ key, url: `/api/photos/${key}` })) },
    200,
    { 'Cache-Control': 'no-store' },
  )
})

// Public: serve a single photo.
app.get('/api/photos/:key', async (c) => {
  const key = c.req.param('key')
  const match = KEY_PATTERN.exec(key)
  if (!match) return c.notFound()
  const data = await photos().get(key, { type: 'arrayBuffer' })
  if (!data) return c.notFound()
  return c.body(data, 200, {
    'Content-Type': TYPES[match[1]],
    'Cache-Control': 'public, max-age=31536000, immutable',
    'X-Content-Type-Options': 'nosniff',
  })
})

// Owner only: check the upload code.
app.post('/api/owner/check', requireOwner, (c) => c.json({ ok: true }))

// Owner only: upload a photo.
app.post('/api/photos', requireOwner, async (c) => {
  const length = Number(c.req.header('content-length') || 0)
  if (length > MAX_BYTES + 64 * 1024) return c.json({ error: 'That photo is too large (max 8 MB).' }, 413)

  let file
  try {
    file = (await c.req.formData()).get('photo')
  } catch {
    return c.json({ error: 'Could not read the upload.' }, 400)
  }
  if (!file || typeof file === 'string') return c.json({ error: 'No photo was attached.' }, 400)
  if (file.size > MAX_BYTES) return c.json({ error: 'That photo is too large (max 8 MB).' }, 413)

  const bytes = new Uint8Array(await file.arrayBuffer())
  const ext = sniffImage(bytes)
  if (!ext) return c.json({ error: 'Please upload a JPEG, PNG, WebP or GIF image.' }, 415)

  const key = `${String(Date.now()).padStart(15, '0')}-${randomUUID()}.${ext}`
  await photos().set(key, bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength))
  return c.json({ key, url: `/api/photos/${key}` }, 201)
})

// Owner only: remove a photo.
app.delete('/api/photos/:key', requireOwner, async (c) => {
  const key = c.req.param('key')
  if (!KEY_PATTERN.test(key)) return c.notFound()
  await photos().delete(key)
  return c.json({ ok: true })
})

app.notFound((c) => c.json({ error: 'Not found' }, 404))

export const config = { path: '/api/*' }

export default app
