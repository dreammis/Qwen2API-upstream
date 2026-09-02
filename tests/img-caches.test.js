const test = require('node:test')
const assert = require('node:assert/strict')
const fs = require('node:fs')
const path = require('node:path')

const config = require('../src/config')
const ImageCacheManager = require('../src/utils/img-caches.js')

const cacheDir = path.resolve(__dirname, '..', 'caches')

test('file cache removes expired OSS URLs and keeps valid URLs', () => {
  const previousCacheMode = config.cacheMode
  const suffix = `${process.pid}-${Date.now()}`
  const expiredSignature = `test-expired-${suffix}`
  const validSignature = `test-valid-${suffix}`
  const expiredPath = path.join(cacheDir, `${expiredSignature}.txt`)
  const validPath = path.join(cacheDir, `${validSignature}.txt`)

  config.cacheMode = 'file'

  try {
    fs.mkdirSync(cacheDir, { recursive: true })

    const expiredUrl = 'https://example.com/image.png?x-oss-date=20200101T000000Z&x-oss-expires=300'
    const validUrl = 'https://example.com/image.png?x-oss-date=20990101T000000Z&x-oss-expires=300'
    const cache = new ImageCacheManager()

    assert.equal(cache.addCache(expiredSignature, expiredUrl), true)
    assert.equal(cache.cacheIsExist(expiredSignature), false)
    assert.equal(fs.existsSync(expiredPath), false)
    assert.equal(cache.getCache(expiredSignature).status, 404)

    assert.equal(cache.addCache(validSignature, validUrl), true)
    assert.equal(cache.cacheIsExist(validSignature), true)
    assert.deepEqual(cache.getCache(validSignature), { status: 200, url: validUrl })
  } finally {
    config.cacheMode = previousCacheMode
    fs.rmSync(expiredPath, { force: true })
    fs.rmSync(validPath, { force: true })
  }
})
